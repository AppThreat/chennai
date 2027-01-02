//! The packages and the compilers of Java, Kotlin and Scala, from the caches of Maven, Gradle, Coursier,
//! Ivy and sbt on the host.

use super::deps::{Copied, MOST_NODE, copy_tree, folders, plain, upwards};
use super::spec::Language;
use crate::shared::environment::var_os;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// A package by its group, its name and its version.
type Jar = (String, String, String);

/// Folders that hold `org/acme/name/1.0/name-1.0.jar`, those of Gradle and those of Ivy.
struct Caches {
    maven: Vec<PathBuf>,
    gradle: Vec<PathBuf>,
    ivy: Vec<PathBuf>,
    sbt: PathBuf,
}

impl Caches {
    fn of_host() -> Self {
        let home = std::env::home_dir().unwrap_or_default();
        let coursier = var_os("COURSIER_CACHE").map(PathBuf::from);
        let coursier = coursier.into_iter().chain(["Library/Caches/Coursier/v1", ".cache/coursier/v1", "AppData/Local/Coursier/cache/v1"].map(|p| home.join(p)));
        let hosts = coursier.flat_map(|c| folders(&c.join("https")));
        let mut maven = vec![home.join(".m2/repository")];
        maven.extend(hosts.flat_map(|h| [h.join("maven2"), h.join("artifactory/maven"), h]).filter(|f| f.is_dir()));
        let gradle = var_os("GRADLE_USER_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".gradle"));
        Caches { maven, gradle: vec![gradle.join("caches/modules-2/files-2.1")], ivy: vec![home.join(".ivy2/cache")], sbt: home.join(".sbt/boot") }
    }

    /// The file of a package with this ending.
    fn file(&self, (group, name, version): &Jar, ending: &str) -> Option<PathBuf> {
        let file = format!("{name}-{version}.{ending}");
        let maven = self.maven.iter().map(|m| m.join(group.replace('.', "/")).join(name).join(version).join(&file));
        let gradle = self.gradle.iter().flat_map(|g| folders(&g.join(group).join(name).join(version))).map(|f| f.join(&file));
        let ivy = self.ivy.iter().flat_map(|i| ["jars", "bundles"].map(|kind| i.join(group).join(name).join(kind).join(&file)));
        maven.chain(gradle).chain(ivy).find(|f| f.is_file())
    }

    /// The latest version that is there as a jar, of those that `is_right`.
    fn latest(&self, group: &str, name: &str, is_right: impl Fn(&str) -> bool) -> Option<Jar> {
        let places = self.maven.iter().map(|m| m.join(group.replace('.', "/")).join(name)).chain(self.gradle.iter().map(|g| g.join(group).join(name)));
        let mut all: Vec<String> = places.flat_map(|p| folders(&p)).filter_map(|f| Some(f.file_name()?.to_string_lossy().into_owned())).collect();
        for ivy in &self.ivy {
            let jars = std::fs::read_dir(ivy.join(group).join(name).join("jars")).into_iter().flatten().flatten();
            all.extend(jars.filter_map(|f| Some(f.file_name().to_string_lossy().strip_prefix(&format!("{name}-"))?.strip_suffix(".jar")?.to_string())));
        }
        all.retain(|v| is_right(v) && !v.contains("-sources"));
        all.sort_by_key(|v| numbers(v));
        all.into_iter().rev().map(|v| (group.to_string(), name.to_string(), v)).find(|jar| self.file(jar, "jar").is_some())
    }
}

/// A version in the order of its numbers, where one that is not final comes before the final one.
fn numbers(version: &str) -> (Vec<u64>, bool) {
    let (main, rest) = version.split_once('-').map_or((version, None), |(m, r)| (m, Some(r)));
    (main.split('.').map(|n| n.parse().unwrap_or(0)).collect(), rest.is_none())
}

fn pattern(text: &str) -> Regex {
    Regex::new(text).expect("the pattern is valid")
}

static POM_ONE: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?s)<dependency>(.*?)</dependency>"));
static POM_PART: LazyLock<Regex> = LazyLock::new(|| pattern(r"<([\w.-]+)>\s*([^<>\s]+)\s*</"));
static GRADLE: LazyLock<Regex> = LazyLock::new(|| pattern(r#"(?m)^[^\n/]*\b(?:api|implementation|compileOnly|runtimeOnly|compile|runtime)\b[^\n"']*["']([\w.-]+):([\w.-]+):([\w.+-]+)["']"#));
static SBT: LazyLock<Regex> = LazyLock::new(|| pattern(r#""([\w.-]+)"\s*(%%?%?)\s*"([\w.-]+)"\s*%\s*("?[\w.+-]+"?)([^\n,)]*)"#));
static SCALA_VERSION: LazyLock<Regex> = LazyLock::new(|| pattern(r#"scalaVersion\s*:=\s*"([\d.]+)""#));

/// The packages that a `pom.xml` names with a version that it says itself.
fn of_pom(text: &str) -> Vec<Jar> {
    let text = text.split("<dependencyManagement>").next().unwrap_or_default().to_string()
        + text.split("</dependencyManagement>").nth(1).unwrap_or_default();
    let own: BTreeMap<String, String> = POM_PART.captures_iter(&POM_ONE.replace_all(&text, "")).fold(BTreeMap::new(), |mut all, c| {
        all.entry(c[1].to_string()).or_insert(c[2].to_string());
        all
    });
    let said = |value: &str| match value.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
        Some(name) => own.get(name.trim_start_matches("project.").trim_start_matches("pom.")).cloned(),
        None => Some(value.to_string()),
    };
    POM_ONE
        .captures_iter(&text)
        .filter_map(|c| {
            let of: BTreeMap<&str, &str> = POM_PART.captures_iter(c.get(1)?.as_str()).map(|p| (p.get(1).map_or("", |m| m.as_str()), p.get(2).map_or("", |m| m.as_str()))).collect();
            if matches!(of.get("scope"), Some(&"test" | &"system")) || of.get("optional") == Some(&"true") {
                return None;
            }
            Some((said(of.get("groupId")?)?, said(of.get("artifactId")?)?, said(of.get("version")?)?))
        })
        .collect()
}

/// The packages that the build of a folder names.
fn of_build(folder: &Path, scala: &str) -> Vec<Jar> {
    let read = |name: &str| super::store::read_back(&folder.join(name), 4 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let mut out = of_pom(&read("pom.xml"));
    let gradle = read("build.gradle") + &read("build.gradle.kts");
    out.extend(GRADLE.captures_iter(&gradle).map(|c| (c[1].into(), c[2].into(), c[3].into())));
    if let Ok(table) = read("gradle/libs.versions.toml").parse::<toml::Table>() {
        let text = |value: &toml::Value, key: &str| value.get(key).and_then(|v| v.as_str()).map(String::from);
        for library in table.get("libraries").and_then(|l| l.as_table()).into_iter().flat_map(|l| l.values()) {
            let named = text(library, "module").and_then(|m| m.split_once(':').map(|(g, n)| (g.to_string(), n.to_string())));
            let named = named.or_else(|| Some((text(library, "group")?, text(library, "name")?)));
            let version = text(library, "version").or_else(|| {
                let of = text(library.get("version")?, "ref")?;
                table.get("versions")?.get(&of)?.as_str().map(String::from)
            });
            if let (Some((group, name)), Some(version)) = (named, version) {
                out.push((group, name, version));
            }
        }
    }
    let sbt = read("build.sbt") + &read("project/Dependencies.scala");
    let binary = if scala.starts_with('3') { "3".to_string() } else { scala.split('.').take(2).collect::<Vec<_>>().join(".") };
    for c in SBT.captures_iter(&sbt).filter(|c| !c[5].contains("Test") && !c[5].contains("test")) {
        let name = if c[2].len() > 1 { format!("{}_{binary}", &c[3]) } else { c[3].to_string() };
        let version = match c[4].strip_prefix('"') {
            Some(version) => version.trim_end_matches('"').to_string(),
            None => match pattern(&format!(r#"\b{}\s*=\s*"([\w.+-]+)""#, regex::escape(&c[4]))).captures(&sbt) {
                Some(found) => found[1].to_string(),
                None => continue,
            },
        };
        out.push((c[1].into(), name, version));
    }
    out
}

/// `pkg:maven/org.acme/name@1.0?type=jar`.
fn of_purl(purl: &str) -> Option<Jar> {
    let (path, version) = purl.strip_prefix("pkg:maven/")?.split(['?', '#']).next()?.rsplit_once('@')?;
    let (group, name) = path.split_once('/')?;
    Some((group.into(), name.into(), version.replace("%2B", "+")))
}

fn is_plain((group, name, version): &Jar) -> bool {
    [group, name, version].iter().all(|p| plain(p) && !p.contains('/'))
}

/// Everything that `wanted` needs, as far as the caches say. Of two versions the later one is taken.
fn with_needed(caches: &Caches, wanted: Vec<Jar>) -> Vec<Jar> {
    let mut all: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut open = wanted;
    let mut seen = BTreeSet::new();
    while let Some(jar) = open.pop() {
        if seen.len() > 2000 || !is_plain(&jar) || !seen.insert(jar.clone()) {
            continue;
        }
        if let Some(pom) = caches.file(&jar, "pom").and_then(|p| super::store::read_back(&p, 4 << 20).ok()) {
            open.extend(of_pom(&String::from_utf8_lossy(&pom)));
        }
        let (group, name, version) = jar;
        let kept = all.entry((group, name)).or_insert_with(|| version.clone());
        if numbers(&version) > numbers(kept) {
            *kept = version;
        }
    }
    all.into_iter().map(|((group, name), version)| (group, name, version)).collect()
}

/// What the builds of the project left there, without what its tests are built to.
fn built(project: &Path, directory: &str) -> Vec<PathBuf> {
    let parts = |folder: &Path| {
        let mut out = vec![folder.join("target/classes")];
        out.extend(["java", "kotlin", "scala"].map(|l| folder.join("build/classes").join(l).join("main")));
        out.extend(folders(&folder.join("target")).into_iter().filter(|f| f.file_name().is_some_and(|n| n.to_string_lossy().starts_with("scala-"))).map(|f| f.join("classes")));
        out.extend(folders(&folder.join("target/out/jvm")).iter().flat_map(|s| folders(s)).map(|f| f.join("classes")));
        out
    };
    let mut all = parts(&project.join(directory));
    let hidden = |p: &Path| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.') || n == "node_modules" || n == "target" || n == "build");
    for one in folders(project).into_iter().filter(|p| !hidden(p)) {
        all.extend(parts(&one));
        all.extend(folders(&one).iter().filter(|p| !hidden(p)).flat_map(|p| parts(p)));
    }
    all.extend(parts(project));
    let mut seen = BTreeSet::new();
    all.into_iter().filter(|f| f.is_dir() && seen.insert(f.clone())).collect()
}

/// Copy what the project in `directory` needs to `packages`: its packages to `jars`, what it was built to
/// to `classes`, and the compiler of the language to `compiler` when the image has none.
pub fn jvm(project: &Path, directory: &str, language: Language, has_compiler: bool, packages: &Path) -> Result<Copied, String> {
    let bom = crate::startup::existing_bom(project, &crate::shared::places::reports(project));
    let known: Vec<Jar> = bom.components.iter().filter_map(|c| of_purl(c.purl_display())).collect();
    jvm_from(&Caches::of_host(), project, directory, language, has_compiler, known, packages)
}

fn jvm_from(caches: &Caches, project: &Path, directory: &str, language: Language, has_compiler: bool, known: Vec<Jar>, packages: &Path) -> Result<Copied, String> {
    let above = upwards(project, directory);
    let builds: String = above.iter().filter_map(|a| super::store::read_back(&a.join("build.sbt"), 4 << 20).ok()).map(|b| String::from_utf8_lossy(&b).into_owned()).collect();
    let library = known.iter().filter(|(g, n, _)| g == "org.scala-lang" && (n == "scala3-library_3" || n == "scala-library")).max_by_key(|(_, n, _)| n == "scala3-library_3");
    let scala = SCALA_VERSION.captures(&builds).map(|c| c[1].to_string()).or(library.map(|(_, _, v)| v.clone())).unwrap_or_else(|| "3".into());
    let wanted = if known.is_empty() { with_needed(caches, above.iter().flat_map(|a| of_build(a, &scala)).collect()) } else { known };
    let (mut out, mut total) = (Copied::default(), 0);
    let mut copy = |from: &Path, to: &str, out: &mut Copied| -> Result<(), String> {
        let name = from.file_name().unwrap_or_default();
        let size = from.metadata().map_or(0, |m| m.len());
        if total + size > MOST_NODE {
            out.missing.push(format!("{} (too large)", name.to_string_lossy()));
            return Ok(());
        }
        total += size;
        std::fs::create_dir_all(packages.join(to)).map_err(|e| e.to_string())?;
        std::fs::copy(from, packages.join(to).join(name)).map(|_| ()).map_err(|e| format!("{}: {e}", from.display()))
    };
    for jar in wanted.iter().filter(|j| is_plain(j)) {
        match caches.file(jar, "jar") {
            Some(from) => {
                copy(&from, "jars", &mut out)?;
                out.packages += 1;
            }
            // One with only a list of others has no jar.
            None if caches.file(jar, "pom").is_some() => {}
            None => out.missing.push(format!("{}:{}:{}", jar.0, jar.1, jar.2)),
        }
    }
    if language == Language::Kotlin && !has_compiler {
        const KOTLIN: &str = "org.jetbrains.kotlin";
        if let Some((_, _, version)) = caches.latest(KOTLIN, "kotlin-compiler-embeddable", |_| true) {
            let same = ["kotlin-compiler-embeddable", "kotlin-stdlib", "kotlin-script-runtime", "kotlin-reflect", "kotlin-daemon-embeddable"];
            let parts = same.iter().filter_map(|n| caches.file(&(KOTLIN.into(), (*n).into(), version.clone()), "jar").or_else(|| caches.file(&caches.latest(KOTLIN, n, |_| true)?, "jar")));
            let others = [("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm"), ("org.jetbrains", "annotations")];
            let others = others.iter().filter_map(|(g, n)| caches.file(&caches.latest(g, n, |_| true)?, "jar"));
            for part in parts.chain(others).collect::<Vec<_>>() {
                copy(&part, "compiler", &mut out)?;
            }
        }
    }
    if language == Language::Scala {
        for part in scala_compiler(caches, &scala) {
            copy(&part, "compiler", &mut out)?;
            let name = part.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let there = |start: &str| folder_has(&packages.join("jars"), start);
            // The code runs with the library that it is compiled with.
            if ["scala-library", "scala3-library"].iter().any(|l| name.starts_with(l) && !there(l)) {
                copy(&part, "jars", &mut out)?;
            }
        }
    }
    let mut left = MOST_NODE;
    for (number, from) in built(project, directory).iter().enumerate().take(60) {
        if let Some(size) = copy_tree(from, &packages.join("classes").join(format!("{number:02}")), left)? {
            left -= size;
        }
    }
    out.missing.sort();
    out.missing.dedup();
    Ok(out)
}

fn folder_has(folder: &Path, start: &str) -> bool {
    std::fs::read_dir(folder).into_iter().flatten().flatten().any(|f| f.file_name().to_string_lossy().starts_with(start))
}

/// The jars of the compiler for a version of Scala: that one, or else the latest that reads the same code.
fn scala_compiler(caches: &Caches, version: &str) -> Vec<PathBuf> {
    let same = if version.starts_with('3') { "3.".to_string() } else { version.split('.').take(2).collect::<Vec<_>>().join(".") + "." };
    // sbt keeps each in a folder of its own, with all that it needs.
    let mut boot: Vec<(String, PathBuf)> = folders(&caches.sbt)
        .into_iter()
        .filter_map(|f| Some((f.file_name()?.to_string_lossy().strip_prefix("scala-")?.to_string(), f.join("lib"))))
        .filter(|(v, f)| v.starts_with(&same) && (folder_has(f, "scala-compiler") || folder_has(f, "scala3-compiler")))
        .collect();
    boot.sort_by_key(|(v, _)| (v == version, numbers(v)));
    if let Some((_, folder)) = boot.pop() {
        let mut jars: Vec<PathBuf> = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|f| f.path()).filter(|f| f.extension().is_some_and(|e| e == "jar")).collect();
        jars.sort();
        return [jars, interfaces(caches, &same)].concat();
    }
    const SCALA: &str = "org.scala-lang";
    let name = if same == "3." { "scala3-compiler_3" } else { "scala-compiler" };
    let found = caches.latest(SCALA, name, |v| v == version).or_else(|| caches.latest(SCALA, name, |v| v.starts_with(&same)));
    let Some((_, _, version)) = found else { return Vec::new() };
    let parts: &[&str] = if same == "3." { &["scala3-compiler_3", "scala3-interfaces", "scala3-library_3", "tasty-core_3"] } else { &["scala-compiler", "scala-reflect", "scala-library"] };
    let mut jars: Vec<PathBuf> = parts.iter().filter_map(|p| caches.file(&(SCALA.into(), (*p).into(), version.clone()), "jar")).collect();
    if same == "3." {
        let others = [(SCALA, "scala-library"), ("org.scala-lang.modules", "scala-asm")];
        jars.extend(others.iter().filter_map(|(g, n)| caches.file(&caches.latest(g, n, |_| true)?, "jar")));
        jars.extend(interfaces(caches, &same));
    }
    jars
}

/// What the compiler of Scala 3 takes from sbt.
fn interfaces(caches: &Caches, same: &str) -> Vec<PathBuf> {
    if same != "3." {
        return Vec::new();
    }
    let tools: Vec<PathBuf> = folders(&caches.sbt).iter().flat_map(|s| folders(&s.join("org.scala-sbt/sbt"))).collect();
    let file = |name: &str| {
        let in_cache = || caches.file(&caches.latest("org.scala-sbt", name, |_| true)?, "jar");
        let in_boot = tools.iter().rev().flat_map(|t| std::fs::read_dir(t).into_iter().flatten().flatten()).map(|f| f.path());
        let mut in_boot = in_boot.filter(|f| f.file_name().is_some_and(|n| n.to_string_lossy().starts_with(&format!("{name}-"))));
        in_boot.next().or_else(in_cache)
    };
    ["compiler-interface", "util-interface"].into_iter().filter_map(file).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn jar(group: &str, name: &str, version: &str) -> Jar {
        (group.into(), name.into(), version.into())
    }

    #[test]
    fn packages_that_a_build_names() {
        let pom = "<project><groupId>a</groupId><version>2.0</version><properties><x.version>1.5</x.version></properties>\n<dependencyManagement><dependencies><dependency>\
                   <groupId>no</groupId><artifactId>no</artifactId><version>1</version></dependency></dependencies></dependencyManagement><dependencies>\n\
                   <dependency><groupId>org.x</groupId><artifactId>x</artifactId><version>${x.version}</version></dependency>\n\
                   <dependency><groupId>${project.groupId}</groupId><artifactId>y</artifactId><version>${project.version}</version></dependency>\n\
                   <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4</version><scope>test</scope></dependency></dependencies></project>";
        assert_eq!(of_pom(pom), [jar("org.x", "x", "1.5"), jar("a", "y", "2.0")]);
        let dir = tempfile::tempdir().unwrap();
        put(dir.path().join("build.gradle.kts"), "dependencies {\n    implementation(\"org.a:b:1.2\")\n    testImplementation(\"junit:junit:4\")\n    // api(\"no:no:1\")\n}\n");
        put(dir.path().join("gradle/libs.versions.toml"), "[versions]\nk = \"3.1\"\n[libraries]\none = { module = \"org.k:k\", version.ref = \"k\" }\n");
        put(dir.path().join("build.sbt"), "val v = \"0.9\"\nlibraryDependencies ++= Seq(\n  \"com.lihaoyi\" %% \"ujson\" % v,\n  \"org.t\" % \"t\" % \"1\" % Test)\n");
        assert_eq!(of_build(dir.path(), "3.9.0"), [jar("org.a", "b", "1.2"), jar("org.k", "k", "3.1"), jar("com.lihaoyi", "ujson_3", "0.9")]);
        assert_eq!(of_purl("pkg:maven/org.a/b@1.2?type=jar"), Some(jar("org.a", "b", "1.2")));
        assert!(numbers("1.10.0") > numbers("1.9.3") && numbers("2.0.0") > numbers("2.0.0-RC1"));
    }

    #[test]
    fn jars_come_from_every_cache_with_what_they_need() {
        let (dir, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let at = |path: &str| dir.path().join(path);
        let needs = "<project><dependencies><dependency><groupId>org.b</groupId><artifactId>b</artifactId><version>2</version></dependency></dependencies></project>";
        put(at("m2/org/a/a/1/a-1.jar"), "");
        put(at("m2/org/a/a/1/a-1.pom"), needs);
        put(at("gradle/org.b/b/2/0abc/b-2.jar"), "");
        put(at("sbt/scala-3.9.0/lib/scala3-compiler_3-3.9.0.jar"), "");
        put(at("sbt/scala-3.9.0/lib/scala3-library_3-3.9.0.jar"), "");
        put(at("sbt/scala-2.13.9/lib/scala-compiler.jar"), "");
        put(at("project/app/build.sbt"), "scalaVersion := \"3.8.1\"\nlibraryDependencies += \"org.a\" % \"a\" % \"1\"\nlibraryDependencies += \"org.c\" % \"c\" % \"3\"\n");
        put(at("project/app/target/scala-3.8.1/classes/A.class"), "");
        let caches = Caches { maven: vec![at("m2")], gradle: vec![at("gradle")], ivy: vec![], sbt: at("sbt") };
        let copied = jvm_from(&caches, &at("project"), "app", Language::Scala, false, Vec::new(), to.path()).unwrap();
        assert_eq!(copied, Copied { packages: 2, missing: vec!["org.c:c:3".into()] });
        for file in ["jars/a-1.jar", "jars/b-2.jar", "jars/scala3-library_3-3.9.0.jar", "compiler/scala3-compiler_3-3.9.0.jar", "classes/00/A.class"] {
            assert!(to.path().join(file).is_file(), "{file}");
        }
    }
}
