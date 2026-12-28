//! Where a project uses its packages, from atom's `callsites` slice.
//!
//! The slice is made when something first asks for it, from a copy of the atom, because the engine
//! has the atom itself open. It is kept beside the reports until the atom changes.

use crate::agent::markdown::{clip, visible};
use crate::agent::seal;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use crate::shared::run::{self, Launch, Tool};

const SLICE: &str = "callsites.slices.json";
const MAX_SLICE_BYTES: u64 = 512 * 1024 * 1024;

/// The open atom, as the engine named it.
#[derive(Debug, Clone)]
pub struct AtomFile {
    pub path: PathBuf,
    pub language: String,
}

/// One use of something from outside the project.
#[derive(Debug, Clone, Deserialize)]
pub struct Use {
    pub file: String,
    #[serde(default)]
    pub line: i64,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub module: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub purl: Option<String>,
}

#[derive(Deserialize)]
struct Slice {
    callsites: Vec<Use>,
}

/// What to show of the uses.
#[derive(Debug, Default)]
pub struct Question<'a> {
    /// A module, a package name or a purl. A purl without a version covers every version.
    pub package: Option<&'a str>,
    /// A file, or the end of its path.
    pub file: Option<&'a str>,
    pub builtins: bool,
    pub limit: usize,
}

impl Use {
    /// The package when atom knows it, and the module as the code names it otherwise.
    fn owner(&self) -> &str {
        self.purl.as_deref().unwrap_or(&self.module)
    }

    pub fn is_of(&self, package: &str) -> bool {
        let package = package.trim();
        if package.starts_with("pkg:") {
            let bare = |purl: &str| purl.split(['?', '#']).next().unwrap_or(purl).to_ascii_lowercase();
            let (own, asked) = (self.purl.as_deref().map(bare), bare(package));
            return own.is_some_and(|own| {
                own == asked || (version_at(&asked).is_none() && own[..version_at(&own).unwrap_or(own.len())] == asked)
            });
        }
        let module = self.module.strip_prefix("node:").unwrap_or(&self.module);
        let below = |name: &str| {
            module.len() >= name.len()
                && module.is_char_boundary(name.len())
                && module[..name.len()].eq_ignore_ascii_case(name)
                && matches!(module[name.len()..].chars().next(), None | Some('/' | '.' | '\\' | ':'))
        };
        below(package) || self.purl.as_deref().is_some_and(|purl| {
            let name = &purl[purl.find('/').map_or(0, |i| i + 1)..version_at(purl).unwrap_or(purl.len())];
            let name = name.replace("%40", "@").to_ascii_lowercase();
            let asked = package.replace(':', "/").to_ascii_lowercase();
            name == asked || name.rsplit('/').next() == Some(asked.as_str())
        })
    }
}

/// Where the `@version` of a purl starts.
fn version_at(purl: &str) -> Option<usize> {
    let name = purl.rfind('/')?;
    purl.get(name + 2..)?.find('@').map(|i| name + 2 + i)
}

/// The uses of an earlier call for this atom, if it has not changed since.
pub fn saved(atom: &AtomFile, reports: &Path) -> Option<Vec<Use>> {
    let path = reports.join(SLICE);
    let changed = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    if changed(&path)? < changed(&atom.path)? {
        return None;
    }
    parse(&seal::read(&path)?).ok()
}

/// The uses for this atom, made with the atom CLI when they are not there yet. `copy_atom` writes a
/// copy of the atom to a path, which atom works on.
pub fn load(
    atom: &AtomFile,
    source: &Path,
    reports: &Path,
    copy_atom: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<Vec<Use>, String> {
    if let Some(uses) = saved(atom, reports) {
        return Ok(uses);
    }
    let work = run::temp_dir("uses").map_err(|e| e.to_string())?;
    let (copy, slice) = (work.path().join("copy.atom"), work.path().join(SLICE));
    copy_atom(&copy)?;

    let mut command = Launch::new(Tool::Atom, &super::find_atom()?);
    command.reads(source).writes(work.path());
    command.arg("callsites").arg("--reuse-atom").arg("-l").arg(&atom.language).arg("--no-build-tools");
    // With another SBOM atom builds the atom again, and must not read the cache for that.
    command.arg("--parse-report").arg(work.path().join("rebuild.parse.json"));
    let _cache = super::atom_cache::give(&mut command, source)?;
    command.arg("-o").arg(&copy).arg("-s").arg(&slice);
    if let Some(bom) = bom_for(source, reports) {
        command.arg("--bom-file").arg(&bom).reads(&bom);
    }
    let output = command
        .arg(source)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("atom did not start: {e}"))?;
    let made = std::fs::metadata(&slice).map(|m| m.len()).unwrap_or(0);
    if made == 0 {
        let said = [output.stderr, output.stdout].concat();
        let said = String::from_utf8_lossy(&said);
        let error = said.lines().find(|l| l.to_ascii_lowercase().contains("error")).unwrap_or("no slice was written");
        return Err(format!(
            "atom could not list the uses of packages ({})",
            clip(error, 200)
        ));
    }
    if made > MAX_SLICE_BYTES {
        return Err("the list of uses is larger than 512 MiB".into());
    }
    let text = std::fs::read_to_string(&slice).map_err(|e| e.to_string())?;
    let uses = parse(&text)?;
    if std::fs::create_dir_all(reports).is_ok() {
        let _ = seal::write(&reports.join(SLICE), &text);
    }
    Ok(uses)
}

fn parse(text: &str) -> Result<Vec<Use>, String> {
    serde_json::from_str::<Slice>(text)
        .map(|slice| slice.callsites)
        .map_err(|e| format!("the callsites slice cannot be read: {e}"))
}

/// The SBOM that an analysis of the project at `source` is made with: the one in the reports folder,
/// or else the one in the project.
/// The reports folder of a part of the project stands for that of the project, so that every step
/// of a scan has the same SBOM: atom builds an atom again when it gets another one.
pub fn bom_for(source: &Path, reports: &Path) -> Option<PathBuf> {
    let part = reports.parent().filter(|p| p.file_name().is_some_and(|n| n == "parts"));
    let reports = part.and_then(Path::parent).unwrap_or(reports);
    sbom(reports).or_else(|| sbom(source))
}

/// The SBOM that gives modules their package, which JavaScript and Python need.
pub fn sbom(dir: &Path) -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
            name.starts_with("sbom-") && name.ends_with(".cdx.json")
        })
        .collect();
    found.sort();
    found.into_iter().next()
}

/// How often each member of a package is used, the most used first.
pub fn members<'a>(uses: impl IntoIterator<Item = &'a Use>) -> Vec<(&'a str, usize)> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for u in uses {
        *counts.entry(if u.path.is_empty() { "(the module)" } else { &u.path }).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(name, n)| (std::cmp::Reverse(*n), *name));
    counts
}

/// The first members of a package, as `name (uses)`.
pub fn members_line<'a>(uses: impl IntoIterator<Item = &'a Use>, shown: usize) -> String {
    let members = members(uses);
    let mut names: Vec<String> =
        members.iter().take(shown).map(|(m, n)| format!("{} ({n})", clip(m, 80))).collect();
    if members.len() > shown {
        names.push(format!("and {} more", members.len() - shown));
    }
    names.join(", ")
}

pub fn describe(uses: &[Use], question: &Question) -> String {
    let limit = question.limit.max(1);
    let in_file = |u: &&Use| {
        question.file.is_none_or(|f| u.file == f || u.file.ends_with(&format!("/{}", f.trim_start_matches("./"))))
    };
    let chosen: Vec<&Use> = uses
        .iter()
        .filter(|u| question.package.is_none_or(|p| u.is_of(p)))
        .filter(in_file)
        // Someone who names a package wants it whether or not it is part of the language.
        .filter(|u| question.builtins || question.package.is_some() || !u.builtin)
        .collect();
    if chosen.is_empty() {
        return "No use found. The slice lists only uses that atom could resolve to an import, so \
                reflection, generated code and files that did not parse can still use the package."
            .into();
    }
    let mut out = Vec::new();
    if question.package.is_none() && question.file.is_none() {
        let mut packages: BTreeMap<&str, Vec<&Use>> = BTreeMap::new();
        for u in &chosen {
            packages.entry(u.owner()).or_default().push(u);
        }
        let mut packages: Vec<_> = packages.into_iter().collect();
        packages.sort_by_key(|(name, uses)| (std::cmp::Reverse(uses.len()), *name));
        out.push(format!("{} packages or modules, {} uses.", packages.len(), chosen.len()));
        for (name, uses) in packages.iter().take(limit) {
            let files: BTreeSet<&str> = uses.iter().map(|u| u.file.as_str()).collect();
            let members = members_line(uses.iter().copied(), 5);
            out.push(format!("- {}: {} uses in {} files: {members}", clip(name, 160), uses.len(), files.len()));
        }
        if packages.len() > limit {
            out.push(format!("({} more; raise limit)", packages.len() - limit));
        }
        return lines(&out);
    }
    out.push(format!("{} uses. Members: {}.", chosen.len(), members_line(chosen.iter().copied(), 40)));
    for u in chosen.iter().take(limit) {
        let member = if u.path.is_empty() { String::new() } else { format!(" {}", clip(&u.path, 80)) };
        let method = if u.method.is_empty() { String::new() } else { format!(" in {}", clip(&u.method, 120)) };
        out.push(format!("- {}:{} {} {}{member}{method}", clip(&u.file, 200), u.line, clip(&u.kind, 20), clip(u.owner(), 160)));
    }
    if chosen.len() > limit {
        out.push(format!("({} more; raise limit, or name a file)", chosen.len() - limit));
    }
    lines(&out)
}

fn lines(out: &[String]) -> String {
    out.iter().map(|line| visible(line)).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_part_of_a_project_uses_the_bom_that_the_first_analysis_used() {
        let dir = tempfile::tempdir().unwrap();
        let (project, reports) = (dir.path(), dir.path().join("out"));
        let part = reports.join("parts").join("python");
        std::fs::create_dir_all(&part).unwrap();
        for bom in [project.join("sbom-a.cdx.json"), reports.join("sbom-a.cdx.json")] {
            std::fs::write(bom, "{}").unwrap();
        }
        assert_eq!(super::bom_for(project, &part), super::bom_for(project, &reports));
    }

    use super::*;

    const FIXTURE: &str = r#"{"callsites":[
        {"file":"app.js","line":4,"col":12,"method":"program","module":"express","path":"","kind":"call","via":"binding","resolvedMethod":"","builtin":false,"declaringModule":"","purl":"pkg:npm/express@4.18.2"},
        {"file":"src/v.js","line":5,"col":38,"method":"view","module":"lodash","path":"template","kind":"call","via":"binding","resolvedMethod":"","builtin":false,"declaringModule":"","purl":"pkg:npm/lodash@4.17.20"},
        {"file":"src/v.js","line":9,"col":3,"method":"view","module":"lodash/fp","path":"merge","kind":"call","via":"binding","resolvedMethod":"","builtin":false,"declaringModule":""},
        {"file":"src/v.js","line":11,"col":3,"method":"","module":"@angular/core","path":"Component","kind":"decorator","via":"name","resolvedMethod":"","builtin":false,"declaringModule":"","purl":"pkg:npm/%40angular/core@17.0.0"},
        {"file":"A.java","line":3,"col":3,"method":"A.f","module":"org.apache.commons.text.StringSubstitutor","path":"replace","kind":"call","via":"type","resolvedMethod":"","builtin":false,"declaringModule":"","purl":"pkg:maven/org.apache.commons/commons-text@1.9?type=jar"},
        {"file":"run.py","line":2,"col":3,"method":"","module":"subprocess","path":"run","kind":"call","via":"binding","resolvedMethod":"","builtin":true,"declaringModule":""}
    ]}"#;

    fn count(package: &str) -> usize {
        parse(FIXTURE).unwrap().iter().filter(|u| u.is_of(package)).count()
    }

    #[test]
    fn a_package_is_found_by_module_name_and_purl() {
        assert_eq!(count("lodash"), 2);
        assert_eq!(count("pkg:npm/lodash"), 1);
        assert_eq!(count("pkg:npm/lodash@4.17.20"), 1);
        assert_eq!(count("pkg:npm/lodash@4.17.21"), 0);
        assert_eq!(count("lod"), 0);
        assert_eq!(count("@angular/core"), 1);
        assert_eq!(count("pkg:npm/%40angular/core"), 1);
        assert_eq!(count("commons-text"), 1);
        assert_eq!(count("org.apache.commons:commons-text"), 1);
        assert_eq!(count("org.apache.commons.text"), 1);
        assert_eq!(count("pkg:maven/org.apache.commons/commons-text@1.9"), 1);
    }

    #[test]
    fn the_answer_depends_on_what_is_asked() {
        let uses = parse(FIXTURE).unwrap();
        let ask = |package, file, builtins| {
            describe(&uses, &Question { package, file, builtins, limit: 10 })
        };
        let all = ask(None, None, false);
        assert!(all.starts_with("5 packages or modules, 5 uses."), "{all}");
        assert!(all.contains("- pkg:npm/lodash@4.17.20: 1 uses in 1 files: template (1)"), "{all}");
        assert!(!all.contains("subprocess") && ask(None, None, true).contains("subprocess"));
        assert!(ask(Some("subprocess"), None, false).contains("run.py:2 call subprocess run"));
        let file = ask(None, Some("v.js"), false);
        assert!(file.starts_with("3 uses.") && file.contains("src/v.js:5"), "{file}");
        assert!(ask(Some("left-pad"), None, false).starts_with("No use found"));
        let short = describe(&uses, &Question { file: Some("v.js"), limit: 1, ..Default::default() });
        assert!(short.ends_with("(2 more; raise limit, or name a file)"));
    }

    #[test]
    fn a_saved_slice_counts_only_for_an_unchanged_atom_and_with_a_seal() {
        let dir = tempfile::tempdir().unwrap();
        let atom = AtomFile { path: dir.path().join("app.atom"), language: "JSSRC".into() };
        std::fs::write(&atom.path, "a").unwrap();
        std::fs::write(dir.path().join(SLICE), FIXTURE).unwrap();
        assert!(saved(&atom, dir.path()).is_none(), "shipped by the project");
        seal::write(&dir.path().join(SLICE), FIXTURE).unwrap();
        assert_eq!(saved(&atom, dir.path()).unwrap().len(), 6);
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        std::fs::File::options().write(true).open(&atom.path).unwrap().set_modified(later).unwrap();
        assert!(saved(&atom, dir.path()).is_none());
    }

    /// Needs the atom CLI, so it runs only when asked for.
    #[test]
    #[ignore]
    fn atom_lists_the_uses_of_a_project() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"t","version":"1.0.0"}"#).unwrap();
        std::fs::write(
            dir.path().join("app.js"),
            "const _ = require('lodash');\nmodule.exports = (t) => _.template(t)({});\n",
        )
        .unwrap();
        let path = crate::bom::generate_atom(dir.path(), &dir.path().join("app.atom"), "js", dir.path()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let atom = AtomFile { path: path.clone(), language: "JSSRC".into() };
        let uses = load(&atom, dir.path(), &dir.path().join("reports"), |to| {
            std::fs::copy(&path, to).map(drop).map_err(|e| e.to_string())
        })
        .unwrap();
        assert!(uses.iter().any(|u| u.is_of("lodash") && u.path == "template" && u.line == 2), "{uses:?}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "the open atom is left alone");
        assert!(saved(&atom, &dir.path().join("reports")).is_some());
    }
}
