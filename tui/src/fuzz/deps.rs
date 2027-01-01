//! The packages that a build needs, from the caches of the host.
//!
//! The container has no network, and it is not shown the caches, which hold what the person uses
//! elsewhere. Only the packages that the lock file of the project names are copied.

use crate::shared::environment::var_os;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// What was copied, and what was not there.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Copied {
    pub packages: usize,
    pub missing: Vec<String>,
}

/// A name in the module cache of Go, where an upper-case letter is `!` and the lower-case one.
fn escaped(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn plain(name: &str) -> bool {
    !name.is_empty()
        && !name.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_./+~".contains(c))
}

fn go_cache() -> Option<PathBuf> {
    let named = var_os("GOMODCACHE").map(PathBuf::from);
    let path = || var_os("GOPATH").and_then(|p| std::env::split_paths(&p).next()).map(|p| p.join("pkg/mod"));
    let home = || std::env::home_dir().map(|h| h.join("go/pkg/mod"));
    named.or_else(path).or_else(home).filter(|p| p.is_dir())
}

/// Copy the modules that `go.sum` names into `to`, laid out as a module proxy.
pub fn go(sum: &str, to: &Path) -> Result<Copied, String> {
    go_from(go_cache().as_deref(), sum, to)
}

fn go_from(cache: Option<&Path>, sum: &str, to: &Path) -> Result<Copied, String> {
    let mut wanted: BTreeMap<(String, String), bool> = BTreeMap::new();
    for line in sum.lines() {
        let mut words = line.split_whitespace();
        let (Some(module), Some(version)) = (words.next(), words.next()) else { continue };
        let (version, whole) = match version.strip_suffix("/go.mod") {
            Some(version) => (version, false),
            None => (version, true),
        };
        if plain(module) && plain(version) {
            *wanted.entry((module.into(), version.into())).or_default() |= whole;
        }
    }
    let mut out = Copied::default();
    for ((module, version), whole) in wanted {
        let folder = PathBuf::from(escaped(&module)).join("@v");
        let from = cache.map(|c| c.join("cache/download").join(&folder));
        let mut got = false;
        for ending in ["info", "mod", "zip"] {
            let name = format!("{}.{ending}", escaped(&version));
            let Some(file) = from.as_ref().map(|f| f.join(&name)).filter(|f| f.is_file()) else { continue };
            std::fs::create_dir_all(to.join(&folder)).map_err(|e| e.to_string())?;
            std::fs::copy(&file, to.join(&folder).join(&name)).map_err(|e| format!("{}: {e}", file.display()))?;
            got |= ending == "zip" || (!whole && ending == "mod");
        }
        out.packages += usize::from(got);
        // Many versions that go.sum names are not built, so a missing one matters only when the build
        // fails.
        if whole && !got {
            out.missing.push(format!("{module}@{version}"));
        }
    }
    Ok(out)
}

/// The crates of a lock file that come from a registry, with their checksums.
pub fn crates(lock: &str) -> Vec<(String, String, String)> {
    let Ok(lock) = lock.parse::<toml::Table>() else { return Vec::new() };
    let packages = lock.get("package").and_then(|p| p.as_array()).cloned().unwrap_or_default();
    packages
        .iter()
        .filter_map(|p| {
            let text = |key: &str| p.get(key).and_then(|v| v.as_str()).map(String::from);
            let sum = text("checksum").filter(|c| c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit()))?;
            Some((text("name")?, text("version")?, sum))
        })
        .filter(|(name, version, _)| plain(name) && plain(version) && !name.contains('/') && !version.contains('/'))
        .collect()
}

/// Copy the crates that the lock file names into `to`. They are unpacked in the container.
pub fn rust(lock: &str, to: &Path) -> Result<Copied, String> {
    let home = var_os("CARGO_HOME").map(PathBuf::from).or_else(|| std::env::home_dir().map(|h| h.join(".cargo")));
    rust_from(home.as_deref(), lock, to)
}

fn rust_from(home: Option<&Path>, lock: &str, to: &Path) -> Result<Copied, String> {
    let registries: Vec<PathBuf> = home
        .map(|h| h.join("registry/cache"))
        .and_then(|c| std::fs::read_dir(c).ok())
        .map(|found| found.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    let mut out = Copied::default();
    let mut sums = String::new();
    std::fs::create_dir_all(to).map_err(|e| e.to_string())?;
    for (name, version, sum) in crates(lock) {
        let file = format!("{name}-{version}.crate");
        match registries.iter().map(|r| r.join(&file)).find(|f| f.is_file()) {
            Some(from) => {
                std::fs::copy(&from, to.join(&file)).map_err(|e| format!("{}: {e}", from.display()))?;
                sums.push_str(&format!("{name}-{version} {sum}\n"));
                out.packages += 1;
            }
            None => out.missing.push(format!("{name} {version}")),
        }
    }
    std::fs::write(to.join("sums"), sums).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Unpacks the crates into a folder that cargo takes for a registry.
pub const UNPACK_CRATES: &str = r#"mkdir -p /work/crates
while read -r name sum; do
  [ -d "/work/crates/$name" ] && continue
  tar -xzf "/work/packages/$name.crate" -C /work/crates
  printf '{"files":{},"package":"%s"}' "$sum" > "/work/crates/$name/.cargo-checksum.json"
done < /work/packages/sums
mkdir -p /work/.cargo
printf '[source.crates-io]\nreplace-with = "copied"\n[source.copied]\ndirectory = "/work/crates"\n' > /work/.cargo/config.toml
"#;

/// The most that the packages of Node may take together, and one of them alone. Larger ones hold
/// programs for a system, which a reader of input does not need.
const MOST_NODE: u64 = 400 << 20;
const MOST_PACKAGE: u64 = 60 << 20;

/// Copy the installed packages that the `package.json` in `directory` names, and what those need, to
/// the same place in the copy of the project at `to`. `all` also takes those for development.
///
/// npm, pnpm and Deno lay `node_modules` out in different ways, with links. The layout is kept, and no
/// link that leaves the project is followed.
pub fn node(project: &Path, directory: &str, to: &Path, all: bool) -> Result<Copied, String> {
    let root = project.canonicalize().map_err(|e| format!("{}: {e}", project.display()))?;
    let mut out = Copied::default();
    let mut open = vec![(root.join(directory), true)];
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut total = 0;
    while let Some((package, is_first)) = open.pop() {
        let Some(manifest) = manifest(&package) else { continue };
        let names = |key: &str| manifest[key].as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
        let optional: BTreeSet<String> = names("optionalDependencies").into_iter().chain(names("peerDependencies")).collect();
        let mut wanted: BTreeSet<String> = names("dependencies").into_iter().collect();
        wanted.extend(optional.iter().cloned());
        if is_first && all {
            wanted.extend(names("devDependencies"));
        }
        for name in wanted.into_iter().filter(|n| plain(n.trim_start_matches('@')) && n.matches('/').count() <= 1) {
            let above = package.ancestors().take_while(|a| a.starts_with(&root)).filter(|a| !a.ends_with("node_modules"));
            let place = above.map(|a| a.join("node_modules").join(&name)).find(|p| p.symlink_metadata().is_ok());
            let found = place.as_ref().and_then(|p| p.canonicalize().ok()).filter(|p| p.starts_with(&root) && p.is_dir());
            let (Some(place), Some(found)) = (place, found) else {
                if !optional.contains(&name) {
                    out.missing.push(name);
                }
                continue;
            };
            let inside = |path: &Path| path.strip_prefix(&root).map(|p| to.join(p)).map_err(|e| e.to_string());
            if seen.contains(&found) {
                link(&place, &found, &inside(&place)?)?;
                continue;
            }
            let here = self::manifest(&found).unwrap_or_default();
            let size = if found.components().any(|c| c.as_os_str() == "node_modules") { size_of(&found) } else { 0 };
            if !for_linux(&here) || size > MOST_PACKAGE || total + size > MOST_NODE {
                out.missing.push(name);
                continue;
            }
            seen.insert(found.clone());
            total += size;
            // A package of the project itself came with its source.
            if size > 0 {
                copy_package(&found, &inside(&found)?)?;
            }
            link(&place, &found, &inside(&place)?)?;
            out.packages += 1;
            open.push((found, false));
        }
    }
    out.missing.sort();
    out.missing.dedup();
    Ok(out)
}

fn manifest(package: &Path) -> Option<serde_json::Value> {
    let bytes = super::store::read_back(&package.join("package.json"), 4 << 20).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Whether a package says that it is for another system only.
fn for_linux(manifest: &serde_json::Value) -> bool {
    let Some(list) = manifest["os"].as_array().filter(|l| !l.is_empty()) else { return true };
    let has = |name: &str| list.iter().any(|v| v.as_str() == Some(name));
    has("linux") || (!has("!linux") && list.iter().all(|v| v.as_str().is_some_and(|s| s.starts_with('!'))))
}

/// The files of a package without those of the packages below it, and without links.
fn package_files(package: &Path) -> Vec<(PathBuf, u64)> {
    let (mut out, mut open) = (Vec::new(), vec![package.to_path_buf()]);
    while let Some(folder) = open.pop() {
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            let Ok(metadata) = entry.metadata() else { continue };
            if metadata.is_dir() && entry.file_name() != "node_modules" {
                open.push(entry.path());
            } else if metadata.is_file() {
                out.push((entry.path(), metadata.len()));
            }
        }
    }
    out
}

fn size_of(package: &Path) -> u64 {
    package_files(package).iter().map(|(_, size)| size).sum::<u64>().max(1)
}

fn copy_package(from: &Path, to: &Path) -> Result<(), String> {
    for (file, _) in package_files(from) {
        let path = to.join(file.strip_prefix(from).unwrap_or(&file));
        std::fs::create_dir_all(path.parent().unwrap_or(to)).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::copy(&file, &path).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    Ok(())
}

/// Make the link that `place` is, when it is one, at `to` in the copy.
fn link(place: &Path, found: &Path, to: &Path) -> Result<(), String> {
    let parent = place.parent().and_then(|p| p.canonicalize().ok());
    let (Some(parent), Some(name)) = (parent, place.file_name()) else { return Ok(()) };
    if parent.join(name) == *found || to.symlink_metadata().is_ok() {
        return Ok(());
    }
    let shared = parent.components().zip(found.components()).take_while(|(a, b)| a == b).count();
    let up = parent.components().skip(shared).map(|_| "..");
    let target: PathBuf = up.map(PathBuf::from).chain(found.components().skip(shared).map(|c| PathBuf::from(c.as_os_str()))).collect();
    std::fs::create_dir_all(to.parent().unwrap_or(to)).map_err(|e| format!("{}: {e}", to.display()))?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, to).map_err(|e| format!("{}: {e}", to.display()))?;
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(&target, to).map_err(|e| format!("{}: {e}", to.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_modules_of_the_lock_file_are_copied() {
        let (cache, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let at = cache.path().join("cache/download/github.com/!acme/a/@v");
        std::fs::create_dir_all(&at).unwrap();
        for name in ["v1.0.0.info", "v1.0.0.mod", "v1.0.0.zip", "v2.0.0.zip"] {
            std::fs::write(at.join(name), name).unwrap();
        }
        let sum = "github.com/Acme/a v1.0.0 h1:x\ngithub.com/Acme/a v1.0.0/go.mod h1:y\nexample.com/b v0.1.0 h1:z\n\
                   ../../etc v1 h1:q\n";
        let copied = go_from(Some(cache.path()), sum, to.path()).unwrap();
        assert_eq!(copied, Copied { packages: 1, missing: vec!["example.com/b@v0.1.0".into()] });
        let there = to.path().join("github.com/!acme/a/@v");
        assert!(there.join("v1.0.0.zip").is_file() && !there.join("v2.0.0.zip").exists());
    }

    #[test]
    fn crates_of_a_lock_file() {
        let (home, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let at = home.path().join("registry/cache/index");
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join("a-1.0.0.crate"), "x").unwrap();
        let sum = "a".repeat(64);
        let lock = format!(
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nchecksum = \"{sum}\"\n[[package]]\nname = \"b\"\nversion = \"2.0.0\"\n\
             checksum = \"{sum}\"\n[[package]]\nname = \"own\"\nversion = \"0.1.0\"\n[[package]]\nname = \"../x\"\nversion = \"1\"\n\
             checksum = \"{sum}\"\n"
        );
        let copied = rust_from(Some(home.path()), &lock, to.path()).unwrap();
        assert_eq!(copied, Copied { packages: 1, missing: vec!["b 2.0.0".into()] });
        assert_eq!(std::fs::read_to_string(to.path().join("sums")).unwrap(), format!("a-1.0.0 {sum}\n"));
    }

    #[cfg(unix)]
    #[test]
    fn installed_packages_keep_their_layout_and_links_stay_inside() {
        use std::os::unix::fs::symlink;
        let (dir, other, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let put = |path: &str, text: &str| {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        put("package.json", r#"{"dependencies":{"a":"1","@s/b":"1","far":"1","gone":"1"},"devDependencies":{"tool":"1"},"optionalDependencies":{"mac":"1"}}"#);
        put("node_modules/.pnpm/a@1.0.0/node_modules/a/package.json", r#"{"dependencies":{"c":"1"}}"#);
        put("node_modules/.pnpm/a@1.0.0/node_modules/a/index.js", "1");
        put("node_modules/.pnpm/c@2.0.0/node_modules/c/package.json", "{}");
        put("node_modules/@s/b/package.json", "{}");
        put("node_modules/tool/package.json", "{}");
        put("node_modules/mac/package.json", r#"{"os":["darwin"]}"#);
        symlink(".pnpm/a@1.0.0/node_modules/a", dir.path().join("node_modules/a")).unwrap();
        symlink("../../c@2.0.0/node_modules/c", dir.path().join("node_modules/.pnpm/a@1.0.0/node_modules/c")).unwrap();
        std::fs::write(other.path().join("package.json"), "{}").unwrap();
        symlink(other.path(), dir.path().join("node_modules/far")).unwrap();

        let copied = node(dir.path(), "", to.path(), false).unwrap();
        assert_eq!(copied, Copied { packages: 3, missing: vec!["far".into(), "gone".into(), "mac".into()] });
        assert!(to.path().join("node_modules/a/index.js").is_file());
        assert!(to.path().join("node_modules/.pnpm/a@1.0.0/node_modules/c/package.json").is_file());
        assert!(!to.path().join("node_modules/tool").exists() && to.path().join("node_modules/far").symlink_metadata().is_err());
        let to = tempfile::tempdir().unwrap();
        assert_eq!(node(dir.path(), "", to.path(), true).unwrap().packages, 4);
    }
}
