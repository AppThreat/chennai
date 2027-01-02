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

pub(super) fn plain(name: &str) -> bool {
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
pub(super) const MOST_NODE: u64 = 400 << 20;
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

// ---------------------------------------------------------------------------
// Packages that are installed as files: Python, PHP and Ruby
// ---------------------------------------------------------------------------

/// Copy `from` to `to` without links, and without what only speeds up a start. Returns its size.
pub(super) fn copy_tree(from: &Path, to: &Path, most: u64) -> Result<Option<u64>, String> {
    let (mut files, mut sum, mut open) = (Vec::new(), 0, vec![from.to_path_buf()]);
    while let Some(folder) = open.pop() {
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            let Ok(metadata) = entry.metadata() else { continue };
            if metadata.is_dir() && entry.file_name() != "__pycache__" && entry.file_name() != ".git" {
                open.push(entry.path());
            } else if metadata.is_file() {
                sum += metadata.len();
                files.push(entry.path());
            }
        }
        if sum > most {
            return Ok(None);
        }
    }
    for file in files {
        let path = to.join(file.strip_prefix(from).unwrap_or(&file));
        std::fs::create_dir_all(path.parent().unwrap_or(to)).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::copy(&file, &path).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    Ok(Some(sum))
}

pub(super) fn folders(below: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(below).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    out.sort();
    out
}

/// The folder and those above it, up to the project.
pub(super) fn upwards(project: &Path, directory: &str) -> Vec<PathBuf> {
    let own = project.join(directory);
    own.ancestors().take_while(|a| a.starts_with(project)).map(Path::to_path_buf).collect()
}

/// The name of a package of Python in the one form that stands for all.
fn normal(name: &str) -> String {
    name.trim().to_lowercase().replace(['_', '.'], "-")
}

/// The names that the project asks for, of a requirements file or of `pyproject.toml`.
fn python_wants(folder: &Path) -> Vec<String> {
    let read = |name: &str| super::store::read_back(&folder.join(name), 4 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let bare = |line: &str| {
        let name: String = line.trim().chars().take_while(|c| c.is_alphanumeric() || "-_.".contains(*c)).collect();
        // Needed only on another system, or only for an extra.
        (!name.is_empty() && !line.contains("sys_platform") && !line.contains("extra ==")).then(|| normal(&name))
    };
    let mut out: Vec<String> = read("requirements.txt").lines().filter(|l| !l.trim_start().starts_with(['#', '-'])).filter_map(bare).collect();
    if let Ok(table) = read("pyproject.toml").parse::<toml::Table>() {
        let listed = table.get("project").and_then(|p| p.get("dependencies")).and_then(|d| d.as_array());
        out.extend(listed.into_iter().flatten().filter_map(|d| d.as_str()).filter_map(bare));
        let poetry = table.get("tool").and_then(|t| t.get("poetry")).and_then(|p| p.get("dependencies")).and_then(|d| d.as_table());
        out.extend(poetry.into_iter().flat_map(|t| t.keys()).filter(|k| *k != "python").map(|k| normal(k)));
    }
    out
}

/// A virtual environment for the container, beside the one for a computer with another system.
const LINUX_VENV: &str = ".venv-linux";

/// Copy the packages of the virtual environment of the project to `packages/site`.
pub fn python(project: &Path, directory: &str, packages: &Path) -> Result<Copied, String> {
    let mut out = Copied::default();
    let named = var_os("VIRTUAL_ENV").map(PathBuf::from);
    let above = upwards(project, directory);
    let environments = above.iter().flat_map(|a| [LINUX_VENV, ".venv", "venv", "env"].map(|n| a.join(n))).chain(named);
    let site = environments
        .flat_map(|e| folders(&e.join("lib")).into_iter().map(|l| l.join("site-packages")).chain([e.join("Lib/site-packages")]).collect::<Vec<_>>())
        .find(|s| s.is_dir());
    let (mut there, mut total) = (BTreeSet::new(), 0);
    if let Some(site) = site {
        for entry in std::fs::read_dir(&site).map_err(|e| format!("{}: {e}", site.display()))?.flatten() {
            let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
            if let Some(known) = name.strip_suffix(".dist-info") {
                there.insert(normal(known.rsplit_once('-').map_or(known, |(n, _)| n)));
            }
            if matches!(name.as_str(), "pip" | "__pycache__" | "wheel") || name.ends_with(".pth") {
                continue;
            }
            let to = packages.join("site").join(&name);
            if path.is_dir() {
                match copy_tree(&path, &to, MOST_PACKAGE.min(MOST_NODE - total))? {
                    Some(size) => total += size,
                    None => out.missing.push(format!("{name} (too large)")),
                }
                let other = |p: &Path| p.extension().is_some_and(|e| e == "so" || e == "pyd" || e == "dylib");
                let here = package_files(&path).into_iter().any(|(p, _)| other(&p) && !p.to_string_lossy().contains("linux"));
                if here && !cfg!(target_os = "linux") {
                    out.missing.push(format!("{name} (it has a part for another system, and one for Linux can be in {LINUX_VENV})"));
                }
                out.packages += usize::from(name.ends_with(".dist-info"));
            } else if path.is_file() && name.ends_with(".py") {
                std::fs::create_dir_all(packages.join("site")).map_err(|e| e.to_string())?;
                std::fs::copy(&path, &to).map_err(|e| format!("{}: {e}", path.display()))?;
            }
        }
    }
    let wanted = above.iter().map(|a| python_wants(a)).find(|w| !w.is_empty()).unwrap_or_default();
    out.missing.extend(wanted.into_iter().filter(|w| !there.contains(w)));
    out.missing.sort();
    out.missing.dedup();
    Ok(out)
}

/// Copy the `vendor` folder that Composer made to the copy of the project at `to`.
pub fn php(project: &Path, directory: &str, to: &Path) -> Result<Copied, String> {
    let mut out = Copied::default();
    let (from, to) = (project.join(directory).join("vendor"), to.join(directory).join("vendor"));
    let manifest = super::store::read_back(&project.join(directory).join("composer.json"), 4 << 20).unwrap_or_default();
    let manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap_or_default();
    let wanted = manifest["require"].as_object().map(|o| o.keys().filter(|k| k.contains('/')).cloned().collect::<Vec<_>>()).unwrap_or_default();
    if from.is_dir() {
        // Composer loads files by lists that name them all, so it is copied whole or not at all.
        match copy_tree(&from, &to, MOST_NODE)? {
            Some(_) => out.packages = folders(&from).iter().filter(|f| !f.ends_with("bin") && !f.ends_with("composer")).map(|f| folders(f).len()).sum(),
            None => out.missing.push("vendor (too large)".into()),
        }
    }
    out.missing.extend(wanted.into_iter().filter(|w| !from.join(w).is_dir()));
    Ok(out)
}

/// The folders on this computer that hold gems.
fn gem_folders(above: &[PathBuf]) -> Vec<PathBuf> {
    let home = std::env::home_dir().unwrap_or_default();
    let mut all: Vec<PathBuf> = var_os("GEM_HOME").map(PathBuf::from).into_iter().collect();
    let mut versions: Vec<PathBuf> = above.iter().map(|a| a.join("vendor/bundle/ruby")).collect();
    versions.extend([".gem/ruby", ".local/share/gem/ruby", ".bundle/ruby", ".rvm/gems"].map(|p| home.join(p)));
    versions.extend(["/opt/homebrew/lib/ruby/gems", "/usr/local/lib/ruby/gems", "/var/lib/gems"].map(PathBuf::from));
    for tool in [".rbenv/versions", ".rubies", ".asdf/installs/ruby", ".local/share/mise/installs/ruby"] {
        versions.extend(folders(&home.join(tool)).into_iter().map(|v| v.join("lib/ruby/gems")));
    }
    all.extend(versions.iter().flat_map(|v| folders(v)));
    all.into_iter().map(|f| f.join("gems")).filter(|f| f.is_dir()).collect()
}

/// Copy the gems that `Gemfile.lock` names to `packages/gems`.
pub fn ruby(project: &Path, directory: &str, packages: &Path) -> Result<Copied, String> {
    let above = upwards(project, directory);
    let lock = above.iter().find_map(|a| super::store::read_back(&a.join("Gemfile.lock"), 4 << 20).ok()).unwrap_or_default();
    ruby_from(&gem_folders(&above), &String::from_utf8_lossy(&lock), packages)
}

fn ruby_from(places: &[PathBuf], lock: &str, packages: &Path) -> Result<Copied, String> {
    let (mut out, mut total) = (Copied::default(), 0);
    for line in lock.lines() {
        // `    name (1.2.3)`. What it needs itself is deeper.
        let Some(spec) = line.strip_prefix("    ").filter(|l| !l.starts_with(' ')) else { continue };
        let Some((name, version)) = spec.trim_end().strip_suffix(')').and_then(|s| s.split_once(" (")) else { continue };
        let whole = format!("{name}-{version}");
        if !plain(&whole) || whole.contains('/') || version.contains("darwin") || out.missing.contains(&whole) {
            continue;
        }
        match places.iter().map(|p| p.join(&whole)).find(|p| p.is_dir()) {
            Some(from) => {
                match copy_tree(&from, &packages.join("gems").join(&whole), MOST_PACKAGE.min(MOST_NODE - total))? {
                    Some(size) => total += size,
                    None => out.missing.push(format!("{whole} (too large)")),
                }
                out.packages += 1;
                if from.join("ext").is_dir() {
                    out.missing.push(format!("{whole} (it has a part that is built for each system)"));
                }
            }
            None => out.missing.push(whole),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn installed_packages_of_python_php_and_ruby() {
        let (dir, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let at = |path: &str| dir.path().join(path);
        put(at("app/pyproject.toml"), "[project]\ndependencies = [\"Ruamel.Yaml>=1\", \"gone==2\", \"win; sys_platform == 'win32'\"]\n");
        put(at(".venv/lib/python3.14/site-packages/ruamel_yaml-1.0.dist-info/METADATA"), "");
        put(at(".venv/lib/python3.14/site-packages/ruamel/yaml.py"), "x = 1");
        put(at(".venv/lib/python3.14/site-packages/six.py"), "");
        put(at(".venv/lib/python3.14/site-packages/pip/main.py"), "");
        let copied = python(dir.path(), "app", to.path()).unwrap();
        assert_eq!(copied, Copied { packages: 1, missing: vec!["gone".into()] });
        // One that was made for the container comes first.
        put(at(".venv-linux/lib/python3.14/site-packages/gone-2.dist-info/METADATA"), "");
        put(at(".venv-linux/lib/python3.14/site-packages/gone/part.cpython-314-aarch64-linux-gnu.so"), "");
        let linux = tempfile::tempdir().unwrap();
        assert_eq!(python(dir.path(), "app", linux.path()).unwrap(), Copied { packages: 1, missing: vec!["ruamel-yaml".into()] });
        assert!(to.path().join("site/ruamel/yaml.py").is_file() && to.path().join("site/six.py").is_file() && !to.path().join("site/pip").exists());

        put(at("web/composer.json"), "{\"require\": {\"php\": \"^8\", \"acme/a\": \"1\", \"acme/b\": \"1\"}}");
        put(at("web/vendor/acme/a/A.php"), "");
        put(at("web/vendor/autoload.php"), "");
        assert_eq!(php(dir.path(), "web", to.path()).unwrap(), Copied { packages: 1, missing: vec!["acme/b".into()] });
        assert!(to.path().join("web/vendor/autoload.php").is_file());

        put(at("gems/rack-3.0.0/lib/rack.rb"), "");
        let lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n      webrick (>= 1)\n    ../x (1)\n    puma (6.0.0)\n\nDEPENDENCIES\n  rack\n";
        let copied = ruby_from(&[at("gems")], lock, to.path()).unwrap();
        assert_eq!(copied, Copied { packages: 1, missing: vec!["puma-6.0.0".into()] });
        assert!(to.path().join("gems/rack-3.0.0/lib/rack.rb").is_file());
    }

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
