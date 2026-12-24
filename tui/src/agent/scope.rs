//! Which files of a project are somebody else's code.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

/// Directories that package managers fill, wherever they are.
const INSTALLED: [&str; 7] =
    ["node_modules", "bower_components", "site-packages", "dist-packages", ".venv", "Pods", "Carthage"];
/// Directories for copies of other projects, by convention.
const COPIED: [&str; 5] = ["third_party", "third-party", "thirdparty", "3rdparty", "3rd_party"];
/// What a package manager leaves in a `vendor` directory. Without one of them, `vendor` can be the
/// project's own word for a seller.
const VENDOR_MARKERS: [&str; 5] = ["modules.txt", "autoload.php", "composer", "bundle", "cache"];

/// Whether `file`, relative to `root`, is in a dependency that is stored in the project.
pub fn is_dependency(root: Option<&str>, file: &str) -> bool {
    let parts: Vec<&str> = file.split(['/', '\\']).collect();
    let Some((_, directories)) = parts.split_last() else { return false };
    // A path outside the root says nothing about the project's own layout.
    if file.starts_with('/') || directories.contains(&"..") {
        return false;
    }
    directories.iter().enumerate().any(|(i, name)| {
        INSTALLED.contains(name)
            || (COPIED.contains(name)
                && !root.is_some_and(|root| (i + 1..=directories.len()).any(|n| is_own_module(root, &directories[..n]))))
            || (*name == "vendor"
                && root.is_some_and(|root| {
                    let vendor = directories[..=i].iter().fold(Path::new(root).to_path_buf(), |p, d| p.join(d));
                    VENDOR_MARKERS.iter().any(|m| vendor.join(m).exists())
                }))
    })
}

/// The part of the path of `file` that ends at a directory for copies of other projects.
pub fn copied_folder(file: &str) -> Option<&str> {
    let mut end = 0;
    for part in file.split_inclusive('/') {
        end += part.len();
        if COPIED.contains(&part.trim_end_matches('/')) && part.ends_with('/') {
            return Some(&file[..end - 1]);
        }
    }
    None
}

/// Whether a directory has a manifest that says that the project itself is its home: a Go module with
/// the directory at the end of its path, or a package that names the repository of the project.
fn is_own_module(root: &str, directories: &[&str]) -> bool {
    static KNOWN: LazyLock<Mutex<HashMap<PathBuf, bool>>> = LazyLock::new(Default::default);
    let path = directories.iter().fold(Path::new(root).to_path_buf(), |p, d| p.join(d));
    if let Some(known) = KNOWN.lock().unwrap().get(&path) {
        return *known;
    }
    let read = |name: &str| std::fs::read_to_string(path.join(name)).unwrap_or_default();
    let go = read("go.mod");
    let module = go.lines().find_map(|l| l.trim().strip_prefix("module ")).unwrap_or("").trim().trim_matches('"');
    let is_own = module.ends_with(&format!("/{}", directories.join("/")))
        || repository(Path::new(root)).is_some_and(|own| {
            let manifests = ["Cargo.toml", "package.json", "pyproject.toml", "composer.json", "pom.xml"].map(read);
            let names = |text: &str| text.lines().any(|l| l.contains(&own));
            module.contains(&own) || manifests.iter().any(|m| names(m))
        });
    KNOWN.lock().unwrap().insert(path, is_own);
    is_own
}

/// `/owner/name` of the repository that the clone in `root` comes from.
fn repository(root: &Path) -> Option<String> {
    let git = root.join(".git");
    let git = match std::fs::read_to_string(&git) {
        // A worktree names its own directory, which names the one of the repository.
        Ok(link) => {
            let own = root.join(link.trim().strip_prefix("gitdir: ")?);
            let common = std::fs::read_to_string(own.join("commondir")).ok()?;
            own.join(common.trim())
        }
        Err(_) => git,
    };
    let config = std::fs::read_to_string(git.join("config")).ok()?;
    let mut lines = config.lines().map(str::trim).skip_while(|l| *l != "[remote \"origin\"]").skip(1);
    let url = lines.find_map(|l| l.strip_prefix("url")?.trim_start().strip_prefix('='))?.trim();
    let mut parts = url.trim_end_matches('/').trim_end_matches(".git").rsplit(['/', ':']);
    let (name, owner) = (parts.next()?, parts.next()?);
    (!name.is_empty() && !owner.is_empty()).then(|| format!("/{owner}/{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_and_copied_code_is_a_dependency() {
        for file in ["node_modules/a/i.js", "web/node_modules/a/i.js", "env/lib/site-packages/x.py", "third_party/zlib/inflate.c"] {
            assert!(is_dependency(None, file), "{file}");
        }
        for file in ["src/a.js", "node_modules.js", "third_party.c", "src/vendor/list.py", "/x/node_modules/a.js", ""] {
            assert!(!is_dependency(None, file), "{file}");
        }
    }

    #[test]
    fn a_vendor_directory_needs_a_sign_of_a_package_manager() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("vendor/composer")).unwrap();
        std::fs::create_dir_all(dir.path().join("shop/vendor")).unwrap();
        let root = dir.path().to_str();
        assert!(is_dependency(root, "vendor/acme/a.php"));
        assert!(!is_dependency(root, "shop/vendor/a.php"));
    }

    #[test]
    fn a_module_of_the_project_is_no_copy() {
        let dir = tempfile::tempdir().unwrap();
        let write = |file: &str, text: &str| {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write("thirdparty/golem/go.mod", "module github.com/acme/tools/thirdparty/golem\n\ngo 1.27\n");
        write("thirdparty/other/go.mod", "module github.com/someone/other\n");
        write("thirdparty/cli/Cargo.toml", "[package]\nrepository = \"https://github.com/acme/tools\"\n");
        write("thirdparty/zlib/Cargo.toml", "[package]\nrepository = \"https://github.com/someone/zlib\"\n");
        write(".git/config", "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:acme/tools.git\n");
        let root = dir.path().to_str();
        for own in ["thirdparty/golem/internal/a.go", "thirdparty/cli/src/main.rs"] {
            assert!(!is_dependency(root, own), "{own}");
        }
        for copy in ["thirdparty/other/a.go", "thirdparty/zlib/src/lib.rs", "thirdparty/a.c"] {
            assert!(is_dependency(root, copy), "{copy}");
        }
        assert_eq!(copied_folder("a/thirdparty/zlib/x.c"), Some("a/thirdparty"));
        assert_eq!(copied_folder("a/thirdparty.c"), None);
    }
}
