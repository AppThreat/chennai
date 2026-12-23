//! Which files of a project are somebody else's code.

use std::path::Path;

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
            || COPIED.contains(name)
            || (*name == "vendor"
                && root.is_some_and(|root| {
                    let vendor = directories[..=i].iter().fold(Path::new(root).to_path_buf(), |p, d| p.join(d));
                    VENDOR_MARKERS.iter().any(|m| vendor.join(m).exists())
                }))
    })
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
}
