//! The command that applies a patch, written so that it can be pasted into a shell.

use std::path::{Path, PathBuf};

/// The folder of the git repository that `root` is in.
fn repository(root: &Path) -> Option<PathBuf> {
    root.ancestors().find(|folder| folder.join(".git").symlink_metadata().is_ok()).map(Path::to_path_buf)
}

/// `word` as one argument of a shell. Names with control characters or characters that are not
/// seen are refused, because what is pasted has to be what is read.
pub(crate) fn quoted(word: &str, windows: bool) -> Result<String, String> {
    if crate::agent::markdown::visible(word) != word || word.chars().any(char::is_control) {
        return Err("A path has characters that are not seen, so no command is written for it.".into());
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./=".contains(c) || (windows && "\\:".contains(c));
    if !word.is_empty() && word.chars().all(plain) {
        return Ok(word.into());
    }
    if !windows {
        return Ok(format!("'{}'", word.replace('\'', r"'\''")));
    }
    // The command can be pasted into cmd or PowerShell, and only double quotes are quotes for
    // both. What one of them reads within those has no form that is safe in the other. For
    // PowerShell the curved double quotes are quotes too.
    if word.contains(['%', '$', '`', '"', '!', '\u{201c}', '\u{201d}', '\u{201e}']) {
        return Err("A path has characters that a shell of Windows reads, so no command is written for it.".into());
    }
    Ok(format!("\"{word}\""))
}

/// `git apply` of `patch` to the project in `root`, which works from any folder. A project that is
/// a folder of a larger repository needs the folder named, or git leaves its files out silently.
pub fn apply(root: &Path, patch: &Path) -> Result<String, String> {
    let absolute = |path: &Path| dunce::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()));
    let (root, patch) = (absolute(root)?, absolute(patch)?);
    let text = |path: &Path| path.to_str().map(String::from).ok_or("A path is not UTF-8 text.".to_string());
    let windows = cfg!(windows);
    let top = repository(&root).unwrap_or_else(|| root.clone());
    let inside = root.strip_prefix(&top).ok().filter(|p| !p.as_os_str().is_empty());
    let mut command = format!("git -C {} apply", quoted(&text(&top)?, windows)?);
    if let Some(inside) = inside {
        // git takes the folder with forward slashes on every system.
        let folder = text(inside)?.replace('\\', "/");
        command.push_str(&format!(" --directory={}", quoted(&folder, windows)?));
    }
    command.push_str(&format!(" {}", quoted(&text(&patch)?, windows)?));
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_is_one_argument_and_hidden_characters_are_refused() {
        assert_eq!(quoted("a/b-1.patch", false).unwrap(), "a/b-1.patch");
        assert_eq!(quoted("my dir/$(x)'", false).unwrap(), r"'my dir/$(x)'\'''");
        assert_eq!(quoted(r"C:\a b", true).unwrap(), "\"C:\\a b\"");
        assert_eq!(quoted(r"C:\a & b'", true).unwrap(), "\"C:\\a & b'\"");
        for bad in ["C:\\a$ & calc & b", "C:\\a\u{201d};calc;\u{201d}", "C:\\%PATH%", "C:\\a`b"] {
            assert!(quoted(bad, true).is_err(), "{bad:?}");
        }
        for bad in ["a\nb", "a\u{202e}b", "a\u{1b}[2J"] {
            assert!(quoted(bad, false).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_command_applies_also_in_a_folder_of_a_larger_repository() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().join("a repo");
        let root = top.join("sub");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.txt"), "one\n").unwrap();
        let patch = root.join("1.patch");
        std::fs::write(&patch, "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+two\n").unwrap();
        let git = |args: &str| {
            let ran = std::process::Command::new("sh").args(["-c", args]).current_dir(dir.path()).output().unwrap();
            assert!(ran.status.success(), "{args}: {}", String::from_utf8_lossy(&ran.stderr));
        };
        git("git init -q 'a repo'");
        let command = apply(&root, &patch).unwrap();
        assert!(command.contains("--directory=sub"), "{command}");
        git(&command);
        assert_eq!(std::fs::read_to_string(root.join("a.txt")).unwrap(), "two\n");
    }
}
