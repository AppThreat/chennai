//! The targets of links, and the `OSC 8` sequences around the cells of one.
//!
//! A target is `file://` with the name of the machine, or the URL scheme of the editor that the
//! user set in `VISUAL` or `EDITOR`, which also takes the line. Every byte of a path that is not a
//! letter, a digit or one of `-._~/` is percent-encoded, so that no name of a file can end the
//! sequence or hold a control character.

use std::path::Path;

/// VTE and iTerm2 take no longer target.
const LONGEST: usize = 2083;
/// Ends a link.
pub const CLOSE: &str = "\x1b]8;;\x1b\\";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Editor {
    /// VS Code and those that take its form, by their scheme.
    Code(&'static str),
    Zed,
    Idea,
}

/// How targets are written for this user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Links {
    host: String,
    editor: Option<Editor>,
}

impl Links {
    /// With the editor of `VISUAL` or `EDITOR`. Over SSH the terminal is on another machine than
    /// the editor and the files, so the target says where the file is and nothing else.
    pub fn of(env: impl Fn(&str) -> Option<String>, host: String) -> Links {
        let env = |name: &str| env(name).filter(|v| !v.trim().is_empty());
        let remote = env("SSH_CONNECTION").or_else(|| env("SSH_TTY")).is_some();
        let editor = env("VISUAL").or_else(|| env("EDITOR")).filter(|_| !remote);
        // Windows takes a file with the name of a machine for one on the network, and Windows
        // Terminal does not open those.
        let host = if cfg!(windows) && !remote { String::new() } else { host };
        Links { host, editor: editor.as_deref().and_then(editor_of) }
    }

    /// Of this process.
    pub fn here() -> Links {
        Links::of(super::variable, host_name())
    }

    /// The target for the file at `path`, which is absolute, at `line`.
    pub fn target(&self, path: &Path, line: Option<u32>, folder: bool) -> Option<String> {
        let path = absolute_form(path)?;
        let encoded = encode(path.as_bytes());
        let bare = encoded.trim_start_matches('/');
        let at = line.map(|l| format!(":{l}")).unwrap_or_default();
        let target = match self.editor.filter(|_| !folder) {
            Some(Editor::Code(scheme)) => format!("{scheme}://file/{bare}{at}"),
            Some(Editor::Zed) => format!("zed://file/{bare}{at}"),
            Some(Editor::Idea) => {
                let line = line.map(|l| format!("&line={l}")).unwrap_or_default();
                format!("idea://open?file={encoded}{line}")
            }
            None => format!("file://{}/{bare}", encode(self.host.as_bytes())),
        };
        (target.len() <= LONGEST).then_some(target)
    }
}

/// The editor that has a URL scheme, by the name of the program of the first word.
fn editor_of(command: &str) -> Option<Editor> {
    let command = command.trim();
    let first = match command.strip_prefix(['"', '\'']) {
        Some(rest) => rest.split(['"', '\'']).next()?,
        None => command.split_whitespace().next()?,
    };
    let name = first.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").or_else(|| name.strip_suffix(".cmd")).unwrap_or(&name);
    Some(match name {
        "code" => Editor::Code("vscode"),
        "code-insiders" => Editor::Code("vscode-insiders"),
        "cursor" => Editor::Code("cursor"),
        "windsurf" => Editor::Code("windsurf"),
        "zed" | "zeditor" => Editor::Zed,
        "idea" => Editor::Idea,
        // Sublime Text registers no scheme of its own.
        _ => return None,
    })
}

/// `path` with `/` as its separator and one at its start, as a URL has it. A path of a share of
/// Windows has no such form.
fn absolute_form(path: &Path) -> Option<std::borrow::Cow<'_, str>> {
    let text = path.to_str()?;
    #[cfg(windows)]
    {
        let text = text.strip_prefix(r"\\?\").unwrap_or(text);
        if !path.is_absolute() || text.starts_with(r"\\") || text.starts_with("UNC") {
            return None;
        }
        Some(format!("/{}", text.replace('\\', "/")).into())
    }
    #[cfg(not(windows))]
    path.is_absolute().then_some(text.into())
}

/// The letter of a drive keeps its colon.
fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for (at, &b) in bytes.iter().enumerate() {
        let drive = cfg!(windows) && b == b':' && at == 2 && bytes[0] == b'/';
        if drive || b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Begins a link to `target`. The cells of one target are one link, also when they are written
/// apart from each other.
pub fn open(target: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    target.hash(&mut hash);
    format!("\x1b]8;id=c{:x};{target}\x1b\\", hash.finish())
}

fn host_name() -> String {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn gethostname(name: *mut std::ffi::c_char, length: usize) -> i32;
        }
        let mut name = [0u8; 256];
        // SAFETY: the call writes at most `length` bytes into the buffer, whose last byte stays
        // zero.
        let done = unsafe { gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
        let end = name.iter().position(|&b| b == 0).unwrap_or(0);
        match done {
            0 => String::from_utf8_lossy(&name[..end]).into_owned(),
            _ => String::new(),
        }
    }
    #[cfg(not(unix))]
    super::variable("COMPUTERNAME").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(env: &[(&str, &str)]) -> Links {
        let env = |name: &str| env.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string());
        Links::of(env, "box.local".into())
    }

    /// A folder that is absolute on this system, and how it reads in a URL.
    fn folder() -> (&'static str, &'static str) {
        if cfg!(windows) { (r"C:\shop", "C:/shop") } else { ("/shop", "shop") }
    }

    /// The machine in the target of a file that is on this one.
    const HOST: &str = if cfg!(windows) { "" } else { "box.local" };

    #[test]
    fn a_file_has_the_machine_in_its_target_and_no_character_that_could_end_the_link() {
        let (root, url) = folder();
        let path = Path::new(root).join("a b;#\u{1b}]8\u{e9}.py");
        let target = links(&[]).target(&path, Some(3), false).unwrap();
        assert_eq!(target, format!("file://{HOST}/{url}/a%20b%3B%23%1B%5D8%C3%A9.py"));
        assert!(open(&target).bytes().filter(|&b| b == 0x1b).count() == 2);
        assert_eq!(links(&[]).target(Path::new("relative"), None, false), None);
        assert_eq!(links(&[]).target(&Path::new(root).join("x".repeat(3000)), None, false), None);
    }

    #[test]
    fn an_editor_with_a_scheme_gets_the_line() {
        let (root, url) = folder();
        let path = Path::new(root).join("app.py");
        let idea = if cfg!(windows) { "/C:/shop" } else { "/shop" };
        for (editor, expected) in [
            ("code -w", format!("vscode://file/{url}/app.py:7")),
            ("/usr/local/bin/cursor", format!("cursor://file/{url}/app.py:7")),
            ("windsurf", format!("windsurf://file/{url}/app.py:7")),
            ("'/Apps/My Zed/zed' --wait", format!("zed://file/{url}/app.py:7")),
            ("idea", format!("idea://open?file={idea}/app.py&line=7")),
            ("subl -w", format!("file://{HOST}/{url}/app.py")),
            ("vim", format!("file://{HOST}/{url}/app.py")),
        ] {
            let target = links(&[("EDITOR", editor)]).target(&path, Some(7), false).unwrap();
            assert_eq!(target, expected, "{editor}");
        }
        // VISUAL wins, a folder is a file target, and over SSH there is no editor to name.
        let both = links(&[("VISUAL", "zed"), ("EDITOR", "code")]);
        assert!(both.target(&path, None, false).unwrap().starts_with("zed://"));
        assert!(both.target(&path, None, true).unwrap().starts_with("file://"));
        let remote = links(&[("EDITOR", "code"), ("SSH_CONNECTION", "a b c d")]);
        assert!(remote.target(&path, Some(1), false).unwrap().starts_with("file://box.local/"));
    }
}
