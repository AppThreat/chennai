//! Putting a text on the clipboard from a terminal interface: the escape sequence that terminals
//! understand (OSC 52), and a program of the system where the terminal may not.

use super::context::ProjectContext;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// The sequence that asks the terminal to take `text` onto the clipboard.
pub fn osc52(text: &str) -> String {
    format!("\x1b]52;c;{}\x07", base64(text.as_bytes()))
}

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (0..3).fold(0u32, |n, i| n << 8 | u32::from(*chunk.get(i).unwrap_or(&0)));
        for i in 0..4 {
            let letter = LETTERS[(n >> (18 - 6 * i)) as usize & 63] as char;
            out.push(if i <= chunk.len() { letter } else { '=' });
        }
    }
    out
}

/// The program that takes a text for the clipboard, with its arguments. Under tmux that is tmux,
/// which passes it on to the terminal. Over ssh the clipboard is that of another machine, so only
/// the terminal can reach it.
pub fn helper(env: impl Fn(&str) -> Option<String>) -> Option<(&'static str, &'static [&'static str])> {
    let set = |name: &str| env(name).is_some_and(|v| !v.is_empty());
    if set("TMUX") {
        return Some(("tmux", &["load-buffer", "-w", "-"]));
    }
    if set("SSH_CONNECTION") || set("SSH_TTY") {
        return None;
    }
    if cfg!(target_os = "macos") {
        Some(("pbcopy", &[]))
    } else if cfg!(windows) {
        Some(("clip", &[]))
    } else if set("WAYLAND_DISPLAY") {
        Some(("wl-copy", &[]))
    } else if set("DISPLAY") {
        Some(("xclip", &["-selection", "clipboard"]))
    } else {
        None
    }
}

/// Give `text` to the program of the system on a thread of its own. A program that is missing or
/// fails leaves it to the terminal. The program is not taken from the project of `context`.
pub fn hand_to_helper(context: Arc<ProjectContext>, text: &str) {
    let Some((name, args)) = helper(|n| std::env::var(n).ok()) else { return };
    let text = text.to_string();
    std::thread::spawn(move || {
        let Some(path) = context.run(|| super::programs::on_path(name)) else { return };
        let mut command = Command::new(path);
        command.args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        super::environment::apply(&mut command);
        super::console::without_window(&mut command);
        let Ok(mut child) = command.spawn() else { return };
        // `clip` reads bytes in the old code page of the console, unless they are UTF-16.
        let bytes = match name {
            "clip" => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            _ => text.into_bytes(),
        };
        if let Some(mut input) = child.stdin.take() {
            let _ = input.write_all(&bytes);
        }
        let _ = child.wait();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sequence_holds_the_text_in_base64() {
        for (text, encoded) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(osc52(text), format!("\x1b]52;c;{encoded}\x07"));
        }
    }

    #[test]
    fn tmux_takes_it_under_tmux_and_nothing_does_over_ssh() {
        let under = |name: &str| (name == "TMUX").then(|| "x".to_string());
        assert_eq!(helper(under).map(|h| h.0), Some("tmux"));
        assert_eq!(helper(|name| (name == "SSH_TTY").then(|| "x".to_string())), None);
    }
}
