//! What the terminal is known to understand, from its environment. A terminal that is not known
//! gets nothing but a title.
//!
//! The progress bar is `OSC 9;4` of ConEmu. Several terminals show `OSC 9` as a notification, so
//! it is only written to Ghostty 1.2 or newer, Windows Terminal and ConEmu, and to tmux 3.7 or
//! newer, which reads it itself and passes it only to a terminal that has the feature.

/// How the progress bar reaches the terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    Not,
    Direct,
    /// Through tmux that does not read it: only where `allow-passthrough` is on and the terminal
    /// behind tmux shows it, which tmux is asked about.
    Tmux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terminal {
    pub links: bool,
    pub progress: Way,
    pub title: bool,
    /// Whether this process has a pane of tmux.
    pub tmux: bool,
}

/// `major.minor` of a version such as `3.8a` or `1.4.0-dev`.
fn version(text: &str) -> (u32, u32) {
    let mut parts = text.split('.').map(|part| {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().unwrap_or(0)
    });
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

/// Whether a terminal that names itself `name version`, as tmux has it of its client, shows the
/// progress bar. `windows_terminal` is `WT_SESSION`, for a terminal that does not name itself.
pub fn shows_progress(name: &str, windows_terminal: bool) -> bool {
    let name = name.trim();
    match name.strip_prefix("ghostty ") {
        Some(rest) => version(rest) >= (1, 2),
        None => name.is_empty() && windows_terminal,
    }
}

impl Terminal {
    /// Nothing is known.
    pub const NONE: Terminal = Terminal { links: false, progress: Way::Not, title: false, tmux: false };

    pub fn of(env: impl Fn(&str) -> Option<String>, windows: bool) -> Terminal {
        let env = |name: &str| env(name).filter(|v| !v.is_empty());
        let term = env("TERM").unwrap_or_default();
        let program = env("TERM_PROGRAM");
        let conemu = env("ConEmuANSI").is_some_and(|v| v == "ON");
        let windows_terminal = env("WT_SESSION").is_some();
        let dumb = term == "dumb" || term == "linux" || term.starts_with("vt") || (term.is_empty() && !windows);
        if dumb {
            return Terminal::NONE;
        }
        // The console of Windows prints what it does not know.
        let title = !windows || windows_terminal || conemu || program.is_some();
        let mut found = Terminal { title, ..Terminal::NONE };
        // As in `terminals`: the variables of tmux are left over in a terminal that was started
        // from a pane.
        let tmux = env("TMUX").is_some()
            && env("TMUX_PANE").is_some()
            && program.as_deref().map_or_else(
                || term.starts_with("tmux") || term.starts_with("screen"),
                |p| p == "tmux",
            );
        if tmux {
            let release = env("TERM_PROGRAM_VERSION").map(|v| version(&v)).unwrap_or_default();
            found.tmux = true;
            found.links = release >= (3, 4);
            found.progress = if release >= (3, 7) { Way::Direct } else { Way::Tmux };
            return found;
        }
        // GNU screen and Zellij stand between, whatever the variables of the terminal behind say.
        if env("STY").is_some() || env("ZELLIJ").is_some() {
            return found;
        }
        match program.as_deref() {
            Some("ghostty") => {
                found.links = true;
                if env("TERM_PROGRAM_VERSION").is_some_and(|v| version(&v) >= (1, 2)) {
                    found.progress = Way::Direct;
                }
            }
            Some("iTerm.app" | "WezTerm" | "rex") => found.links = true,
            // A program that names itself and is not known, such as the terminal of an editor.
            Some(_) => {}
            None => {
                // Without a version Ghostty can be one that shows the sequence as a notification.
                let ghostty = term == "xterm-ghostty";
                let other = term == "xterm-kitty"
                    || env("KITTY_WINDOW_ID").is_some()
                    || env("LC_TERMINAL").is_some_and(|v| v == "iTerm2");
                // These set nothing that says so, or inherit `VTE_VERSION` of where they were
                // started from.
                let not_known = env("ALACRITTY_WINDOW_ID").is_some() || env("KONSOLE_VERSION").is_some();
                if ghostty || other {
                    found.links = true;
                } else if !not_known {
                    let vte = env("VTE_VERSION").and_then(|v| v.parse::<u32>().ok()).is_some_and(|v| v >= 5000);
                    found.links = windows_terminal || vte;
                    if windows_terminal || conemu {
                        found.progress = Way::Direct;
                    }
                }
            }
        }
        found
    }

    /// Of this process.
    pub fn here() -> Terminal {
        Terminal::of(super::variable, cfg!(windows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(env: &[(&str, &str)]) -> Terminal {
        Terminal::of(|name| env.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string()), false)
    }

    #[test]
    fn progress_goes_only_to_terminals_that_show_it() {
        let shows = |env: &[(&str, &str)]| of(env).progress == Way::Direct;
        let xterm = ("TERM", "xterm-256color");
        assert!(shows(&[xterm, ("TERM_PROGRAM", "ghostty"), ("TERM_PROGRAM_VERSION", "1.2.0")]));
        assert!(shows(&[xterm, ("WT_SESSION", "1")]));
        assert!(shows(&[xterm, ("ConEmuANSI", "ON")]));
        assert!(!shows(&[xterm, ("TERM_PROGRAM", "ghostty"), ("TERM_PROGRAM_VERSION", "1.1.3")]));
        assert!(!shows(&[("TERM", "xterm-ghostty")]));
        // Those that take OSC 9 for a notification, also when started from Windows Terminal.
        for program in ["iTerm.app", "WezTerm", "rex", "vscode", "Apple_Terminal"] {
            assert!(!shows(&[xterm, ("TERM_PROGRAM", program), ("WT_SESSION", "1")]), "{program}");
        }
        assert!(!shows(&[("TERM", "xterm-kitty"), ("WT_SESSION", "1")]));
        assert!(!shows(&[xterm, ("STY", "1"), ("WT_SESSION", "1")]));
        assert!(!shows(&[xterm, ("ZELLIJ", "0"), ("WT_SESSION", "1")]));
    }

    #[test]
    fn links_go_to_the_terminals_that_are_listed() {
        let links = |env: &[(&str, &str)]| {
            let mut env = env.to_vec();
            if !env.iter().any(|(n, _)| *n == "TERM") {
                env.push(("TERM", "xterm-256color"));
            }
            of(&env).links
        };
        for program in ["ghostty", "rex", "iTerm.app", "WezTerm"] {
            assert!(links(&[("TERM_PROGRAM", program)]), "{program}");
        }
        assert!(links(&[("TERM", "xterm-kitty")]));
        assert!(links(&[("TERM", "xterm-ghostty")]));
        assert!(links(&[("WT_SESSION", "x")]));
        assert!(links(&[("VTE_VERSION", "5002")]));
        assert!(!links(&[("VTE_VERSION", "4800")]));
        assert!(!links(&[("VTE_VERSION", "7600"), ("ALACRITTY_WINDOW_ID", "1")]));
        assert!(!links(&[("TERM_PROGRAM", "Apple_Terminal")]));
        assert!(!links(&[]));
        assert!(!links(&[("TERM", "dumb"), ("TERM_PROGRAM", "ghostty")]));
    }

    #[test]
    fn the_version_of_tmux_says_what_it_reads_itself() {
        let tmux = |release| {
            of(&[
                ("TERM", "tmux-256color"),
                ("TMUX", "/s,1,0"),
                ("TMUX_PANE", "%1"),
                ("TERM_PROGRAM", "tmux"),
                ("TERM_PROGRAM_VERSION", release),
            ])
        };
        assert_eq!((tmux("3.3a").links, tmux("3.3a").progress), (false, Way::Tmux));
        assert_eq!((tmux("3.4").links, tmux("3.4").progress), (true, Way::Tmux));
        assert_eq!((tmux("3.8a").links, tmux("3.8a").progress), (true, Way::Direct));
        assert!(tmux("3.4").tmux);
        // A terminal that was started from a pane is not in it.
        let outside = of(&[("TERM", "xterm"), ("TMUX", "x"), ("TMUX_PANE", "%1"), ("TERM_PROGRAM", "ghostty")]);
        assert!(!outside.tmux && outside.links);
    }

    #[test]
    fn the_terminal_behind_tmux_is_known_by_the_name_that_it_gives() {
        assert!(shows_progress("ghostty 1.4.0", false));
        assert!(!shows_progress("ghostty 1.1.3", false));
        assert!(!shows_progress("iTerm2 3.5", true));
        assert!(shows_progress("", true));
        assert!(!shows_progress("", false));
    }

    #[test]
    fn the_console_of_windows_gets_no_title() {
        let windows = |env: &[(&str, &str)]| {
            Terminal::of(|name| env.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string()), true)
        };
        assert_eq!(windows(&[]), Terminal::NONE);
        assert!(windows(&[("WT_SESSION", "1")]).title);
    }
}
