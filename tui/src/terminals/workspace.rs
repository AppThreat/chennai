//! chennai at the left, an editor at the right top and a shell below it, in a window of tmux, a tab
//! of Rex or a window of Ghostty.

use super::detect::{Host, System};
use super::handover::Handover;
use super::{Kind, Launch, Opened, RUN, ghostty, rex, tmux};
use std::ffi::OsString;

/// The share of the width that chennai gets, in percent.
pub const CHENNAI_WIDTH: u8 = 60;
/// The share of the height at the right that the shell gets, in percent.
pub const SHELL_HEIGHT: u8 = 30;

/// What the panes of a workspace run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub chennai: Launch,
    /// Without one the shell has the whole right side.
    pub editor: Option<Launch>,
    pub shell: Launch,
    /// The size of the terminal that this command runs in, which a new session of tmux begins with.
    pub size: Option<(u16, u16)>,
}

/// The command of each pane, in the order chennai, editor, shell.
pub(super) struct Commands {
    pub chennai: [OsString; 3],
    pub editor: Option<[OsString; 3]>,
    pub shell: [OsString; 3],
}

/// The terminal that a workspace opens in: the one that was asked for, or else the one that this
/// process runs in.
pub fn workspace_terminal(chosen: super::Choice) -> Result<Kind, String> {
    terminal_for(&Host::system(None), chosen)
}

fn terminal_for(host: &Host, chosen: super::Choice) -> Result<Kind, String> {
    const HOW: &str = "A workspace needs tmux, Rex or Ghostty on macOS: run it inside one of them, \
                       or name one with --terminal.";
    if let Some(why) = host.unsupported() {
        return Err(format!("{why}. {HOW}"));
    }
    let kind = match chosen {
        super::Choice::Off => return Err(format!("the setting terminal is off. {HOW}")),
        chosen => chosen.kind().or_else(|| host.inside()).ok_or_else(|| HOW.to_string())?,
    };
    if kind == Kind::Ghostty && host.system != System::Mac {
        return Err(format!("Ghostty makes splits from outside only on macOS. {HOW}"));
    }
    Ok(kind)
}

/// Open `workspace` in `kind`, and wait until its programs have started.
pub fn open_workspace(kind: Kind, workspace: &Workspace) -> Result<Opened, String> {
    Host::system(Some(&workspace.chennai.cwd)).open_workspace(kind, workspace)
}

impl Host {
    pub(super) fn open_workspace(&self, kind: Kind, workspace: &Workspace) -> Result<Opened, String> {
        if let Some(why) = self.unsupported() {
            return Err(why);
        }
        let found = self.find(kind).ok_or_else(|| format!("{} was not found", kind.title()))?;
        let mut handovers = Vec::new();
        let mut command = |launch: &Launch| -> Result<[OsString; 3], String> {
            let handover = Handover::write(kind, launch)?;
            let command = [self.exe.clone().into_os_string(), RUN.into(), handover.file.clone().into()];
            handovers.push(handover);
            Ok(command)
        };
        let commands = Commands {
            chennai: command(&workspace.chennai)?,
            editor: workspace.editor.as_ref().map(&mut command).transpose()?,
            shell: command(&workspace.shell)?,
        };
        let opened = match kind {
            Kind::Tmux => tmux::workspace(self, &found, workspace, &commands),
            Kind::Rex => rex::workspace(self, &found, workspace, &commands),
            Kind::Ghostty => ghostty::workspace(self, &found, workspace, &commands),
        }?;
        for handover in handovers {
            handover.taken(self.patience).map_err(|why| format!("{}: {why}", kind.title()))?;
        }
        Ok(opened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminals::Choice;

    fn host(vars: &[(&str, &str)]) -> Host {
        let mut host = Host::system(None);
        host.system = System::Mac;
        host.env = vars.iter().map(|(n, v)| (n.into(), v.into())).collect();
        host
    }

    #[test]
    fn a_workspace_opens_where_it_is_asked_for_or_where_it_runs() {
        let tmux = host(&[("TMUX", "/s,1,0"), ("TMUX_PANE", "%1"), ("TERM_PROGRAM", "tmux")]);
        assert_eq!(terminal_for(&tmux, Choice::Auto), Ok(Kind::Tmux));
        assert_eq!(terminal_for(&tmux, Choice::Rex), Ok(Kind::Rex));
        let ghostty = host(&[("TERM_PROGRAM", "ghostty")]);
        assert_eq!(terminal_for(&ghostty, Choice::Auto), Ok(Kind::Ghostty));
    }

    #[test]
    fn elsewhere_it_says_what_it_needs() {
        let plain = host(&[("TERM_PROGRAM", "Apple_Terminal")]);
        let why = terminal_for(&plain, Choice::Auto).unwrap_err();
        assert!(why.contains("tmux, Rex or Ghostty") && why.contains("--terminal"), "{why}");
        assert!(terminal_for(&plain, Choice::Off).unwrap_err().contains("off"));
        let mut windows = host(&[]);
        windows.system = System::Windows;
        assert!(terminal_for(&windows, Choice::Tmux).unwrap_err().contains("Windows"));
        let mut linux = host(&[]);
        linux.system = System::Linux;
        assert!(terminal_for(&linux, Choice::Ghostty).unwrap_err().contains("only on macOS"));
    }
}
