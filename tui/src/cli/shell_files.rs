//! `chennai completions` and `chennai man`, both made from what the command line takes. Hidden
//! commands and options are left out of them.

use super::args::Args;
use clap::{Command, CommandFactory};
use clap_complete::Shell;
use std::io::{self, Write};
use std::path::Path;

/// `command` without what is hidden. The generators list hidden commands otherwise.
fn shown(command: &Command) -> Command {
    let mut copy = Command::new(command.get_name().to_string()).disable_help_subcommand(true);
    if let Some(about) = command.get_about() {
        copy = copy.about(about.clone());
    }
    if let Some(about) = command.get_long_about() {
        copy = copy.long_about(about.clone());
    }
    if let Some(version) = command.get_version() {
        copy = copy.version(version.to_string());
    }
    let own = command.get_arguments().filter(|a| !a.is_hide_set()).cloned();
    // What one option says about another is about how they are read, and not part of either file.
    copy = copy.args(own);
    for sub in command.get_subcommands().filter(|s| !s.is_hide_set() && s.get_name() != "help") {
        copy = copy.subcommand(shown(sub));
    }
    copy
}

fn definition() -> Command {
    shown(&Args::command())
}

pub fn completions(shell: Shell, out: &mut impl Write) -> io::Result<()> {
    // The generator panics when it cannot write, as when `head` has read enough.
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut definition(), "chennai", &mut script);
    out.write_all(&script)
}

pub fn manual(folder: Option<&Path>, out: &mut impl Write) -> io::Result<()> {
    let Some(folder) = folder else {
        return clap_mangen::Man::new(definition()).render(out);
    };
    let fail = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", folder.display()));
    std::fs::create_dir_all(folder).map_err(fail)?;
    clap_mangen::generate_to(definition(), folder).map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::ValueEnum;

    #[test]
    fn every_shell_and_page_has_the_commands_that_are_shown_and_no_other() {
        for shell in Shell::value_variants() {
            let mut out = Vec::new();
            completions(*shell, &mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            for wanted in ["lsp", "completions", "scan", "triage"] {
                assert!(text.contains(wanted), "{shell}: {wanted}");
            }
            for hidden in ["make-bom", "agent-pane", "atom-copy", "--events"] {
                assert!(!text.contains(hidden), "{shell}: {hidden}");
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("man1");
        manual(Some(&folder), &mut Vec::new()).unwrap();
        let mut pages: Vec<String> =
            std::fs::read_dir(&folder).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        pages.sort();
        assert!(pages.contains(&"chennai.1".into()) && pages.contains(&"chennai-scan.1".into()), "{pages:?}");
        assert!(pages.contains(&"chennai-setup-agents.1".into()), "{pages:?}");
        assert!(!pages.iter().any(|p| p.contains("make-bom") || p.contains("agent-pane")), "{pages:?}");
        let mut main = Vec::new();
        manual(None, &mut main).unwrap();
        assert!(String::from_utf8(main).unwrap().contains(".TH chennai"));
    }
}
