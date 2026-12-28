//! `chennai setup terminal`, and the question about it at the end of `chennai setup`.

use super::commands::agreed;
use super::exit_unreadable;
use chennai::config::Config;
use chennai::config::file::{self, Change};
use chennai::terminals::{self, Choice, Kind, Setting, Source};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn config_file() -> PathBuf {
    Config::config_dir().join("config.toml")
}

/// What can be chosen without a word.
#[derive(Debug, PartialEq, Eq)]
enum Pick {
    /// The terminal that chennai runs in.
    Present(Kind),
    Only(Kind),
    Among(Vec<Kind>),
    Nothing,
}

fn pick(inside: Option<Kind>, installed: &[Kind]) -> Pick {
    match (inside, installed) {
        (Some(kind), _) => Pick::Present(kind),
        (None, [kind]) => Pick::Only(*kind),
        (None, []) => Pick::Nothing,
        (None, several) => Pick::Among(several.to_vec()),
    }
}

fn detected() -> (Option<Kind>, Vec<Kind>) {
    (terminals::inside(), terminals::installed().into_iter().map(|f| f.kind).collect())
}

/// Write `choice` to `file`, or say what would be written.
fn set(file: &Path, choice: Choice, dry_run: bool) -> Result<String, String> {
    let line = format!("terminal = \"{}\"", choice.word());
    if dry_run {
        file::changed(&file::text_of(file)?, &[Change::word("terminal", choice.word())])
            .map_err(|why| format!("{} would not be changed: {why}", file.display()))?;
        return Ok(format!("Would write {line} to {}.", file.display()));
    }
    file::write(file, &[Change::word("terminal", choice.word())])?;
    Ok(format!("Wrote {line} to {}.", file.display()))
}

/// What to say when the file does not decide.
fn overruled(setting: &Setting) -> Option<String> {
    matches!(setting.source, Source::Flag | Source::Variable)
        .then(|| format!("{} wins over the file while it is set.", setting.source.name()))
}

fn listed(
    inside: Option<Kind>,
    found: &[(Kind, Option<String>)],
    setting: &Setting,
) -> String {
    let mut out = String::new();
    for kind in Kind::ALL {
        let state = match found.iter().find(|(k, _)| *k == kind) {
            Some((_, Some(version))) => format!("installed, version {version}"),
            Some((_, None)) => "installed, version unknown".into(),
            None => "not installed".into(),
        };
        let here = if inside == Some(kind) { ", chennai runs in it now" } else { "" };
        out.push_str(&format!("{:<8} {state}{here}\n", kind.title()));
    }
    out.push_str(&format!("setting  {}, from {}\n", setting.choice.word(), setting.source.name()));
    if let Some(problem) = &setting.problem {
        out.push_str(&format!("         {problem}\n"));
    }
    out
}

/// Ask which of `kinds` is wanted. None leaves the setting as it is.
fn ask(kinds: &[Kind]) -> io::Result<Option<Kind>> {
    let names: Vec<_> = kinds.iter().enumerate().map(|(n, k)| format!("{} {}", n + 1, k.title())).collect();
    eprint!("Which terminal should chennai open? {}, or Enter to leave it: ", names.join(", "));
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(named(&answer, kinds))
}

fn named(answer: &str, kinds: &[Kind]) -> Option<Kind> {
    let answer = answer.trim();
    let by_number = answer.parse::<usize>().ok().and_then(|n| kinds.get(n.checked_sub(1)?));
    by_number.or_else(|| kinds.iter().find(|k| k.word().eq_ignore_ascii_case(answer))).copied()
}

fn interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

pub fn run(choice: Option<Choice>, flag: Option<Choice>, list: bool, dry_run: bool) -> Outcome {
    let setting = terminals::setting(flag).unwrap_or_else(|why| exit_unreadable(&why));
    if list {
        if let Some(why) = terminals::unsupported() {
            println!("{why}.");
        }
        let found: Vec<_> = terminals::installed().iter().map(|f| (f.kind, f.version())).collect();
        print!("{}", listed(terminals::inside(), &found, &setting));
        return Ok(());
    }
    let chosen = match choice {
        Some(choice) => choice,
        None => {
            if let Some(why) = terminals::unsupported() {
                return Err(why.into());
            }
            let (inside, installed) = detected();
            let kind = match pick(inside, &installed) {
                Pick::Present(kind) | Pick::Only(kind) => Some(kind),
                Pick::Nothing => return Err("none of Ghostty, Rex and tmux was found. Nothing was written.".into()),
                Pick::Among(kinds) if interactive() => ask(&kinds)?,
                Pick::Among(kinds) => {
                    println!("Several terminals are installed. Name one:");
                    for kind in kinds {
                        println!("  chennai setup terminal {}", kind.word());
                    }
                    None
                }
            };
            let Some(chosen) = kind.map(Choice::from)
            else {
                return Ok(());
            };
            chosen
        }
    };
    println!("{}", set(&config_file(), chosen, dry_run)?);
    if let Some(note) = overruled(&setting) {
        println!("{note}");
    }
    Ok(())
}

/// At the end of `chennai setup`: ask once, unless the setting is made or there is nothing to open.
pub fn offer(flag: Option<Choice>) -> Outcome {
    let setting = terminals::setting(flag).unwrap_or_else(|why| exit_unreadable(&why));
    let file = config_file();
    if setting.source != Source::Default || setting.problem.is_some() || terminals::unsupported().is_some() {
        return Ok(());
    }
    // tmux is offered only to one who uses it now, since many machines have it for other reasons.
    let (inside, mut installed) = detected();
    installed.retain(|kind| kind.has_windows());
    let picked = pick(inside, &installed);
    if picked == Pick::Nothing {
        return Ok(());
    }
    if !interactive() {
        eprintln!("\nTo have chennai open in a terminal of your choice, run: chennai setup terminal");
        return Ok(());
    }
    let kind = match picked {
        Pick::Present(kind) | Pick::Only(kind) => {
            let question = format!("\nOpen chennai in {} from now on?", kind.title());
            agreed(&question, false)?.then_some(kind)
        }
        Pick::Among(kinds) => ask(&kinds)?,
        Pick::Nothing => None,
    };
    match kind.map(Choice::from) {
        Some(choice) => eprintln!("{}", set(&file, choice, false)?),
        None => eprintln!("`chennai setup terminal` does it later."),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_present_terminal_comes_first_then_the_only_one_and_else_it_is_asked() {
        assert_eq!(pick(Some(Kind::Rex), &[Kind::Ghostty, Kind::Rex]), Pick::Present(Kind::Rex));
        assert_eq!(pick(None, &[Kind::Rex]), Pick::Only(Kind::Rex));
        assert_eq!(pick(None, &Kind::ALL), Pick::Among(Kind::ALL.to_vec()));
        assert_eq!(pick(None, &[]), Pick::Nothing);
    }

    #[test]
    fn an_answer_names_a_terminal_by_number_or_word() {
        assert_eq!(named("2\n", &Kind::ALL), Some(Kind::Rex));
        assert_eq!(named(" Ghostty \n", &Kind::ALL), Some(Kind::Ghostty));
        for none in ["\n", "0", "4", "xterm"] {
            assert_eq!(named(none, &Kind::ALL), None, "{none}");
        }
    }

    #[test]
    fn the_list_says_what_is_installed_where_chennai_runs_and_what_counts() {
        let setting = terminals::resolve(Some(Choice::Rex), None, "").unwrap();
        let said = listed(Some(Kind::Rex), &[(Kind::Rex, Some("1.0.1".into()))], &setting);
        assert_eq!(said, "Ghostty  not installed\nRex      installed, version 1.0.1, chennai runs in it now\ntmux     not installed\nsetting  rex, from --terminal\n");
        assert_eq!(overruled(&setting).unwrap(), "--terminal wins over the file while it is set.");
        assert_eq!(overruled(&terminals::resolve(None, None, "").unwrap()), None);
    }

    #[test]
    fn a_dry_run_changes_nothing_and_a_run_writes_the_word() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        assert!(set(&file, Choice::Ghostty, true).unwrap().starts_with("Would write terminal = \"ghostty\""));
        assert!(!file.exists());
        std::fs::write(&file, "# mine\nmodel = \"a\"\n").unwrap();
        set(&file, Choice::Off, false).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "# mine\nmodel = \"a\"\nterminal = \"off\"\n");
    }
}
