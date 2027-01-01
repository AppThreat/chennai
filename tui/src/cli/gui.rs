//! `chennai gui`: find the desktop program and start it.

use super::args::{Args, CliCommand};
use chennai::agent::report::SchemaVersion;
use chennai::config::Config;
use chennai::shared::programs;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const NAME: &str = "chennai-gui";

const MISSING: &str = "chennai-gui, the desktop interface, was not found next to chennai or on PATH.
It is a program of its own, so that chennai runs on servers without a display. Get it with a
release of chennai for your system, or build it from the source of chennai with
  cargo build --release --manifest-path gui/Cargo.toml
and put the program next to chennai or on PATH.";

/// What chennai-gui is started with.
#[derive(Debug, Default)]
struct Given {
    arguments: Vec<OsString>,
    /// Set in its environment, where the list of processes does not show it.
    environment: Vec<(&'static str, OsString)>,
}

/// The word that the command line has for a value.
fn word(value: &impl clap::ValueEnum) -> Option<String> {
    value.to_possible_value().map(|v| v.get_name().to_string())
}

/// What chennai-gui is given: the path, and the options of chennai that mean something with a
/// window. The others are refused. Every option of chennai is named here, so that a new one is not
/// dropped without a word.
fn given(args: &Args) -> Result<Given, String> {
    let Args {
        path, more, engine, sandbox, theme, source, ask, provider, model, api_key, base_url, reports_dir,
        no_thinking, effort, role_model, role_effort, system_prompt, debug, orchestrate,
        max_subagents, turn_budget, token_budget, json, schema, export, min_severity, command, events, atom_copy,
        no_conversations, allow_fuzz, work_dir, terminal, chosen,
    } = args;
    let Some(CliCommand::Gui { path: own_path, source: own_source, engine: own_engine, reports_dir: own_reports }) = command else {
        return Ok(Given::default());
    };
    let refused = [("--ask", ask.is_some()), ("--json", *json), ("--schema", *schema != SchemaVersion::V2)];
    if let Some((name, _)) = refused.iter().find(|(_, used)| *used) {
        return Err(format!("chennai gui does not take {name}, which is for a run without a window"));
    }
    if *no_conversations {
        return Err("chennai gui does not take --no-conversations; set `conversations = false` in the config file".into());
    }
    if events.is_some() || atom_copy.is_some() {
        return Err("chennai gui does not take --events or --atom-copy, which are for a run without a window".into());
    }
    if *chosen {
        return Err("chennai gui does not take --chosen, which is for the terminal interface".into());
    }
    if !more.is_empty() {
        return Err("chennai gui opens one project".into());
    }
    // The window takes the name of a theme too. The two words that are about the terminal mean
    // nothing to it.
    let theme = match theme.as_deref() {
        Some(other @ ("no-color" | "16-color")) => {
            return Err(format!("chennai gui takes --theme dark, light, system or the name of a theme, not {other}"));
        }
        theme => theme,
    };

    let mut out = Given::default();
    let mut option = |name: &str, value: Option<OsString>| {
        if let Some(value) = value {
            out.arguments.extend([name.into(), value]);
        }
    };
    let text = |value: &Option<String>| value.as_ref().map(OsString::from);
    let number = |value: Option<u64>| value.map(|n| OsString::from(n.to_string()));
    option("--source", text(own_source).or_else(|| text(source)));
    option("--engine", text(own_engine).or_else(|| text(engine)));
    option("--reports-dir", own_reports.as_ref().or(reports_dir.as_ref()).map(Into::into));
    option("--theme", theme.map(Into::into));
    option("--terminal", terminal.as_ref().and_then(word).map(Into::into));
    option("--work-dir", work_dir.as_ref().map(Into::into));
    option("--provider", text(provider));
    option("--model", text(model));
    option("--base-url", text(base_url));
    option("--effort", text(effort));
    option("--system-prompt", system_prompt.as_ref().map(Into::into));
    option("--max-subagents", number(max_subagents.map(|n| n as u64)));
    option("--turn-budget", number(*turn_budget));
    option("--token-budget", number(*token_budget));
    option("--min-severity", min_severity.as_ref().and_then(word).map(Into::into));
    let export: Vec<String> = export.iter().filter_map(word).collect();
    option("--export", (!export.is_empty()).then(|| export.join(",").into()));
    option("--sandbox", sandbox.as_ref().and_then(word).map(Into::into));
    for (name, values) in [("--role-model", role_model), ("--role-effort", role_effort)] {
        for (role, value) in values {
            option(name, Some(format!("{role}={value}").into()));
        }
    }
    let flags = [("--no-thinking", no_thinking), ("--orchestrate", orchestrate), ("--debug", debug), ("--allow-fuzz", allow_fuzz)];
    out.arguments.extend(flags.into_iter().filter(|(_, set)| **set).map(|(name, _)| name.into()));
    if let Some(key) = api_key {
        // The provider decides which variable chennai-gui reads.
        let config = Config::load_with_base_url(provider.as_deref(), None, None, None, false, None, false, None, None, None);
        out.environment.push((config.provider.key_variables()[0], key.into()));
    }
    // Last, and after `--`, so that a path is never taken for an option.
    if let Some(path) = own_path.as_ref().or(path.as_ref()) {
        out.arguments.extend(["--".into(), path.into()]);
    }
    Ok(out)
}

/// The folders that a chennai-gui on `PATH` is not taken from: the current one, the project, the
/// folder of a project that is a file, and the source.
fn kept_out(args: &Args) -> Vec<PathBuf> {
    let (mut path, mut source) = (args.path.as_ref(), args.source.as_ref());
    if let Some(CliCommand::Gui { path: own_path, source: own_source, .. }) = &args.command {
        (path, source) = (own_path.as_ref().or(path), own_source.as_ref().or(source));
    }
    let project = path.and_then(|p| std::path::absolute(p).ok()).and_then(|p| match p.is_dir() {
        true => Some(p),
        false => p.parent().map(Path::to_path_buf),
    });
    let source = source.map(PathBuf::from);
    std::env::current_dir().ok().into_iter().chain(project).chain(source).collect()
}

/// Whether the program can open a window and be left alone. On Linux a display says so; without
/// one it is waited for, so that what it has to say is seen.
fn desktop() -> bool {
    !cfg!(target_os = "linux")
        || ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
            .iter()
            .any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty()))
}

/// chennai-gui next to chennai, in the macOS application next to it, or else on `PATH`. `own` is
/// where chennai is, which inside chennai.app is where chennai-gui is too.
fn find(own: &[PathBuf], kept_out: &[PathBuf]) -> Option<PathBuf> {
    let bundle = |dir: &Path| dir.join("chennai.app/Contents/MacOS");
    let beside = own.iter().find_map(|dir| {
        programs::startable(&dir.join(NAME))
            .or_else(|| cfg!(target_os = "macos").then(|| programs::startable(&bundle(dir).join(NAME))).flatten())
    });
    beside.or_else(|| programs::on_path_outside(NAME, kept_out))
}

/// Start chennai-gui. Returns the status to leave with.
pub fn open(args: &Args) -> Result<i32, Box<dyn std::error::Error>> {
    let given = match given(args) {
        Ok(given) => given,
        Err(why) => {
            eprintln!("{why}");
            return Ok(2);
        }
    };
    let own = std::env::current_exe().map(|exe| programs::own_folders(&exe)).unwrap_or_default();
    let found = find(&own, &kept_out(args));
    let Some(program) = found else {
        eprintln!("{MISSING}");
        return Ok(2);
    };
    let mut command = Command::new(&program);
    command.args(given.arguments).envs(given.environment);
    if !desktop() {
        return Ok(command.status()?.code().unwrap_or(1));
    }
    command.stdin(Stdio::null());
    // A Ctrl+C in this terminal is not meant for the window.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    command.spawn().map_err(|e| format!("{} did not start: {e}", program.display()))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_beside_chennai_comes_first_and_then_the_one_in_the_application() {
        let dir = tempfile::tempdir().unwrap();
        let name = if cfg!(windows) { "chennai-gui.exe" } else { NAME };
        let bundled = dir.path().join("chennai.app/Contents/MacOS");
        std::fs::create_dir_all(&bundled).unwrap();
        std::fs::write(bundled.join(name), "").unwrap();
        let found = || find(&[dir.path().to_path_buf()], &[dir.path().join("project")]);
        if cfg!(target_os = "macos") {
            assert_eq!(found(), Some(bundled.join(name)));
        }
        std::fs::write(dir.path().join(name), "").unwrap();
        assert_eq!(found(), Some(dir.path().join(name)));
    }

    /// A value that the option `name` takes, or none for a switch.
    fn sample(arg: &clap::Arg) -> Option<String> {
        let name = arg.get_long().unwrap_or_default();
        if !arg.get_action().takes_values() {
            return None;
        }
        // One that is not the default.
        let default = arg.get_default_values().first().and_then(|v| v.to_str());
        let listed = arg.get_possible_values().into_iter().map(|v| v.get_name().to_string()).find(|v| Some(v.as_str()) != default);
        Some(listed.unwrap_or_else(|| match name {
            "role-model" => "reporter=some-model".into(),
            "role-effort" => "reporter=high".into(),
            "theme" => "light".into(),
            "max-subagents" | "turn-budget" | "token-budget" => "7".into(),
            _ => "some-value".into(),
        }))
    }

    #[test]
    fn every_option_of_chennai_is_given_to_the_window_or_refused_by_name() {
        let chennai = <Args as clap::CommandFactory>::command();
        let gui = chennai.find_subcommand("gui").expect("the subcommand");
        let before = chennai.get_arguments().map(|a| (a, false));
        let after = gui.get_arguments().map(|a| (a, true));
        let mut seen = 0;
        for (arg, own) in before.chain(after) {
            let Some(name) = arg.get_long().filter(|n| !["help", "version"].contains(n)) else { continue };
            let option = format!("--{name}");
            let value = sample(arg);
            let used: Vec<String> = [Some(option.clone()), value.clone()].into_iter().flatten().collect();
            let mut line = vec!["chennai".to_string()];
            if own {
                line.push("gui".into());
                line.extend(used);
            } else {
                line.extend(used);
                line.push("gui".into());
            }
            let args = <Args as clap::Parser>::try_parse_from(&line).unwrap_or_else(|e| panic!("{line:?}: {e}"));
            match given(&args) {
                Err(why) => assert!(why.contains(&option), "{why}"),
                Ok(given) if name == "api-key" => {
                    assert!(given.arguments.is_empty(), "{:?}", given.arguments);
                    assert_eq!(given.environment.len(), 1);
                }
                Ok(given) => {
                    let wanted: Vec<OsString> = [Some(option), value].into_iter().flatten().map(Into::into).collect();
                    assert_eq!(given.arguments, wanted, "{line:?}");
                }
            }
            seen += 1;
        }
        assert!(seen > 20, "{seen}");
    }

    #[test]
    fn the_window_takes_the_name_of_a_theme_and_not_the_words_of_the_terminal() {
        let given = |theme: &str| given(&<Args as clap::Parser>::parse_from(["chennai", "--theme", theme, "gui"]));
        assert_eq!(given("Catppuccin Mocha").unwrap().arguments, ["--theme", "Catppuccin Mocha"]);
        assert!(given("16-color").unwrap_err().contains("--theme"));
    }
}
