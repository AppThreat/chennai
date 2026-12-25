//! `chennai gui`: find the desktop program and start it.

use super::args::{Args, CliCommand};
use chennai::shared::programs;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};

const NAME: &str = "chennai-gui";

const MISSING: &str = "chennai-gui, the desktop interface, was not found next to chennai or on PATH.
It is a program of its own, so that chennai runs on servers without a display. Get it with a
release of chennai for your system, or build it from the source of chennai with
  cargo build --release --manifest-path gui/Cargo.toml
and put the program next to chennai or on PATH.";

/// What chennai-gui is given: the path, and the options that mean something with a window. The
/// settings of the model that are in the environment or the config file reach it by themselves.
fn arguments(args: &Args) -> Vec<OsString> {
    let Some(CliCommand::Gui { path, source, engine, reports_dir }) = &args.command else { return Vec::new() };
    let mut out: Vec<OsString> = Vec::new();
    let mut option = |name: &str, value: Option<OsString>| {
        if let Some(value) = value {
            out.extend([name.into(), value]);
        }
    };
    let text = |mine: &Option<String>, before: &Option<String>| mine.as_ref().or(before.as_ref()).map(OsString::from);
    option("--source", text(source, &args.source));
    option("--engine", text(engine, &args.engine));
    option("--reports-dir", reports_dir.as_ref().or(args.reports_dir.as_ref()).map(Into::into));
    option("--provider", args.provider.as_ref().map(Into::into));
    option("--model", args.model.as_ref().map(Into::into));
    option("--base-url", args.base_url.as_ref().map(Into::into));
    option("--effort", args.effort.as_ref().map(Into::into));
    option("--api-key", args.api_key.as_ref().map(Into::into));
    for (name, values) in [("--role-model", &args.role_model), ("--role-effort", &args.role_effort)] {
        for (role, value) in values {
            out.extend([name.into(), format!("{role}={value}").into()]);
        }
    }
    if let Some(mode) = args.sandbox.and_then(|m| clap::ValueEnum::to_possible_value(&m)) {
        out.extend(["--sandbox".into(), mode.get_name().into()]);
    }
    // Last, and after `--`, so that a path is never taken for an option.
    if let Some(path) = path.as_ref().or(args.path.as_ref()) {
        out.extend(["--".into(), path.into()]);
    }
    out
}

/// Whether the program can open a window and be left alone. On Linux a display says so; without
/// one it is waited for, so that what it has to say is seen.
fn desktop() -> bool {
    !cfg!(target_os = "linux")
        || ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
            .iter()
            .any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty()))
}

/// chennai-gui next to chennai, in the macOS application next to it, or else on `PATH`.
fn find(own: Option<&Path>, project: &Path) -> Option<std::path::PathBuf> {
    let bundle = |dir: &Path| dir.join("chennai.app/Contents/MacOS");
    let beside = own.and_then(|dir| {
        programs::startable(&dir.join(NAME))
            .or_else(|| cfg!(target_os = "macos").then(|| programs::startable(&bundle(dir).join(NAME))).flatten())
    });
    beside.or_else(|| programs::beside_or_on_path(NAME, None, project))
}

/// Start chennai-gui. Returns the status to leave with.
pub fn open(args: &Args) -> Result<i32, Box<dyn std::error::Error>> {
    let project = match &args.command {
        Some(CliCommand::Gui { path: Some(path), .. }) => path.clone(),
        _ => args.path.clone().map_or_else(std::env::current_dir, Ok)?,
    };
    let beside = std::env::current_exe().ok();
    let found = find(beside.as_deref().and_then(Path::parent), &project);
    let Some(program) = found else {
        eprintln!("{MISSING}");
        return Ok(2);
    };
    let mut command = Command::new(&program);
    command.args(arguments(args));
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
        let found = || find(Some(dir.path()), &dir.path().join("project"));
        if cfg!(target_os = "macos") {
            assert_eq!(found(), Some(bundled.join(name)));
        }
        std::fs::write(dir.path().join(name), "").unwrap();
        assert_eq!(found(), Some(dir.path().join(name)));
    }
}
