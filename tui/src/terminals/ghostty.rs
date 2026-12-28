//! Opening a program in Ghostty: with AppleScript on macOS, and as a window of its own on Linux,
//! where Ghostty has no command for a split.

use super::detect::{Host, System};
use super::{Found, Kind, Launch, Opened, Place, answer, complaint};
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// A first use can show a question of macOS, which waits for the user.
const PERMISSION: Duration = Duration::from_secs(60);

/// The script never changes: every value reaches it as an argument. It takes the folder, the
/// command and the device of the pane to split, which is empty for a window.
const SCRIPT: &str = r#"on run argv
	set theFolder to item 1 of argv
	set theCommand to item 2 of argv
	set theDevice to item 3 of argv
	tell application id "com.mitchellh.ghostty"
		set settings to new surface configuration
		set initial working directory of settings to theFolder
		set command of settings to theCommand
		if theDevice is not "" then
			repeat with pane in terminals
				set found to false
				try
					set found to (tty of pane is theDevice)
				end try
				if found then
					set made to split pane direction right with configuration settings
					return "split " & (id of made)
				end if
			end repeat
		end if
		set made to new window with configuration settings
		activate
		return "window " & (id of focused terminal of selected tab of made)
	end tell
end run
"#;

/// `word` as one word for a shell, whatever it holds.
pub(super) fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

fn shell_line(command: &[OsString]) -> Result<String, String> {
    let words = command.iter().map(|word| word.to_str().map(quoted));
    let words: Option<Vec<_>> = words.collect();
    Ok(words.ok_or("Ghostty takes only commands whose names are Unicode")?.join(" "))
}

fn script_args(cwd: &Path, command: &[OsString], device: Option<&str>) -> Result<Vec<OsString>, String> {
    Ok(vec!["-".into(), cwd.into(), shell_line(command)?.into(), device.unwrap_or_default().into()])
}

fn window_args(cwd: &Path, command: &[OsString]) -> Vec<OsString> {
    let mut folder = OsString::from("--working-directory=");
    folder.push(cwd);
    [folder, "-e".into()].into_iter().chain(command.iter().cloned()).collect()
}

/// Whether Ghostty of this version can be told what to do by a script.
fn has_scripting(version: &str) -> bool {
    let mut parts = version.split(['.', '-', '+']).map(|p| p.parse::<u32>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    (major, parts.next().unwrap_or(0)) >= (1, 3)
}

/// What a script that failed says, with what to do about the usual reasons.
fn refusal(said: &str) -> String {
    if said.contains("-1743") {
        return "Ghostty: macOS does not let this program control it. Allow it in System Settings, \
                Privacy & Security, Automation."
            .into();
    }
    format!("Ghostty: {said} (its setting macos-applescript must not be false)")
}

pub(super) fn open(host: &Host, ghostty: &Path, launch: &Launch, place: Place, command: &[OsString]) -> Result<Opened, String> {
    if host.system != System::Mac {
        return window(host, ghostty, launch, command);
    }
    let found = Found { kind: Kind::Ghostty, program: ghostty.to_path_buf() };
    if let Some(version) = found.version().filter(|v| !has_scripting(v)) {
        return Err(format!("Ghostty {version} is too old: chennai needs 1.3 or later"));
    }
    let device = (place == Place::Beside && host.runs_in(Kind::Ghostty)).then_some(host.tty.as_deref()).flatten();
    let mut script = Command::new(&host.osascript);
    script.args(script_args(&launch.cwd, command, device)?);
    let output = answer(script, SCRIPT, PERMISSION)?;
    if !output.status.success() {
        return Err(refusal(&complaint(&output)));
    }
    let said = String::from_utf8_lossy(&output.stdout);
    let (how, pane) = said.trim().split_once(' ').unwrap_or((said.trim(), ""));
    let said = match how {
        "split" => "opened in a split in Ghostty",
        _ => "opened in a new window in Ghostty",
    };
    Ok(Opened { said: said.into(), pane: (!pane.is_empty()).then(|| pane.to_string()), attach: None })
}

fn window(host: &Host, ghostty: &Path, launch: &Launch, command: &[OsString]) -> Result<Opened, String> {
    let mut process = Command::new(ghostty);
    let own = |name: &OsStr| !super::handover::of_a_terminal(name);
    process.args(window_args(&launch.cwd, command)).env_clear().envs(host.env.iter().filter(|(n, _)| own(n)).map(|(n, v)| (n, v)));
    process.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // A Ctrl+C here is not meant for the window.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut process, 0);
    let mut child = process.spawn().map_err(|e| format!("Ghostty did not start: {e}"))?;
    std::thread::spawn(move || child.wait());
    Ok(Opened { said: "opened in a new window in Ghostty".into(), pane: None, attach: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_values_of_the_script_are_arguments_and_the_command_is_quoted_for_a_shell() {
        let command: Vec<OsString> = ["/My Apps/chennai", "terminal-run", "/tmp/a \"b\" $HOME 'c'/run.json"].map(Into::into).into();
        let args = script_args(Path::new("/a \"b\"; do shell script"), &command, Some("/dev/ttys004")).unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(args[0], "-");
        assert_eq!(args[1], "/a \"b\"; do shell script");
        assert_eq!(args[3], "/dev/ttys004");
        assert_eq!(args[2], r#"'/My Apps/chennai' 'terminal-run' '/tmp/a "b" $HOME '\''c'\''/run.json'"#);
        assert_eq!(script_args(Path::new("/"), &command, None).unwrap()[3], "");
    }

    #[cfg(unix)]
    #[test]
    fn a_shell_reads_the_quoted_words_back_as_they_were() {
        let words = ["a b", "say \"x\"", "$HOME `id`", "it's", "", "x;y|z&", "\\", "line\nbreak"];
        let line = format!("printf '%s\\0' {}", words.map(quoted).join(" "));
        let said = Command::new("/bin/sh").args(["-c", &line]).output().unwrap().stdout;
        let read: Vec<_> = said.split(|b| *b == 0).map(|w| String::from_utf8_lossy(w).into_owned()).collect();
        assert_eq!(read[..words.len()], words);
    }

    #[test]
    fn on_linux_a_window_gets_the_folder_and_the_command() {
        let command: Vec<OsString> = ["/usr/bin/chennai", "terminal-run", "/tmp/r"].map(Into::into).into();
        assert_eq!(
            window_args(Path::new("/my project"), &command),
            ["--working-directory=/my project", "-e", "/usr/bin/chennai", "terminal-run", "/tmp/r"]
        );
    }

    #[test]
    fn a_script_needs_ghostty_1_3_and_a_refusal_says_where_to_allow_it() {
        assert!(has_scripting("1.3.0") && has_scripting("1.4.0") && has_scripting("2.0"));
        assert!(!has_scripting("1.2.3") && !has_scripting("1.0.0"));
        assert!(refusal("execution error: Not authorized (-1743)").contains("System Settings, Privacy & Security, Automation"));
        assert!(refusal("execution error: nope (-1)").contains("macos-applescript"));
    }

    #[test]
    fn the_script_takes_no_value_into_its_text() {
        assert!(SCRIPT.contains("on run argv") && !SCRIPT.contains('{') && !SCRIPT.contains('%'));
    }
}
