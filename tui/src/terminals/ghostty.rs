//! Opening a program in Ghostty: with AppleScript on macOS, and as a window of its own on Linux,
//! where Ghostty has no command for a split.

use super::detect::{Host, System};
use super::workspace::{CHENNAI_WIDTH, Commands, SHELL_HEIGHT, Workspace};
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
					if (item 4 of argv) is "keep" then focus pane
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

/// A window with chennai at the left, the editor at the right and the shell below it. The commands
/// are arguments, and the editor's is empty when there is none. It says the IDs and the devices of
/// the panes.
const WORKSPACE: &str = r#"on run argv
	set theFolder to item 1 of argv
	tell application id "com.mitchellh.ghostty"
		set settings to new surface configuration
		set initial working directory of settings to theFolder
		set command of settings to item 2 of argv
		set made to new window with configuration settings
		set mainPane to focused terminal of selected tab of made
		if (item 3 of argv) is not "" then
			set command of settings to item 3 of argv
			set upperPane to split mainPane direction right with configuration settings
			set command of settings to item 4 of argv
			try
				set lowerPane to split upperPane direction down with configuration settings
			on error
				-- An editor that has ended took its pane with it, and the shell gets that place.
				set lowerPane to split mainPane direction right with configuration settings
				set upperPane to lowerPane
			end try
		else
			set command of settings to item 4 of argv
			set upperPane to split mainPane direction right with configuration settings
			set lowerPane to upperPane
		end if
		focus mainPane
		activate
		delay 0.5
		try
			set upperSeen to (id of upperPane) & (tty of upperPane)
		on error
			-- The editor ended in the meantime, and the shell has its place.
			set upperPane to lowerPane
		end try
		return (id of mainPane) & " " & (id of upperPane) & " " & (tty of mainPane) & " " & (tty of upperPane) & " " & (tty of lowerPane)
	end tell
end run
"#;

/// Moves a divider by a number of pixels. The arguments are the ID of the pane and the action.
const RESIZE: &str = r#"on run argv
	tell application id "com.mitchellh.ghostty"
		perform action (item 2 of argv) on (first terminal whose id is (item 1 of argv))
	end tell
end run
"#;

/// How far to move the divider so that the first pane has `share` percent of the two, in the pixels
/// of the panes, and which way: `more` when the first has to grow, else `less`.
fn move_by<'a>(first: u32, second: u32, share: u8, more: &'a str, less: &'a str) -> Option<(&'a str, u32)> {
    let want = (first + second) * u32::from(share) / 100;
    let by = want.abs_diff(first);
    (by > 4).then_some((if want > first { more } else { less }, by))
}

/// The width and the height of the pane of the device `tty`, in pixels.
#[cfg(unix)]
fn pixels(tty: &str) -> Option<(u32, u32)> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::fd::AsRawFd;
    #[repr(C)]
    struct Size {
        rows: u16,
        columns: u16,
        width: u16,
        height: u16,
    }
    unsafe extern "C" {
        fn ioctl(file: i32, request: std::ffi::c_ulong, ...) -> i32;
    }
    // TIOCGWINSZ of macOS, the only system on which Ghostty is scripted.
    const WINDOW_SIZE: std::ffi::c_ulong = 0x4008_7468;
    // O_NOCTTY of macOS, so that the device does not become the terminal of this process.
    const NO_CONTROL: i32 = 0x2_0000;
    let file = std::fs::OpenOptions::new().read(true).custom_flags(NO_CONTROL).open(tty).ok()?;
    let mut size = Size { rows: 0, columns: 0, width: 0, height: 0 };
    // SAFETY: the request writes one `Size` to the place that is given.
    let done = unsafe { ioctl(file.as_raw_fd(), WINDOW_SIZE, &raw mut size) };
    (done == 0 && size.width > 0 && size.height > 0).then(|| (size.width.into(), size.height.into()))
}

#[cfg(not(unix))]
fn pixels(_: &str) -> Option<(u32, u32)> {
    None
}

/// Give chennai its share of the width and the shell its share of the height. A pane whose size
/// cannot be read stays at half.
fn resize(host: &Host, ids: [&str; 2], ttys: [&str; 3], editor: bool) {
    let [left, upper, lower] = ttys.map(pixels);
    let run = |id: &str, action: &str, by: u32| {
        let mut script = Command::new(&host.osascript);
        script.args(["-", id, &format!("resize_split:{action},{by}")]);
        let _ = answer(script, RESIZE, PERMISSION);
    };
    if let (Some(left), Some(upper)) = (left, upper)
        && let Some((way, by)) = move_by(left.0, upper.0, CHENNAI_WIDTH, "right", "left")
    {
        run(ids[0], way, by);
    }
    if editor
        && let (Some(upper), Some(lower)) = (upper, lower)
        && let Some((way, by)) = move_by(upper.1, lower.1, 100 - SHELL_HEIGHT, "down", "up")
    {
        run(ids[1], way, by);
    }
}

pub(super) fn workspace(
    host: &Host,
    ghostty: &Path,
    workspace: &Workspace,
    commands: &Commands,
) -> Result<Opened, String> {
    check_version(ghostty)?;
    let editor = commands.editor.as_ref().map(|c| shell_line(c)).transpose()?.unwrap_or_default();
    let mut script = Command::new(&host.osascript);
    script.arg("-").arg(&workspace.chennai.cwd);
    script.args([shell_line(&commands.chennai)?, editor.clone(), shell_line(&commands.shell)?]);
    let output = answer(script, WORKSPACE, PERMISSION)?;
    if !output.status.success() {
        return Err(refusal(&complaint(&output)));
    }
    let said = String::from_utf8_lossy(&output.stdout);
    let words: Vec<&str> = said.split_whitespace().collect();
    if let [left, upper, a, b, c] = words[..] {
        resize(host, [left, upper], [a, b, c], !editor.is_empty());
    }
    let pane = words.first().map(|w| w.to_string());
    Ok(Opened { said: "opened a workspace in a new window of Ghostty".into(), pane, attach: None })
}

fn check_version(ghostty: &Path) -> Result<(), String> {
    let found = Found { kind: Kind::Ghostty, program: ghostty.to_path_buf() };
    match found.version().filter(|v| !has_scripting(v)) {
        Some(version) => Err(format!("Ghostty {version} is too old: chennai needs 1.3 or later")),
        None => Ok(()),
    }
}

/// `word` as one word for a shell, whatever it holds.
pub(super) fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

fn shell_line(command: &[OsString]) -> Result<String, String> {
    let words = command.iter().map(|word| word.to_str().map(quoted));
    let words: Option<Vec<_>> = words.collect();
    Ok(words.ok_or("Ghostty takes only commands whose names are Unicode")?.join(" "))
}

fn script_args(cwd: &Path, command: &[OsString], device: Option<&str>, keep: bool) -> Result<Vec<OsString>, String> {
    let keep = if keep { "keep" } else { "" };
    Ok(vec!["-".into(), cwd.into(), shell_line(command)?.into(), device.unwrap_or_default().into(), keep.into()])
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
    check_version(ghostty)?;
    let device = (place == Place::Beside && host.runs_in(Kind::Ghostty)).then_some(host.tty.as_deref()).flatten();
    let mut script = Command::new(&host.osascript);
    script.args(script_args(&launch.cwd, command, device, launch.keep_focus)?);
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
    process.args(window_args(&launch.cwd, command)).env_clear().envs(host.env_without_secrets().filter(|(n, _)| own(n)));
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
        let args = script_args(Path::new("/a \"b\"; do shell script"), &command, Some("/dev/ttys004"), false).unwrap();
        assert_eq!(args.len(), 5);
        assert_eq!(args[0], "-");
        assert_eq!(args[1], "/a \"b\"; do shell script");
        assert_eq!(args[3], "/dev/ttys004");
        assert_eq!(args[2], r#"'/My Apps/chennai' 'terminal-run' '/tmp/a "b" $HOME '\''c'\''/run.json'"#);
        assert_eq!(script_args(Path::new("/"), &command, None, true).unwrap()[3..], ["", "keep"].map(OsString::from));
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
    fn a_divider_moves_to_give_the_first_pane_its_share() {
        assert_eq!(move_by(919, 919, 60, "right", "left"), Some(("right", 183)));
        assert_eq!(move_by(492, 492, 70, "down", "up"), Some(("down", 196)));
        assert_eq!(move_by(700, 300, 60, "right", "left"), Some(("left", 100)));
        assert_eq!(move_by(600, 400, 60, "right", "left"), None);
    }

    #[test]
    fn the_script_takes_no_value_into_its_text() {
        for script in [SCRIPT, WORKSPACE, RESIZE] {
            assert!(script.contains("on run argv") && !script.contains('{') && !script.contains('%'));
        }
    }
}
