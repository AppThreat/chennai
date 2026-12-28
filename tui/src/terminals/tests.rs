//! The rules of when and where a terminal is opened, on machines that are made up.

use super::detect::{Host, System};
use super::*;

fn host(system: System, env: &[(&str, &str)]) -> Host {
    Host {
        system,
        env: env.iter().map(|(n, v)| (n.into(), v.into())).collect(),
        applications: Vec::new(),
        folders: Vec::new(),
        kept_out: Vec::new(),
        exe: "/opt/chennai".into(),
        tty: None,
        patience: Duration::from_secs(10),
        osascript: "/nonexistent/osascript".into(),
        open: "/nonexistent/open".into(),
    }
}

const REX: [(&str, &str); 2] = [("TERM_PROGRAM", "rex"), ("REX_BLOCK", "block:1")];
const GHOSTTY: [(&str, &str); 1] = [("TERM_PROGRAM", "ghostty")];

#[test]
fn the_terminal_is_told_by_its_variables_also_under_tmux() {
    let inside = |env: &[(&str, &str)]| host(System::Mac, env).inside();
    assert_eq!(inside(&REX), Some(Kind::Rex));
    assert_eq!(inside(&[("TERM_PROGRAM", "rex")]), None);
    assert_eq!(inside(&GHOSTTY), Some(Kind::Ghostty));
    for multiplexer in ["tmux", "screen"] {
        assert_eq!(inside(&[("TERM_PROGRAM", multiplexer), ("REX_BLOCK", "b")]), Some(Kind::Rex));
        assert_eq!(inside(&[("TERM_PROGRAM", multiplexer), ("GHOSTTY_SURFACE_ID", "1")]), Some(Kind::Ghostty));
        assert_eq!(inside(&[("TERM_PROGRAM", multiplexer)]), None);
    }
    // Variables that are left over in another terminal say nothing.
    assert_eq!(inside(&[("TERM_PROGRAM", "Apple_Terminal"), ("REX_BLOCK", "b"), ("GHOSTTY_SURFACE_ID", "1")]), None);
    assert_eq!(inside(&[]), None);
}

#[test]
fn only_a_named_terminal_that_is_not_the_present_one_is_moved_to() {
    let apple = host(System::Mac, &[("TERM_PROGRAM", "Apple_Terminal")]);
    let go = |host: &Host, choice| host.destination(choice, false, true, None);
    assert_eq!(go(&apple, Choice::Ghostty), Some(Kind::Ghostty));
    assert_eq!(go(&apple, Choice::Rex), Some(Kind::Rex));
    assert_eq!(go(&apple, Choice::Auto), None);
    assert_eq!(go(&apple, Choice::Off), None);
    let rex = host(System::Mac, &REX);
    assert_eq!(go(&rex, Choice::Rex), None);
    assert_eq!(go(&rex, Choice::Ghostty), Some(Kind::Ghostty));
}

#[test]
fn headless_runs_runs_without_a_terminal_remote_ones_and_moved_ones_stay() {
    let apple = host(System::Mac, &[]);
    assert_eq!(apple.destination(Choice::Rex, true, true, None), None);
    assert_eq!(apple.destination(Choice::Rex, false, false, None), None);
    assert_eq!(apple.destination(Choice::Rex, false, true, Some(Kind::Rex)), None);
    assert_eq!(apple.destination(Choice::Ghostty, false, true, Some(Kind::Rex)), None);
    for remote in ["SSH_CONNECTION", "SSH_TTY"] {
        assert_eq!(host(System::Mac, &[(remote, "x")]).destination(Choice::Rex, false, true, None), None);
    }
}

#[test]
fn an_editor_is_split_off_only_in_the_chosen_terminal() {
    let rex = host(System::Mac, &REX);
    assert_eq!(rex.split(Choice::Rex), Some(Kind::Rex));
    assert_eq!(rex.split(Choice::Ghostty), None);
    assert_eq!(rex.split(Choice::Auto), None);
    assert_eq!(rex.split(Choice::Off), None);
}

#[cfg(unix)]
mod machine {
    use super::*;
    use std::path::Path;

    /// A machine with a Rex and a Ghostty application below `dir`.
    fn mac(dir: &Path, env: &[(&str, &str)]) -> Host {
        let mut host = host(System::Mac, env);
        host.applications = vec![dir.join("Applications")];
        host
    }

    fn put(file: &Path, script: &str) {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        crate::test_program::write(file, format!("#!/bin/sh\n{script}\n"));
    }

    const APP_REX: &str = "Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex";
    const APP_GHOSTTY: &str = "Applications/Ghostty.app/Contents/MacOS/ghostty";

    #[test]
    fn auto_takes_the_present_terminal_or_else_ghostty_before_rex() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(mac(dir.path(), &[]).preferred(Choice::Auto), None);
        put(&dir.path().join(APP_REX), "exit 0");
        assert_eq!(mac(dir.path(), &[]).preferred(Choice::Auto), Some(Kind::Rex));
        put(&dir.path().join(APP_GHOSTTY), "exit 0");
        assert_eq!(mac(dir.path(), &[]).preferred(Choice::Auto), Some(Kind::Ghostty));
        assert_eq!(mac(dir.path(), &REX).preferred(Choice::Auto), Some(Kind::Rex));
        assert_eq!(mac(dir.path(), &[]).preferred(Choice::Rex), Some(Kind::Rex));
        assert_eq!(mac(dir.path(), &REX).preferred(Choice::Off), None);
    }

    #[test]
    fn rex_is_looked_for_beside_its_terminal_then_on_path_then_in_the_application() {
        let dir = tempfile::tempdir().unwrap();
        let (own, path, project) = (dir.path().join("own"), dir.path().join("bin"), dir.path().join("project"));
        put(&dir.path().join(APP_REX), "exit 0");
        put(&project.join("rex"), "exit 0");
        let env = [
            ("REX_BIN_DIR", own.to_str().unwrap()),
            ("PATH", &format!("{}:{}", project.display(), path.display())),
        ];
        let mut host = mac(dir.path(), &env);
        host.kept_out = vec![project];
        assert_eq!(host.find(Kind::Rex), Some(dir.path().join(APP_REX)));
        put(&path.join("rex"), "exit 0");
        assert_eq!(host.find(Kind::Rex), Some(path.join("rex")));
        put(&own.join("rex"), "exit 0");
        assert_eq!(host.find(Kind::Rex), Some(own.join("rex")));
    }

    #[test]
    fn linux_takes_path_and_a_few_folders_and_windows_takes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        put(&dir.path().join("extra/rex"), "exit 0");
        put(&dir.path().join("extra/ghostty"), "exit 0");
        let mut linux = host(System::Linux, &[]);
        linux.folders = vec![dir.path().join("extra")];
        assert_eq!(linux.installed().iter().map(|f| f.kind).collect::<Vec<_>>(), [Kind::Rex]);
        let path = dir.path().join("extra");
        let linux = host(System::Linux, &[("PATH", path.to_str().unwrap())]);
        assert_eq!(linux.installed().iter().map(|f| f.kind).collect::<Vec<_>>(), [Kind::Ghostty, Kind::Rex]);
        let mut windows = mac(dir.path(), &[("PATH", path.to_str().unwrap())]);
        windows.system = System::Windows;
        assert!(windows.installed().is_empty());
        let launch = Launch::new("/bin/true", Vec::new());
        assert!(windows.open(Kind::Rex, &launch, Place::Window).unwrap_err().contains("Windows"));
    }

    /// A `rex` that writes down how it was called, answers, and takes the file as `terminal-run` does.
    fn fake_rex(dir: &Path, takes: bool) {
        let log = dir.join("log");
        let rm = if takes { "for last; do :; done; rm \"$last\"" } else { ":" };
        put(
            &dir.join(APP_REX),
            &format!(
                "echo \"$*\" >> '{}'\ncase \"$1 $2\" in\n'client ls') echo '{{\"clients\":[{{\"info\":{{\"kind\":\"app\"}},\"session_ids\":[\"session:9\"]}}]}}';;\n\
                 'block inspect') echo '{{\"session_id\":\"session:3\"}}';;\n*) {rm}; echo '{{\"block_ids\":[\"block:7\"]}}';;\nesac",
                log.display()
            ),
        );
    }

    fn calls(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("log")).unwrap().lines().map(str::to_string).collect()
    }

    #[test]
    fn rex_splits_the_present_pane_and_else_opens_a_window_in_the_session() {
        let launch = Launch::new("/usr/bin/vim", vec!["x".into()]).in_folder("/");
        let open = |env: &[(&str, &str)], place| {
            let dir = tempfile::tempdir().unwrap();
            fake_rex(dir.path(), true);
            let opened = mac(dir.path(), env).open(Kind::Rex, &launch, place).unwrap();
            (opened, calls(dir.path()))
        };
        let (opened, calls) = open(&REX, Place::Beside);
        assert_eq!(opened.pane.as_deref(), Some("block:7"));
        assert!(calls[0].starts_with("split -b block:1 --split=right --label vim -c / --shell=none --json -- /opt/chennai terminal-run "), "{calls:?}");
        assert!(!calls[0].contains("ANTHROPIC"));
        let (_, calls) = open(&REX, Place::Window);
        assert_eq!(calls[0], "block inspect block:1 --json");
        assert!(calls[1].starts_with("window new vim -s session:3 -c /"), "{calls:?}");
        let (_, calls) = open(&[], Place::Beside);
        assert_eq!(calls[0], "client ls --json");
        assert!(calls[1].starts_with("window new vim -s session:9"), "{calls:?}");
    }

    #[test]
    fn a_program_that_does_not_start_is_an_error_and_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        fake_rex(dir.path(), false);
        let mut host = mac(dir.path(), &REX);
        host.patience = Duration::from_millis(100);
        let why = host.open(Kind::Rex, &Launch::new("/usr/bin/vim", Vec::new()), Place::Beside).unwrap_err();
        assert!(why.contains("Rex: the program did not start"), "{why}");
        let file = calls(dir.path())[0].rsplit(' ').next().unwrap().to_string();
        assert!(!Path::new(&file).exists(), "{file}");
    }

    #[test]
    fn ghostty_is_told_by_the_script_and_an_old_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        put(&dir.path().join(APP_GHOSTTY), "echo 'Ghostty 1.2.0'");
        let launch = Launch::new("/usr/bin/vim", Vec::new()).in_folder("/");
        let mut host = mac(dir.path(), &GHOSTTY);
        assert!(host.open(Kind::Ghostty, &launch, Place::Window).unwrap_err().contains("1.3 or later"));
        put(&dir.path().join(APP_GHOSTTY), "echo 'Ghostty 1.4.0'");
        // The command of the fourth argument names the file last, in quotes.
        let script = format!(
            "cat > '{0}/script'; printf '%s\\n' \"$@\" > '{0}/args'; file=${{3##* }}; eval rm \"$file\"; echo 'split 42'",
            dir.path().display()
        );
        host.osascript = dir.path().join("osascript");
        put(&host.osascript, &script);
        host.tty = Some("/dev/ttys009".into());
        let opened = host.open(Kind::Ghostty, &launch, Place::Beside).unwrap();
        assert_eq!(opened, Opened { said: "opened in a split in Ghostty".into(), pane: Some("42".into()) });
        let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
        assert!(args.ends_with("/dev/ttys009\n"), "{args}");
        assert!(std::fs::read_to_string(dir.path().join("script")).unwrap().contains("com.mitchellh.ghostty"));
    }
}
