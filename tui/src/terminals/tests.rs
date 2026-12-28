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
        tmux_server: Vec::new(),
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

const TMUX: [(&str, &str); 3] = [("TMUX", "/tmp/s,1,0"), ("TMUX_PANE", "%3"), ("TERM_PROGRAM", "tmux")];

#[test]
fn tmux_is_named_to_be_used_and_is_moved_to_also_over_ssh() {
    let tmux = host(System::Mac, &TMUX);
    assert_eq!(tmux.inside(), Some(Kind::Tmux));
    assert_eq!(tmux.destination(Choice::Tmux, false, true, None), None);
    assert_eq!(tmux.split(Choice::Tmux), Some(Kind::Tmux));
    assert_eq!(tmux.split(Choice::Auto), None);
    let remote = host(System::Linux, &[("SSH_TTY", "/dev/pts/1")]);
    assert_eq!(remote.destination(Choice::Tmux, false, true, None), Some(Kind::Tmux));
    assert_eq!(remote.destination(Choice::Tmux, true, true, None), None);
    assert_eq!(remote.destination(Choice::Tmux, false, true, Some(Kind::Tmux)), None);
    // A terminal that was started from a pane has the variables of tmux and is not in it.
    let left_over = [TMUX[0], TMUX[1], ("TERM_PROGRAM", "Apple_Terminal")];
    assert_eq!(host(System::Mac, &left_over).inside(), None);
    // An old tmux does not set TERM_PROGRAM.
    assert_eq!(host(System::Mac, &[TMUX[0], TMUX[1], ("TERM", "screen-256color")]).inside(), Some(Kind::Tmux));
    // Ghostty with tmux in it is both.
    let both = host(System::Mac, &[TMUX[0], TMUX[1], TMUX[2], ("GHOSTTY_SURFACE_ID", "1")]);
    assert_eq!((both.inside(), both.outer()), (Some(Kind::Tmux), Some(Kind::Ghostty)));
    assert_eq!(both.destination(Choice::Ghostty, false, true, None), None);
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
fn a_project_that_a_rex_pane_has_is_gone_to_when_rex_is_chosen_or_present() {
    let rex = host(System::Mac, &REX);
    let looks = |host: &Host, choice| host.looks_in_rex(choice, false, true, None);
    assert!(looks(&rex, Choice::Auto) && looks(&rex, Choice::Rex));
    assert!(looks(&host(System::Mac, &[]), Choice::Rex));
    assert!(!looks(&host(System::Mac, &[]), Choice::Auto) && !looks(&rex, Choice::Off) && !looks(&rex, Choice::Tmux));
    assert!(!rex.looks_in_rex(Choice::Rex, true, true, None) && !rex.looks_in_rex(Choice::Rex, false, false, None));
    assert!(!rex.looks_in_rex(Choice::Rex, false, true, Some(Kind::Rex)));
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
    use super::super::presence::Record;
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
                "echo \"$*\" >> '{}'\n[ \"$1\" = --autostart=false ] && shift\ncase \"$1 $2\" in\n'client ls') echo '{{\"clients\":[{{\"info\":{{\"kind\":\"app\"}},\"session_ids\":[\"session:9\"]}}]}}';;\n\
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
    fn a_rex_pane_is_focused_and_shown_where_an_application_is_connected() {
        let dir = tempfile::tempdir().unwrap();
        fake_rex(dir.path(), true);
        let mut host = mac(dir.path(), &[]);
        host.open = dir.path().join("open");
        put(&host.open, &format!("echo \"open $*\" >> '{}/log'", dir.path().display()));
        let rex = host.find(Kind::Rex).unwrap();
        super::super::rex::focus(&host, &rex, "block:4").unwrap();
        let calls = calls(dir.path());
        assert_eq!(calls[0], "--autostart=false block inspect block:4 --json");
        assert_eq!(calls[1], "--autostart=false focus -s session:3 block:4");
        assert_eq!(calls[2], "client ls --json");
        assert_eq!(calls.last().unwrap(), "open -b com.superlogical.rex");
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
        assert_eq!(opened, Opened { said: "opened in a split in Ghostty".into(), pane: Some("42".into()), attach: None });
        let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
        assert!(args.ends_with("/dev/ttys009\n\n"), "{args}");
        assert!(std::fs::read_to_string(dir.path().join("script")).unwrap().contains("com.mitchellh.ghostty"));
    }

    #[test]
    fn auto_never_takes_tmux_that_is_only_installed() {
        let dir = tempfile::tempdir().unwrap();
        put(&dir.path().join("tmux"), "exit 0");
        let host = mac(dir.path(), &[("PATH", dir.path().to_str().unwrap())]);
        assert_eq!(host.installed().iter().map(|f| f.kind).collect::<Vec<_>>(), [Kind::Tmux]);
        assert_eq!(host.preferred(Choice::Auto), None);
        assert_eq!(host.preferred(Choice::Tmux), Some(Kind::Tmux));
    }

    /// A tmux server of the test, which ends with this value.
    struct Server {
        host: Host,
        dir: tempfile::TempDir,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.run(&["kill-server"]);
        }
    }

    impl Server {
        /// None where the machine has no tmux.
        fn start() -> Option<Server> {
            let dir = tempfile::tempdir().unwrap();
            let mut host = Host::system(None);
            host.env.retain(|(n, _)| n != "TMUX" && n != "TMUX_PANE" && n != "TERM_PROGRAM");
            host.env.push(("TEST_API_KEY".into(), "sk-test".into()));
            host.tmux_server = ["-S".into(), dir.path().join("socket").into(), "-f".into(), "/dev/null".into()].into();
            // It takes the file, as `terminal-run` does, and stays, as an interface does.
            host.exe = dir.path().join("chennai");
            put(&host.exe, "rm \"$2\"\nexec sleep 60");
            host.find(Kind::Tmux)?;
            Some(Server { host, dir })
        }

        fn run(&self, args: &[&str]) -> String {
            let mut tmux = Command::new(self.host.find(Kind::Tmux).unwrap());
            let output = tmux.args(&self.host.tmux_server).args(args).output().unwrap();
            String::from_utf8_lossy(&output.stdout).trim_end().to_string()
        }

        fn launch(&self, project: &str) -> Launch {
            let project = self.dir.path().join(project);
            std::fs::create_dir_all(&project).unwrap();
            Launch::new("/opt/chennai", Vec::new()).in_folder(&project).on(project)
        }

        fn open(&self, launch: &Launch, place: Place) -> Opened {
            self.host.open(Kind::Tmux, launch, place).unwrap()
        }
    }

    #[test]
    fn a_project_gets_a_session_of_its_own_that_is_found_again_while_it_runs() {
        let Some(server) = Server::start() else { return };
        let running = |launch: &Launch| {
            let tmux = server.host.find(Kind::Tmux).unwrap();
            super::super::tmux::running(&server.host, &tmux, launch.project.as_deref().unwrap())
        };
        let (shop, other) = (server.launch("a/shop"), server.launch("b/shop"));
        assert_eq!(running(&shop), None);
        let first = server.open(&shop, Place::Here);
        let second = server.open(&other, Place::Here);
        assert_eq!(server.run(&["list-sessions", "-F", "#{session_name}"]), "chennai-shop\nchennai-shop-2");
        assert_eq!((running(&shop), running(&other)), (first.attach.clone(), second.attach.clone()));
        assert_ne!(first.attach, second.attach);
        server.run(&["kill-pane", "-t", first.pane.as_deref().unwrap()]);
        assert_eq!(running(&shop), None);
    }

    #[test]
    fn the_name_of_a_folder_runs_nothing_in_tmux_and_the_server_keeps_no_key() {
        let Some(server) = Server::start() else { return };
        let marker = server.dir.path().join("ran");
        std::fs::create_dir_all(server.dir.path().join("x")).unwrap();
        let bad = server.launch("#(touch ran);");
        let opened = server.open(&bad, Place::Here);
        std::thread::sleep(Duration::from_millis(300));
        assert!(!marker.exists());
        assert!(!server.run(&["show-environment", "-g"]).contains("sk-test"));
        let folder = server.run(&["display-message", "-p", "-t", opened.pane.as_deref().unwrap(), "#{pane_current_path}"]);
        assert!(folder.ends_with("/#(touch ran);"), "{folder}");
    }

    #[test]
    fn an_editor_splits_the_pane_and_opens_a_window_where_there_is_no_room() {
        let Some(mut server) = Server::start() else { return };
        let launch = server.launch("shop");
        let first = server.open(&launch, Place::Here).pane.unwrap();
        server.host.env.extend([("TMUX", "x"), ("TMUX_PANE", &first), ("TERM_PROGRAM", "tmux")].map(|(n, v)| (n.into(), v.into())));
        assert_eq!(server.open(&launch, Place::Beside).said, "opened in a split in tmux");
        assert_eq!(server.run(&["list-panes", "-t", &first, "-F", "x"]), "x\nx");
        for _ in 0..12 {
            if server.open(&launch, Place::Beside).said.contains("window") {
                assert_eq!(server.run(&["list-windows", "-F", "x"]), "x\nx");
                return;
            }
        }
        panic!("the pane always had room");
    }

    #[test]
    fn a_window_opens_in_the_session_that_a_client_shows() {
        let Some(server) = Server::start() else { return };
        let launch = server.launch("shop");
        server.open(&launch, Place::Here);
        server.open(&launch, Place::Here);
        // In control mode a client needs no terminal, and it stays until its input ends.
        let mut client = Command::new(server.host.find(Kind::Tmux).unwrap())
            .args(&server.host.tmux_server)
            .args(["-C", "attach", "-t", "chennai-shop-2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if !server.run(&["list-clients"]).is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let opened = server.open(&launch, Place::Window);
        assert_eq!(opened.said, "opened in a new window in tmux");
        assert_eq!(server.run(&["list-windows", "-t", "chennai-shop-2", "-F", "x"]), "x\nx");
        assert_eq!(server.run(&["list-windows", "-t", "=chennai-shop:", "-F", "x"]), "x");
        drop(client.stdin.take());
        let _ = client.wait();
    }

    fn workspace(server: &Server) -> super::super::workspace::Workspace {
        let chennai = server.launch("shop");
        let mut shell = Launch::new("/bin/sh", Vec::new()).in_folder(&chennai.cwd);
        shell.plain = true;
        let editor = Some(Launch::new("/usr/bin/vi", vec![".".into()]).in_folder(&chennai.cwd));
        super::super::workspace::Workspace { chennai, editor, shell, size: Some((200, 50)) }
    }

    #[test]
    fn a_workspace_of_tmux_has_chennai_at_the_left_and_is_gone_to_and_listed() {
        let Some(mut server) = Server::start() else { return };
        let mut space = workspace(&server);
        let opened = server.host.open_workspace(Kind::Tmux, &space).unwrap();
        let first = opened.pane.unwrap();
        let sizes = server.run(&["list-panes", "-t", &first, "-F", "#{pane_left} #{pane_top} #{pane_width} #{pane_height}"]);
        let panes: Vec<Vec<u32>> =
            sizes.lines().map(|l| l.split(' ').map(|w| w.parse().unwrap()).collect()).collect();
        assert_eq!(panes.len(), 3, "{sizes}");
        assert!((115..=125).contains(&panes[0][2]) && panes[1][0] > panes[0][2] && panes[2][1] > 0, "{sizes}");
        assert_eq!(server.run(&["display-message", "-p", "-t", "chennai-shop", "#{pane_id}"]), first);
        let tmux = server.host.find(Kind::Tmux).unwrap();
        let project = space.chennai.project.as_deref().unwrap();
        assert_eq!(super::super::tmux::running(&server.host, &tmux, project), Some(first.clone()));

        let record = Record {
            pid: 1, since: 0, terminal: Kind::Tmux, pane: first.clone(), server: None, projects: Vec::new(), current: 0,
        };
        assert_eq!(super::super::tmux::attached(&server.host, &tmux, &record), Some(false));
        let gone = super::super::tmux::go(&server.host, &tmux, &record, true).unwrap();
        assert_eq!(gone, Gone::Attach { pane: first.clone(), server: None });
        let why = super::super::tmux::go(&server.host, &tmux, &record, false).unwrap_err();
        assert!(why.contains("attach -t"), "{why}");
        let gone_pane = Record { pane: "%999".into(), ..record };
        assert_eq!(super::super::tmux::attached(&server.host, &tmux, &gone_pane), None);
        assert!(super::super::tmux::go(&server.host, &tmux, &gone_pane, true).is_err());

        // Without an editor the shell has the right side, and inside tmux the window is new.
        space.editor = None;
        server.host.env.extend([("TMUX", "x"), ("TMUX_PANE", &first), ("TERM_PROGRAM", "tmux")].map(|(n, v)| (n.into(), v.into())));
        let second = server.host.open_workspace(Kind::Tmux, &space).unwrap();
        assert_eq!((second.said.as_str(), second.attach), ("opened a workspace in a new window of tmux", None));
        assert_eq!(server.run(&["list-panes", "-t", second.pane.as_deref().unwrap(), "-F", "x"]), "x\nx");
    }

    #[test]
    fn a_split_that_keeps_the_focus_leaves_it_where_the_keys_are() {
        let Some(mut server) = Server::start() else { return };
        let mut launch = server.launch("shop");
        let first = server.open(&launch, Place::Here).pane.unwrap();
        server.host.env.extend([("TMUX", "x"), ("TMUX_PANE", &first), ("TERM_PROGRAM", "tmux")].map(|(n, v)| (n.into(), v.into())));
        launch.keep_focus = true;
        server.open(&launch, Place::Beside);
        assert_eq!(server.run(&["display-message", "-p", "-t", "chennai-shop", "#{pane_id}"]), first);
    }

    #[test]
    fn a_workspace_of_rex_is_a_tab_with_two_splits_and_one_that_fails_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        fake_rex(dir.path(), true);
        let host = mac(dir.path(), &REX);
        let project = dir.path().to_path_buf();
        let chennai = Launch::new("/opt/chennai", Vec::new()).in_folder(&project).on(&project);
        let editor = Launch::new("/usr/bin/vim", vec![".".into()]).in_folder(&project);
        let mut shell = Launch::new("/bin/sh", Vec::new()).in_folder(&project);
        shell.plain = true;
        let space = super::super::workspace::Workspace { chennai, editor: Some(editor), shell, size: None };
        // The stand-in takes only the file of the last command that it is given.
        let mut waiting = host.clone();
        waiting.patience = Duration::from_millis(300);
        let _ = waiting.open_workspace(Kind::Rex, &space);
        let calls = calls(dir.path());
        assert!(calls[1].starts_with("window new chennai -s session:3 -c "), "{calls:?}");
        assert!(calls[2].starts_with("split -b block:7 --split=right --ratio 40 --label vim --focus=false "), "{calls:?}");
        assert!(calls[3].starts_with("split -b block:7 --split=below --ratio 30 --label shell --focus=false "), "{calls:?}");
        assert!(calls.iter().any(|c| c.contains("focus block:7")), "{calls:?}");
    }

    #[test]
    fn a_window_without_anyone_who_looks_at_tmux_says_how_to_see_it() {
        let Some(server) = Server::start() else { return };
        let opened = server.open(&server.launch("shop"), Place::Window);
        assert_eq!(opened.said, "opened in tmux. To see it, run: tmux attach -t chennai-shop");
        assert_eq!(opened.attach, None);
    }
}
