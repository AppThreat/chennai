use super::*;
use std::process::Command;

#[test]
fn nothing_in_a_text_is_read_by_tmux() {
    assert_eq!(escaped("shop 2 high"), OsString::from("shop 2 high"));
    assert_eq!(escaped("#(touch x) #[fg=red] ##;"), OsString::from("##(touch x) ##[fg=red] ####\\;"));
    assert_eq!(escaped("a\nb\u{1b}[1m"), OsString::from("a b[1m"));
}

/// A server of its own, which is ended when this goes.
struct Server {
    program: PathBuf,
    folder: tempfile::TempDir,
}

impl Server {
    fn options(&self) -> Vec<OsString> {
        ["-S".into(), self.folder.path().join("s").into(), "-f".into(), "/dev/null".into()].into()
    }

    fn says(&self, args: &[&str]) -> String {
        let output = Command::new(&self.program).args(self.options()).args(args).output().unwrap();
        String::from_utf8_lossy(&output.stdout).trim_end().to_string()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.says(&["kill-server"]);
    }
}

#[test]
fn a_session_of_chennai_shows_the_status_and_another_one_is_not_changed() {
    let host = Host::system(None);
    // A machine without tmux has nothing to try.
    let Some(program) = host.find(Kind::Tmux) else { return };
    let server = Server { program: program.clone(), folder: tempfile::tempdir().unwrap() };
    let made = |name: &str| server.says(&["new-session", "-d", "-s", name, "-P", "-F", "#{pane_id}", "cat"]);
    let (own, other) = (made("chennai-shop"), made("work"));
    server.says(&["set-option", "-p", "-t", &own, PROJECT, "abc"]);
    let at = |pane: &str| {
        let mut host = host.clone();
        host.tmux_server = server.options();
        Tmux { host, program: program.clone(), pane: pane.to_string() }
    };
    let shared = |tmux| Shared {
        tmux,
        wanted: Default::default(),
        wake: Condvar::new(),
        line: Default::default(),
        passes: AtomicBool::new(false),
    };
    let status = |pane: &str| server.says(&["display-message", "-p", "-t", pane, "#{@chennai_status}"]);
    let line = |name: &str| server.says(&["show-options", "-qv", "-t", name, "status-right"]);

    let shop = shared(at(&own));
    shop.write("#(touch x) 40%;");
    assert_eq!(status(&own), "##(touch x) 40%;");
    assert!(line("chennai-shop").contains(LINE), "{}", line("chennai-shop"));
    let work = shared(at(&other));
    work.write("work 1 high");
    assert_eq!(status(&other), "work 1 high");
    assert_eq!(line("work"), "");

    shop.end();
    work.end();
    assert_eq!((status(&own), status(&other), line("chennai-shop")), (String::new(), String::new(), String::new()));
    // Nothing is written after the end.
    shop.write("late");
    assert_eq!(status(&own), "");
}
