use super::view::{Scroll, Viewer};
use super::writer::for_test;
use super::*;
use crate::app::App;
use crate::model::Summary;
use crate::ui::theme::Theme;
use std::time::{Duration, Instant};

fn app() -> App {
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.chat.transcript = vec![
        AgentEntry::UserQuery("why is token=ghp_abcdefghijklmnopqrstuvwxyz0123456789 here?".into()),
        AgentEntry::Thinking("look at it first ".into()),
        AgentEntry::ToolCall {
            _id: "1".into(),
            name: "read_file".into(),
            input: serde_json::json!({ "path": "app.py" }),
            result: None,
            is_error: false,
        },
    ];
    app.chat.active = true;
    app
}

fn read_until(viewer: &mut Viewer, done: impl Fn(&Viewer) -> bool) {
    let start = Instant::now();
    loop {
        viewer.read();
        if done(viewer) {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(2), "not in time: {:?}", viewer.app.chat.transcript);
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Wait for a lock to be seen as free. A program that another test starts holds it for a moment
/// longer, between being made and running.
fn until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(2), "not in time");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn drawn(viewer: &mut Viewer, width: u16, height: u16) -> String {
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
    let theme = Theme::choose(Some("dark"), |_| None).unwrap();
    terminal.draw(|frame| crate::ui::render_agent_pane(frame, &mut viewer.app, &theme)).unwrap();
    terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect()
}

#[test]
fn the_pane_follows_the_transcript_without_secrets_and_knows_when_the_other_side_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let (mut pane, folder) = for_test(dir.path());
    let mut app = app();
    pane.follow(&app.chat);
    let mut viewer = Viewer::open(&folder).unwrap();
    assert!(Viewer::open(&folder).is_err(), "one pane at a time");
    assert!(pane.alive() && viewer.writer_lives());
    read_until(&mut viewer, |v| v.app.chat.transcript.len() == 3);
    let written = std::fs::read_to_string(folder.join(LOG)).unwrap();
    assert!(!written.contains("ghp_abc"), "{written}");
    #[cfg(unix)]
    for name in [LOG, WRITER_LOCK, VIEWER_LOCK] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(folder.join(name).metadata().unwrap().permissions().mode() & 0o777, 0o600, "{name}");
    }

    if let AgentEntry::ToolCall { result, .. } = &mut app.chat.transcript[2] {
        *result = Some("1: import flask".into());
    }
    app.chat.transcript.push(AgentEntry::Text("The answer is here.".into()));
    app.chat.transcript.push(AgentEntry::Done);
    app.chat.active = false;
    std::thread::sleep(Duration::from_millis(100));
    pane.follow(&app.chat);
    read_until(&mut viewer, |v| v.app.chat.transcript.len() == 5 && !v.app.chat.active);
    let screen = drawn(&mut viewer, 80, 24);
    assert!(screen.contains("The answer is here.") && screen.contains("read"), "{screen}");
    assert!(!screen.contains("Esc stop"), "{screen}");
    for (width, height) in [(1, 1), (20, 4), (200, 60)] {
        drawn(&mut viewer, width, height);
    }
    viewer.scroll(Scroll::Top);
    viewer.scroll(Scroll::Thinking);
    drawn(&mut viewer, 80, 10);

    // Another conversation takes the place of this one.
    app.chat.transcript = vec![AgentEntry::UserQuery("and now?".into())];
    app.clear_transcript();
    app.chat.transcript.push(AgentEntry::UserQuery("and now?".into()));
    std::thread::sleep(Duration::from_millis(100));
    pane.follow(&app.chat);
    read_until(&mut viewer, |v| v.app.chat.transcript.len() == 1);

    drop(viewer);
    // A closed pane is noticed.
    until(|| !pane.alive());
    let (mut pane, folder) = for_test(dir.path());
    pane.follow(&app.chat);
    let viewer = Viewer::open(&folder).unwrap();
    drop(pane);
    // The folder goes with the interface.
    until(|| !viewer.writer_lives());
    assert!(!folder.exists());
}

#[cfg(unix)]
#[test]
fn a_folder_that_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Viewer::open(dir.path()).err().unwrap().contains("this user alone"));
}

#[test]
fn the_last_word_of_an_answer_arrives_when_the_answer_ends() {
    let dir = tempfile::tempdir().unwrap();
    let (mut pane, folder) = for_test(dir.path());
    let mut app = app();
    app.chat.transcript = vec![AgentEntry::Text("here is the end".into())];
    app.chat.streaming = true;
    pane.follow(&app.chat);
    let mut viewer = Viewer::open(&folder).unwrap();
    let says = |v: &Viewer, text: &str| matches!(v.app.chat.transcript.first(), Some(AgentEntry::Text(t)) if t == text);
    read_until(&mut viewer, |v| says(v, "here is the "));

    // The text itself does not change any more.
    app.chat.transcript.push(AgentEntry::Done);
    app.chat.streaming = false;
    std::thread::sleep(Duration::from_millis(100));
    pane.follow(&app.chat);
    read_until(&mut viewer, |v| says(v, "here is the end"));
}
