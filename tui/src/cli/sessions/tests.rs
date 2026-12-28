use super::*;
use chennai::app::{App, InitPhase, Panel};
use chennai::config::{Config, Limits};
use chennai::driver::Driver;
use chennai::hub::Template;
use chennai::model::Summary;
use chennai::wake::Waker;

fn hub(names: &[&str]) -> (tempfile::TempDir, Hub) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    let limits = Limits { engines: 4, engine_memory_percent: 25, analyzers: 1, model_calls: 4, workflows: 2, conversations: 4 };
    let mut hub = Hub::new(Template::new(config.clone()), limits, Waker::default());
    for name in names {
        let path = dir.path().join(name);
        std::fs::create_dir_all(&path).unwrap();
        let reserved = hub.reserve(&path);
        let app = App::new(None, "x".into(), Summary::default(), None);
        hub.adopt(reserved, Driver::new(app, config.clone(), None, path.join("reports")));
    }
    (dir, hub)
}

fn press(hub: &mut Hub, view: &mut View, code: KeyCode) {
    key(hub, view, KeyEvent::new(code, KeyModifiers::NONE));
}

fn lead(hub: &mut Hub, view: &mut View, c: char) {
    key(hub, view, KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL));
    press(hub, view, KeyCode::Char(c));
}

#[test]
fn ctrl_t_leads_and_the_list_is_searched() {
    let (_dir, mut hub) = hub(&["alpha", "beta", "gamma"]);
    let mut view = View::default();
    lead(&mut hub, &mut view, 'n');
    assert_eq!(hub.current_index(), 1);
    lead(&mut hub, &mut view, '3');
    assert_eq!(hub.current_index(), 2);
    lead(&mut hub, &mut view, 't');
    for c in "alp".chars() {
        press(&mut hub, &mut view, KeyCode::Char(c));
    }
    press(&mut hub, &mut view, KeyCode::Enter);
    assert_eq!((hub.current_index(), view.over.clone()), (0, Over::Nothing));
}

#[test]
fn typing_in_a_session_stays_in_it() {
    let (_dir, mut hub) = hub(&["alpha", "beta"]);
    let mut view = View::default();
    hub.with_current(|driver| driver.app.focus = Panel::Repl);
    press(&mut hub, &mut view, KeyCode::Char('n'));
    lead(&mut hub, &mut view, 'n');
    let typed = |hub: &Hub, at: usize| hub.sessions()[at].driver().unwrap().app.repl.text().to_string();
    assert_eq!((typed(&hub, 0), typed(&hub, 1)), ("n".to_string(), String::new()));
}

#[test]
fn closing_a_session_that_works_asks_first() {
    let (_dir, mut hub) = hub(&["alpha", "beta"]);
    let mut view = View::default();
    hub.with_current(|driver| driver.app.init_phase = InitPhase::Starting);
    hub.tick();
    lead(&mut hub, &mut view, 'w');
    assert!(matches!(view.over, Over::Close(_)));
    press(&mut hub, &mut view, KeyCode::Esc);
    assert_eq!(hub.sessions().len(), 2);
    lead(&mut hub, &mut view, 'w');
    press(&mut hub, &mut view, KeyCode::Char('w'));
    assert_eq!(hub.sessions().len(), 1);
    lead(&mut hub, &mut view, 'w');
    assert!(view.quit, "closing the only session leaves");
}

#[test]
fn leaving_says_what_runs_in_another_session() {
    let (_dir, mut hub) = hub(&["alpha", "beta"]);
    let mut view = View::default();
    hub.switch_to(1);
    hub.with_current(|driver| driver.app.init_phase = InitPhase::Starting);
    hub.tick();
    hub.switch_to(0);
    press(&mut hub, &mut view, KeyCode::Char('q'));
    assert_eq!((view.over.clone(), view.quit), (Over::Quit, false));
    press(&mut hub, &mut view, KeyCode::Char('q'));
    assert!(view.quit);
}

#[test]
fn the_workflows_open_on_the_one_that_runs_and_a_log_leads_back_to_its_line() {
    let at = |statuses: &[Status]| first_chosen(statuses.iter().copied());
    assert_eq!(at(&[]), 0);
    assert_eq!(at(&[Status::Done, Status::Running, Status::Queued]), 1);
    assert_eq!(at(&[Status::Done, Status::Failed]), 1);
    let (_dir, mut hub) = hub(&["alpha"]);
    let mut view = View { over: read("log", &[], 2), ..View::default() };
    press(&mut hub, &mut view, KeyCode::Esc);
    assert_eq!(view.over, Over::Workflows { chosen: 2 });
}

fn screen(hub: &mut Hub, view: &mut View, theme: &Theme, width: u16, height: u16) -> Vec<String> {
    let backend = ratatui::backend::TestBackend::new(width, height);
    let mut terminal = ratatui::Terminal::new(backend).unwrap();
    terminal.draw(|frame| draw(frame, hub, view, theme)).unwrap();
    let buffer = terminal.backend().buffer();
    buffer.content().chunks(width as usize).map(|row| row.iter().map(|c| c.symbol()).collect()).collect()
}

fn click(hub: &mut Hub, view: &mut View, column: u16, row: u16) {
    let kind = MouseEventKind::Down(MouseButton::Left);
    mouse(hub, view, MouseEvent { kind, column, row, modifiers: KeyModifiers::NONE });
}

#[test]
fn the_strip_and_the_bar_are_one_header_that_names_a_project_once() {
    let (_dir, mut hub) = hub(&["alpha", "beta"]);
    let mut view = View::default();
    for theme in [Theme::dark(), Theme::no_color()] {
        for (width, height) in [(80, 24), (120, 40), (200, 60)] {
            let lines = screen(&mut hub, &mut view, &theme, width, height);
            assert!(lines[0].starts_with(" chennai "), "{}", lines[0]);
            assert!(lines[0].contains("alpha") && lines[0].contains("beta"));
            assert!(!lines[1].contains("chennai") && !lines[1].contains("alpha") && !lines[1].contains("x "), "{}", lines[1]);
        }
    }
    // One project alone has its name in the bar.
    let (_dir, mut alone) = self::hub(&["alpha"]);
    let lines = screen(&mut alone, &mut view, &Theme::dark(), 80, 24);
    assert!(lines[0].starts_with(" chennai  x"), "{}", lines[0]);
}

#[test]
fn a_click_is_taken_by_what_is_drawn_under_it() {
    let names: Vec<String> = (1..=10).map(|n| format!("project-{n}")).collect();
    let (_dir, mut hub) = hub(&names.iter().map(String::as_str).collect::<Vec<_>>());
    let mut view = View::default();
    for width in [80, 120, 200] {
        hub.switch_to(0);
        let line = screen(&mut hub, &mut view, &Theme::dark(), width, 24).remove(0);
        let columns: Vec<char> = line.chars().collect();
        for (range, at) in view.named.clone() {
            let drawn: String = columns[range.start as usize..range.end as usize].iter().collect();
            let number = (at + 1).to_string();
            // A chip has its number, and the mark for the others has their count.
            assert!(drawn.contains(&number) || drawn.contains('\u{203a}'), "{drawn:?} {at} of {line}");
            hub.switch_to(0);
            click(&mut hub, &mut view, range.start, 0);
            assert_eq!(hub.current_index(), at);
        }
    }
    // The bar under the strip still opens the summary.
    hub.switch_to(0);
    hub.with_current(|driver| {
        driver.app.focus = Panel::Output;
        driver.app.repl.record("atom.file", "done".into(), true);
        driver.app.show_findings();
    });
    screen(&mut hub, &mut view, &Theme::dark(), 100, 24);
    click(&mut hub, &mut view, 3, 1);
    assert_eq!(hub.current().unwrap().driver().unwrap().app.focus, Panel::Summary);
}

#[test]
fn a_long_reason_is_read_to_its_end_and_the_keys_stay_in_sight() {
    let (dir, mut hub) = hub(&["alpha"]);
    let path = dir.path().join("broken");
    std::fs::create_dir_all(&path).unwrap();
    hub.open_with(&path, |_, _| {
        Err((1..60).map(|n| format!("reason {n}\n")).collect::<String>() + "the last word")
    });
    hub.switch_to(1);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !matches!(hub.current().unwrap().state, chennai::hub::State::Failed(_)) {
        assert!(std::time::Instant::now() < end);
        std::thread::sleep(std::time::Duration::from_millis(5));
        hub.tick();
    }
    let mut view = View::default();
    for (width, height) in [(80, 24), (120, 40), (200, 60)] {
        press(&mut hub, &mut view, KeyCode::Home);
        let shown = screen(&mut hub, &mut view, &Theme::dark(), width, height).join("\n");
        assert!(shown.contains("could not be opened") && shown.contains("Ctrl+T w") && !shown.contains("the last word"), "{shown}");
        press(&mut hub, &mut view, KeyCode::End);
        let shown = screen(&mut hub, &mut view, &Theme::no_color(), width, height).join("\n");
        assert!(shown.contains("the last word") && shown.contains("Ctrl+T w"), "{shown}");
    }
}

#[test]
fn d_on_the_workflows_page_compares_a_finished_scan_and_nothing_else() {
    use chennai::hub::Past;
    use chennai::hub::workflow::Record;
    let (dir, mut hub) = hub(&["alpha"]);
    let past = |name: &str, kind: &str, running| Past {
        name: name.into(),
        folder: dir.path().join(name),
        record: Record { workflow: kind.into(), result: Some("done".into()), ..Default::default() },
        running,
    };
    hub.set_past(
        0,
        vec![
            past("20260101-100000-scan-1", "scan", false),
            past("20260101-090000-bom-1", "bom", false),
            past("20260101-080000-scan-1", "scan", true),
        ],
    );
    let mut view = View::default();
    for refused in [1, 2] {
        view.over = Over::Workflows { chosen: refused };
        press(&mut hub, &mut view, KeyCode::Char('d'));
        assert_eq!(view.over, Over::Workflows { chosen: refused });
        let app = &hub.current().unwrap().driver().unwrap().app;
        assert!(app.compare.is_none() && app.status.contains("only a finished scan or audit"), "{}", app.status);
    }
    view.over = Over::Workflows { chosen: 0 };
    press(&mut hub, &mut view, KeyCode::Char('d'));
    assert_eq!(view.over, Over::Nothing);
    assert!(hub.current().unwrap().driver().unwrap().app.compare.is_some());
    // Leaving the comparison goes back to the line of the run.
    press(&mut hub, &mut view, KeyCode::Esc);
    assert_eq!(view.over, Over::Workflows { chosen: 0 });
    assert!(hub.current().unwrap().driver().unwrap().app.compare.is_none());
}
