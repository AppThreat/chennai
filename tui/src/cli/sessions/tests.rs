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
