use super::*;
use crate::config::{Config, Limits};
use crate::driver::Driver;
use crate::hub::Template;
use crate::wake::Waker;
use crate::app::App;

fn hub_with(app: App) -> (Hub, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("shop");
    std::fs::create_dir(&project).unwrap();
    let mut hub = Hub::new(Template::new(Config::load(None, None, None)), Limits::from_text(""), Waker::default());
    let reserved = hub.reserve(&project);
    hub.adopt(reserved, Driver::new(app, Config::load(None, None, None), None, dir.path().to_path_buf()));
    hub.tick();
    (hub, dir)
}

/// A session whose rules were applied.
fn app() -> App {
    let mut app = App::new(None, "x.atom".into(), Default::default(), None);
    app.findings.progress = crate::findings::Progress::Done;
    app
}

#[test]
fn the_title_says_the_project_and_its_findings() {
    let (hub, _dir) = hub_with(app());
    let said = Watch::default().look(&hub);
    assert_eq!((said.title.as_str(), said.short.as_str()), ("chennai: shop", "shop"));

    let mut with = app();
    let finding = |severity| crate::findings::tests::finding("a", ("a.py", 3), severity, &[]);
    with.open_findings(std::path::Path::new("."), vec![finding(Severity::High), finding(Severity::Low)]);
    let (hub, _dir) = hub_with(with);
    let said = Watch::default().look(&hub);
    assert_eq!(said.title, "chennai: shop, 2 findings");
    assert_eq!(said.short, "shop 1 high");
    assert_eq!(said.progress, Shown::Nothing);
}

#[test]
fn work_shows_a_bar_and_a_failure_stays_until_it_is_seen() {
    let mut watch = Watch::default();
    let mut opening = app();
    opening.init_phase = crate::app::InitPhase::Starting;
    let (hub, _dir) = hub_with(opening);
    let said = watch.look(&hub);
    assert_eq!((said.progress, said.title.as_str()), (Shown::Busy, "chennai: shop, opening"));

    let (mut hub, _dir) = hub_with(app());
    hub.fail(0, "no engine".into());
    let said = watch.look(&hub);
    assert_eq!((said.progress, said.short.as_str()), (Shown::Failed, "shop, analysis failed"));
    assert_eq!(watch.look(&hub).progress, Shown::Failed);
    assert!(watch.seen());
    assert_eq!(watch.look(&hub).progress, Shown::Nothing);
}
