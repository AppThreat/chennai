//! Before a project is open: the welcome page, the questions of a start and a start that fails.

mod support;

use chennai::shared::programs::RealPath;
use chennai_gui::state::State;
use chennai_gui::state::settings::Settings;
use chennai_gui::state::start::Phase;
use std::sync::mpsc;
use support::*;

#[test]
fn the_welcome_page_lists_recent_projects_and_offers_a_folder() {
    let settings = Settings { recent: vec!["/work/shop".into()], ..Default::default() };
    let mut state = State::default();
    state.settings = settings;
    let rt = start(state);
    assert!(has(&rt, "open-folder") && has(&rt, "recent-0"));
    assert!(tree(&rt).contains("Open /work/shop"));
}

#[test]
fn a_question_of_a_start_is_part_of_its_page_and_waits_there() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let (answered, rx) = mpsc::channel();
    let asking = dir.path().join("asking");
    std::fs::create_dir(&asking).unwrap();
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        s.hub.open_with(&asking, move |_, host| {
            answered.send(host.confirm("Install atom with npm?")).ok();
            Err("given up".to_string())
        });
        s.switch_project(0, tx);
        s.start.begin("asking".into());
    });
    wait(&mut rt, |rt| has(rt, "answer-yes"));
    assert!(tree(&rt).contains("Install atom with npm?"));
    click(&mut rt, "answer-yes");
    assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(10)), Ok(true));
}

#[test]
fn a_folder_that_cannot_be_opened_says_why_and_offers_to_try_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let handle = rt.state.jobs.handle().unwrap();
    let missing = dir.path().join("not-there");
    handle.update(move |s, _| chennai_gui::bridge::open(s, missing));
    wait(&mut rt, |rt| matches!(rt.state.start.phase, Phase::Failed(_)));
    assert!(has(&rt, "retry") && has(&rt, "why"));
    click(&mut rt, "start-back");
    assert_eq!(rt.state.start.phase, Phase::Welcome);
}

#[test]
fn the_menu_bar_has_the_recent_projects_and_does_what_its_entries_say() {
    use chennai_gui::menu;
    use chennai_gui::state::Section;
    use chennai_gui::state::settings::Theme;
    use rune::MenuItem;

    fn find(items: &[MenuItem<State>], title: &str) -> Option<MenuItem<State>> {
        items.iter().find_map(|item| {
            let below = || item.children().and_then(|children| find(children, title));
            (item.title() == title).then(|| item.clone()).or_else(below)
        })
    }
    let items = menu::items(&["/work/shop".into()]);
    for title in ["Open folder...", "/work/shop", "Close project", "Findings", "Command palette", "Dark", "Back", "Keys of the window"] {
        assert!(find(&items, title).is_some(), "no {title}");
    }
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, project(dir.path()));
    let handle = rt.state.jobs.handle().unwrap();
    for title in ["Components", "Dark", "Back", "Command palette"] {
        let item = find(&items, title).unwrap();
        handle.update(move |s, tx| {
            item.invoke(s, tx);
        });
        settle(&mut rt);
    }
    assert_eq!(rt.state.settings.theme, Theme::Dark);
    assert_eq!(rt.state.section, Section::Findings);
    assert!(rt.state.palette.open.is_some());
    let close = find(&items, "Close project").unwrap();
    handle.update(move |s, tx| {
        close.invoke(s, tx);
    });
    settle(&mut rt);
    assert_eq!(rt.state.start.phase, Phase::Welcome);
    assert!(rt.state.hub.sessions().is_empty() && has(&rt, "open-folder"));
}

#[test]
fn a_project_is_opened_when_the_shell_has_answered() {
    let dir = tempfile::tempdir().unwrap();
    let ready = chennai_gui::environment::Ready::default();
    let mut state = State::default();
    state.shell = Some(ready.clone());
    let mut rt = start(state);
    let project = dir.path().join("gone");
    rt.state.jobs.handle().unwrap().update(move |s, _| chennai_gui::bridge::open(s, project));
    for _ in 0..20 {
        settle(&mut rt);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(rt.state.start.phase, Phase::Starting);
    ready.set(()).unwrap();
    wait(&mut rt, |rt| matches!(rt.state.start.phase, Phase::Failed(_)));
}

#[test]
fn the_start_page_lists_all_projects_with_what_needs_attention_first() {
    let dir = tempfile::tempdir().unwrap();
    let [shop, api] = ["shop", "api"].map(|name| {
        let path = dir.path().join(name);
        std::fs::create_dir(&path).unwrap();
        path
    });
    let mut state = State::default();
    state.settings.recent = vec![shop.clone(), api.clone(), dir.path().join("removed")];
    let mut rt = start(state);
    rt.state.jobs.handle().unwrap().update(|s, _| s.read_projects());
    wait(&mut rt, |rt| rt.state.known.read);
    let said = tree(&rt);
    assert!(said.contains("no saved scan") && said.contains("the folder is gone"), "{said}");

    // Typing searches, and Enter on a project that is gone says so and opens nothing.
    for c in "removed".chars() {
        press(&mut rt, rune::Key::Text(c.to_string()), Default::default());
    }
    assert_eq!(rt.state.known.search.text, "removed");
    press(&mut rt, rune::Key::Enter, Default::default());
    assert_eq!(rt.state.start.phase, Phase::Welcome);
    assert!(rt.state.toasts.iter().any(|t| t.text.contains("is gone")));
    rt.state.known.search.text = "ap".into();
    settle(&mut rt);
    press(&mut rt, rune::Key::Enter, Default::default());
    wait(&mut rt, |rt| rt.state.start.phase != Phase::Welcome);
    assert_eq!(rt.state.start.path.as_deref().and_then(|p| p.file_name()), api.file_name());
}

#[test]
fn the_chosen_project_stays_chosen_when_the_sorted_list_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let [api, shop] = ["api", "shop"].map(|name| {
        let path = root.join(name);
        std::fs::create_dir(&path).unwrap();
        path
    });
    // The list names a project by its path without links.
    #[cfg(unix)]
    let written_otherwise = {
        let link = root.join("link");
        std::os::unix::fs::symlink(&api, &link).unwrap();
        link
    };
    // This path starts with two backslashes and a question mark, and the one in the list does not.
    #[cfg(windows)]
    let written_otherwise = api.clone();
    let api = api.real_path().unwrap();
    let mut state = State::default();
    // The one that is gone is first here and last once the list is sorted.
    state.settings.recent = vec![root.join("removed"), written_otherwise, shop];
    let mut rt = start(state);
    rt.state.known.chosen = 1;
    rt.state.jobs.handle().unwrap().update(|s, _| s.read_projects());
    wait(&mut rt, |rt| rt.state.known.read);
    assert_eq!(rt.state.listed_projects()[rt.state.known.chosen].path, api);
}

/// Begin a start that ends as `why`.
fn ends_with(rt: &mut rune::Runtime<State>, folder: &std::path::Path, why: &'static str) {
    let folder = folder.to_path_buf();
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        s.hub.open_with(&folder, move |_, _| Err(why.to_string()));
        s.switch_project(0, tx);
        s.start.begin(folder);
        s.tick(tx);
    });
    wait(rt, |rt| matches!(rt.state.start.phase, Phase::Failed(_)));
}

#[test]
fn the_welcome_page_says_what_can_be_opened() {
    let rt = start(State::default());
    assert!(has(&rt, "open-folder") && has(&rt, "open-file") && has(&rt, "open-settings") && has(&rt, "guide"));
    let said = tree(&rt);
    for words in ["A source folder", "Kotlin", "A package", "A program", "An atom"] {
        assert!(said.contains(words), "{words}: {said}");
    }
}

#[test]
fn a_declined_atom_is_not_a_failure_and_is_offered_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    ends_with(&mut rt, dir.path(), chennai::startup::asking::DECLINED);
    let said = tree(&rt);
    for words in ["is not analyzed", "Make the atom", "An atom is a file with a map of the code"] {
        assert!(said.contains(words), "{words}: {said}");
    }
    assert!(!said.contains("cancelled") && !said.contains("No findings") && !has(&rt, "nav-findings"), "{said}");
    // The atom is agreed to with the button, so the start is begun again. It can be over already, as
    // the folder has no code.
    click(&mut rt, "retry");
    let declined = matches!(&rt.state.start.phase, Phase::Failed(why) if chennai::startup::asking::is_declined(why));
    assert!(!declined && rt.state.start.phase != Phase::Welcome, "{:?}", rt.state.start.phase);
}

#[test]
fn only_an_atom_that_is_being_made_is_said_to_be_made() {
    use chennai::app::{BgStatus, BgTaskInfo};
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let folder = dir.path().to_path_buf();
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        s.hub.open_with(&folder, move |_, host| {
            host.confirm("Go on?");
            Err("given up".to_string())
        });
        s.switch_project(0, tx);
        s.start.begin(folder);
    });
    wait(&mut rt, |rt| has(rt, "answer-yes"));
    // The question takes the title, but not the words about the atom.
    for (name, status, made) in [
        ("cdxgen", BgStatus::Running, false),
        ("golem", BgStatus::Running, false),
        ("atom", BgStatus::Running, true),
        ("atom", BgStatus::Done, false),
    ] {
        rt.state.jobs.handle().unwrap().update(move |s, _| s.start.tasks(&[BgTaskInfo { name: name.into(), status }]));
        settle(&mut rt);
        assert_eq!(has(&rt, "being-made"), made, "{name}: {}", tree(&rt));
    }
}

#[test]
fn a_code_that_could_not_be_analyzed_is_said_so_and_shows_no_findings() {
    use chennai::app::{BgStatus, BgTaskInfo};
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    let folder = dir.path().to_path_buf();
    rt.state.jobs.handle().unwrap().update(move |s, tx| {
        s.hub.open_with(&folder, move |_, host| {
            host.confirm("Make it?");
            Err("atom failed: java was not found".to_string())
        });
        s.switch_project(0, tx);
        s.start.begin(folder);
        s.start.tasks(&[BgTaskInfo { name: "atom".into(), status: BgStatus::Running }]);
    });
    wait(&mut rt, |rt| has(rt, "answer-yes"));
    assert!(has(&rt, "being-made"));
    click(&mut rt, "answer-yes");
    wait(&mut rt, |rt| matches!(rt.state.start.phase, Phase::Failed(_)));
    let said = tree(&rt);
    for words in ["could not be analyzed", "java was not found", "nothing is known about its findings", "Try again"] {
        assert!(said.contains(words), "{words}: {said}");
    }
    assert!(!has(&rt, "nav-findings") && !said.contains("No findings"));
}
