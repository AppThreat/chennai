//! The frame: every section of the sidebar has its page.

mod support;

use chennai_gui::state::{Section, State};
use support::*;

#[test]
fn every_section_of_the_sidebar_has_a_page() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, project(dir.path()));
    for section in Section::ALL {
        click(&mut rt, &format!("nav-{}", section.title().to_lowercase()));
        assert_eq!(rt.state.section, section);
        assert!(tree(&rt).contains(section.title()), "{section:?}");
    }
}
