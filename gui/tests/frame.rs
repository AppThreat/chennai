//! The frame: every section of the sidebar has its page.

mod support;

#[cfg(target_os = "macos")]
use chennai_gui::app::CHROME;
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

/// The button that hides the sidebar stands beside the traffic lights of macOS, as high as they are.
/// Other systems have none.
#[cfg(target_os = "macos")]
#[test]
fn the_sidebar_button_is_in_line_with_the_traffic_lights() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    open(&mut rt, project(dir.path()));
    rt.set_titlebar_inset(CHROME.titlebar_inset());
    settle(&mut rt);
    let lights = CHROME.traffic_light_rects().unwrap();
    for sidebar in ["open", "collapsed"] {
        let button = rect(&rt, "sidebar-toggle");
        for light in lights {
            let off = (button[1] + button[3] / 2.0) - (light[1] + light[3] / 2.0);
            assert!(off.abs() < 0.6, "{sidebar}: {button:?} is {off} beside {light:?}");
        }
        assert!(button[0] >= lights[2][0] + lights[2][2], "{sidebar}: {button:?} covers {:?}", lights[2]);
        click(&mut rt, "sidebar-toggle");
        for _ in 0..60 {
            settle(&mut rt);
        }
    }
}

#[test]
fn the_settings_are_reached_from_the_sidebar_and_without_a_project() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = start(State::default());
    click(&mut rt, "open-settings");
    assert!(rt.state.preferences.is_some());
    rt.state.preferences = None;
    settle(&mut rt);
    open(&mut rt, project(dir.path()));
    assert!(tree(&rt).contains("Settings"));
    click(&mut rt, "open-settings");
    assert!(rt.state.preferences.is_some());
}
