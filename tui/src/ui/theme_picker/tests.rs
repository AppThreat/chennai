use super::*;
use crate::model::Summary;
use crate::ui::testing::{SIZES, lines_of};
use ratatui::Terminal as Screen;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::Color;
use std::time::{Duration, Instant};

pub(crate) fn appearance(folder: &std::path::Path, wanted: Wanted, background: Option<u32>) -> Appearance {
    let terminal = Terminal::new(|name| (name == "COLORTERM").then(|| "truecolor".into()), background);
    let places = Places { themes: vec![folder.join("themes")], configs: Vec::new() };
    Appearance::new(wanted, terminal, places, folder.join("config.toml")).0
}

/// Wait for what comes from off the drawing thread until `done`.
fn until(appearance: &mut Appearance, done: impl Fn(&Appearance) -> bool) -> Vec<String> {
    let started = Instant::now();
    let mut said = Vec::new();
    while !done(appearance) {
        assert!(started.elapsed() < Duration::from_secs(2), "{said:?}");
        said.extend(appearance.tick().flatten());
        std::thread::sleep(Duration::from_millis(1));
    }
    said
}

fn press(appearance: &mut Appearance, code: KeyCode) -> Option<String> {
    appearance.key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn typed(appearance: &mut Appearance, text: &str) {
    text.chars().for_each(|c| drop(press(appearance, KeyCode::Char(c))));
}

fn drawn(appearance: &mut Appearance, width: u16, height: u16) -> Buffer {
    let mut screen = Screen::new(TestBackend::new(width, height)).unwrap();
    let mut app = crate::app::App::new(None, "x.atom".into(), Summary::default(), None);
    screen
        .draw(|frame| {
            let theme = appearance.shown().clone();
            crate::ui::render_in(frame, &mut app, &theme, frame.area());
            appearance.render(frame);
            crate::ui::paint(frame, &theme);
        })
        .unwrap();
    screen.backend().buffer().clone()
}

fn open(folder: &std::path::Path) -> Appearance {
    let mut appearance = appearance(folder, Wanted::Auto, Some(0x1e2227));
    appearance.open();
    until(&mut appearance, |a| !a.picker.as_ref().unwrap().reading);
    appearance
}

#[test]
fn the_arrows_preview_enter_writes_the_file_and_escape_goes_back() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "# mine\nmodel = \"a\"\n").unwrap();
    let mut appearance = open(dir.path());
    assert_eq!(appearance.shown().name, "dark");
    typed(&mut appearance, "nord");
    assert_eq!(appearance.shown().name, "Nord");
    press(&mut appearance, KeyCode::Esc);
    assert!(!appearance.is_picking() && appearance.shown().name == "dark");
    assert_eq!(std::fs::read_to_string(dir.path().join("config.toml")).unwrap(), "# mine\nmodel = \"a\"\n");

    appearance.open();
    typed(&mut appearance, "rose dawn");
    assert_eq!(press(&mut appearance, KeyCode::Enter).unwrap(), "theme Rose Pine Dawn");
    assert_eq!(appearance.shown().name, "Rose Pine Dawn");
    let said = until(&mut appearance, |a| a.writing.as_ref().is_none_or(JoinHandle::is_finished));
    let file = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
    assert_eq!(file, "# mine\nmodel = \"a\"\ntheme = \"Rose Pine Dawn\"\n");
    let later = appearance.tick().flatten();
    assert!(said.iter().chain(&later).any(|s| s.contains("is written in")), "{said:?} {later:?}");
}

#[test]
fn a_theme_is_chosen_by_name_and_one_that_is_not_there_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let mut appearance = appearance(dir.path(), Wanted::Auto, None);
    appearance.choose("Dracula");
    until(&mut appearance, |a| a.theme.name == "Dracula");
    appearance.choose("No such");
    let started = Instant::now();
    let said = loop {
        if let Some(Some(said)) = appearance.tick()
            && said.contains("No such")
        {
            break said;
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(said.contains("cannot be used"), "{said}");
    assert_eq!(appearance.shown().name, "Dracula");
}

#[test]
fn a_theme_that_cannot_be_read_at_the_start_gives_auto_and_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let places = Places { themes: vec![dir.path().into()], configs: Vec::new() };
    let terminal = Terminal::new(|_| None, None);
    let (appearance, why) = Appearance::new(Wanted::Named("Gone".into()), terminal, places.clone(), dir.path().join("c"));
    assert_eq!(appearance.wanted, Wanted::Auto);
    assert!(why.unwrap().contains("Gone"));
    assert!(Appearance::check("Gone", &places).unwrap_err().starts_with("unknown theme 'Gone'"));
    for word in ["auto", "dark", "16-color", "Nord"] {
        assert!(Appearance::check(word, &places).is_ok(), "{word}");
    }
}

#[test]
fn the_list_is_at_one_side_and_the_screen_beside_it_is_in_the_chosen_theme() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("themes")).unwrap();
    std::fs::write(dir.path().join("themes/Broken"), "font-size = 1").unwrap();
    for (width, height) in SIZES {
        let mut appearance = open(dir.path());
        typed(&mut appearance, "dracula");
        let screen = drawn(&mut appearance, width, height);
        let lines = lines_of(&screen);
        assert!(lines[0].contains(" Theme ") && lines.iter().any(|l| l.contains("Dracula")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("Enter")));
        // The terminal is dark grey, so the background of the theme is painted all over.
        let painted = screen.content().iter().filter(|c| c.bg == Color::Rgb(0x28, 0x2a, 0x36)).count();
        assert!(painted > screen.content().len() / 3, "{width}x{height}: {painted}");
        assert!(screen.content().iter().all(|c| c.bg != Color::Reset && c.fg != Color::Reset), "{width}x{height}");
    }
    let mut appearance = open(dir.path());
    typed(&mut appearance, "broken");
    assert!(lines_of(&drawn(&mut appearance, 100, 30)).iter().any(|l| l.contains("cannot be used")));
    assert!(press(&mut appearance, KeyCode::Enter).unwrap().contains("Broken"));
    assert!(appearance.is_picking());
    typed(&mut appearance, "zzz");
    assert!(lines_of(&drawn(&mut appearance, 100, 30)).iter().any(|l| l.contains("No theme has these words")));
}

#[test]
fn the_picker_can_be_drawn_at_every_size_and_clicked_and_scrolled() {
    let dir = tempfile::tempdir().unwrap();
    let mut appearance = open(dir.path());
    for width in [1, 2, 3, 5, 8, 9, 13, 20, 33, 49, 55, 56, 80, 120] {
        for height in (1..=13).chain([24]) {
            drawn(&mut appearance, width, height);
        }
    }
    typed(&mut appearance, &"\u{6f22}".repeat(60));
    drawn(&mut appearance, 40, 20);
    for _ in 0..60 {
        press(&mut appearance, KeyCode::Backspace);
    }
    drawn(&mut appearance, 100, 30);
    appearance.scroll(true);
    assert_eq!(appearance.picker.as_ref().unwrap().at, 1);
    let list = appearance.picker.as_ref().unwrap().list;
    appearance.click(list.x + 1, list.y + 3);
    assert_eq!(appearance.picker.as_ref().unwrap().at, 3);
}
