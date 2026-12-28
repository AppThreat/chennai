//! Tests of how the palette is drawn.

use super::*;
use crate::keys::{self, Action, Context};
use crate::model::Summary;
use crate::ui::testing::{SIZES, drawn, lines_of};
use ratatui::style::Color;

fn open(search: &str) -> App {
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    keys::apply(&mut app, Context::Anywhere, Action::Palette, crossterm::event::KeyCode::Null, std::path::Path::new("."));
    app.palette.as_mut().unwrap().set_search(search);
    app
}

#[test]
fn the_box_fits_every_size_and_its_rows_have_the_keys_at_the_right() {
    for (width, height) in SIZES {
        let mut app = open("");
        let screen = lines_of(&drawn(&mut app, &Theme::dark(), width, height));
        assert!(screen.iter().any(|l| l.contains("\u{256d} Go to or run")), "{width}x{height}");
        assert!(screen.iter().any(|l| l.contains(PLACEHOLDER)));
        let save = screen.iter().find(|l| l.contains("Save a report")).unwrap();
        assert!(!save.contains("(Ctrl+S)"), "{save}");
        // The chip ends one column before the border of the box.
        assert!(save.contains(" Ctrl+S  \u{2502}"), "{save}");
    }
}

#[test]
fn found_letters_are_in_the_accent_and_underlined_without_colors() {
    for theme in [Theme::dark(), Theme::light(), Theme::no_color()] {
        let mut app = open("save");
        let screen = drawn(&mut app, &theme, 80, 24);
        let row = lines_of(&screen).iter().position(|l| l.contains("Save a report")).unwrap() as u16;
        let line = lines_of(&screen)[row as usize].clone();
        let column = line.chars().position(|c| c == 'S').unwrap() as u16;
        let (found, other) = (&screen[(column, row)], &screen[(column + 5, row)]);
        match theme.mono {
            true => {
                assert!(found.modifier.contains(Modifier::UNDERLINED | Modifier::REVERSED));
                assert!(screen.content().iter().all(|c| (c.fg, c.bg) == (Color::Reset, Color::Reset)));
            }
            false => {
                assert_eq!((found.fg, other.fg), (theme.accent, theme.text), "{}", theme.name);
                assert_eq!(found.bg, theme.selection);
            }
        }
    }
}

#[test]
fn what_lies_below_steps_back() {
    let mut app = open("");
    let theme = Theme::dark();
    let screen = drawn(&mut app, &theme, 120, 40);
    let corner = &screen[(1, 0)];
    assert!(corner.modifier.contains(Modifier::DIM) && corner.bg == Color::Reset);
}

#[test]
fn wide_characters_keep_the_border_straight() {
    let mut app = open("");
    app.palette.as_mut().unwrap().add(vec![("漢字".repeat(30), "漢字".repeat(60), crate::hub::Request::Close)]);
    app.palette.as_mut().unwrap().set_search("漢");
    let screen = drawn(&mut app, &Theme::dark(), 80, 24);
    let lines = lines_of(&screen);
    assert!(lines.iter().any(|l| l.contains('漢') && l.contains('\u{258c}')));
    // The right border stands in the last column of every row of the box.
    for y in 2..20 {
        assert!(matches!(screen[(79, y)].symbol(), "\u{2502}"), "{y}: {}", lines[y as usize]);
    }
}
