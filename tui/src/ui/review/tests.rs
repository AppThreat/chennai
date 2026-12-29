use crate::app::review::tests::{app, page};
use crate::app::{App, ReviewPage};
use crate::keys::Action;
use crate::reviews::{LeftOut, Page};
use crate::ui::testing::{SIZES, drawn, lines_of};
use crate::ui::theme::Theme;
use ratatui::buffer::Buffer;
use ratatui::style::Modifier;
use std::path::Path;

fn reviewed(change: impl FnOnce(&mut crate::reviews::Review)) -> App {
    let mut review = page(Path::new("/nonexistent")).page.review().clone();
    review.subject.title = "Run\u{1b}]0;x\u{7} it".into();
    review.notes = vec!["The model did not read other.js.".into()];
    let out = &review.remarks[0];
    review.left_out = vec![LeftOut { place: out.place.clone(), words: "Less.".into(), why: "too many".into() }];
    change(&mut review);
    app(ReviewPage::new(Page::new(Path::new("/nonexistent"), review)))
}

fn row_of(buffer: &Buffer, text: &str) -> u16 {
    let lines = lines_of(buffer);
    lines.iter().position(|l| l.contains(text)).unwrap_or_else(|| panic!("no {text:?} in\n{}", lines.join("\n"))) as u16
}

/// What of the row is underlined.
fn underlined(buffer: &Buffer, row: u16) -> String {
    let cells = (0..buffer.area.width).map(|x| &buffer[(x, row)]);
    cells.filter(|c| c.modifier.contains(Modifier::UNDERLINED)).map(|c| c.symbol()).collect()
}

#[test]
fn the_diff_has_its_remarks_below_their_lines_at_every_size_and_without_color() {
    let mut app = reviewed(|review| {
        review.remarks[0].suggestion = Some("    run([v])".into());
        review.remarks[0].also = vec![review.remarks[1].place.clone()];
        review.remarks[1].chosen = false;
    });
    for theme in [Theme::dark(), Theme::no_color()] {
        for (width, height) in SIZES {
            let buffer = drawn(&mut app, &theme, width, height);
            let text = lines_of(&buffer).join("\n");
            for part in [
                "Pull request 1 of o/r: Run", "2 remarks in 2 changed files, 1 chosen to post, 1 left out", "did not read other.js",
                "app.py  +1 -1  1 remark", "@@ -2,4 +2,4 @@", "4    -     check(v)", "[x] Medium  line 4",
                "The shell runs what a visitor sends.", "Also at other.py:1.", "+     run([v])", " P ",
            ] {
                assert!(text.contains(part), "{width}x{height} has no {part:?}:\n{text}");
            }
            assert!(!text.contains('\u{1b}'));
            let code = row_of(&buffer, "    os.system(v)");
            assert_eq!(underlined(&buffer, code), "os.system");
            let words = row_of(&buffer, "[x] Medium");
            assert_eq!(words, code + 1);
            // The bar of the chosen row is seen without colours too.
            assert_eq!(buffer[(1, words)].symbol(), "\u{258c}");
            if !theme.mono {
                let sign = |row: u16| (0..width).map(|x| &buffer[(x, row)]).find(|c| matches!(c.symbol(), "+" | "-")).unwrap().fg;
                assert_eq!((sign(code), sign(code - 1)), (theme.ok, theme.critical));
            }
        }
    }
    let text = lines_of(&drawn(&mut app, &Theme::dark(), 120, 40)).join("\n");
    assert!(text.contains("[ ] Medium  line 1"), "{text}");
}

#[test]
fn a_long_line_goes_on_below_itself_and_keeps_its_marks() {
    let long = format!("{}bad(\u{6f22})", "x = 1; ".repeat(30));
    let mut app = reviewed(|review| {
        review.patch = review.patch.replace("    os.system(v)", &long);
        review.remarks[0].place.columns = Some((211, 217));
    });
    for (width, height) in SIZES {
        let buffer = drawn(&mut app, &Theme::no_color(), width, height);
        let marked: String = (0..height).map(|y| underlined(&buffer, y)).collect();
        // The second cell of a wide character is a blank.
        assert_eq!(marked.replace(' ', ""), "bad(\u{6f22})", "{width}");
    }
}

#[test]
fn a_remark_that_is_higher_than_the_page_is_read_to_its_end() {
    let mut app = reviewed(|review| review.remarks[0].words = format!("{} the last word", "many words ".repeat(300)));
    let seen = |app: &mut App| lines_of(&drawn(app, &Theme::dark(), 80, 24)).join("\n");
    assert!(seen(&mut app).contains("[x] Medium  line 4"));
    let mut steps = 0;
    while !seen(&mut app).contains("the last word") {
        app.review_key(Action::Down);
        steps += 1;
        assert!(steps < 100 && app.review.as_ref().unwrap().page.remark() == Some(0));
    }
    while app.review.as_ref().unwrap().page.remark() == Some(0) {
        app.review_key(Action::Down);
        seen(&mut app);
    }
    assert!(seen(&mut app).contains("return"));
}

#[test]
fn what_is_typed_and_asked_stands_at_the_foot() {
    for theme in [Theme::dark(), Theme::no_color()] {
        for (width, height) in SIZES {
            let mut app = reviewed(|_| {});
            app.review_key(Action::Words);
            app.type_in_review(&format!(" {}end", "more words ".repeat(20)));
            let text = lines_of(&drawn(&mut app, &theme, width, height)).join("\n");
            for part in ["Words of the remark on app.py:4:5", "end\u{2588}", "keep", "drop", "os.system"] {
                assert!(text.contains(part), "{width}x{height} has no {part:?}:\n{text}");
            }
            app.review_key(Action::Leave);
            app.review_key(Action::Post);
            app.status = "the remarks were not posted: no".into();
            let text = lines_of(&drawn(&mut app, &theme, width, height)).join("\n");
            for part in ["Post 2 remarks as one review of pull request 1 of o/r?", " y ", "do not post", "were not posted: no"] {
                assert!(text.contains(part), "{width}x{height} has no {part:?}:\n{text}");
            }
        }
    }
}

#[test]
fn a_review_of_all_of_the_code_shows_the_code_of_its_remarks() {
    let mut app = reviewed(|review| {
        review.patch.clear();
        review.files = 0;
        review.subject.kind = crate::reviews::source::Kind::Project;
    });
    let buffer = drawn(&mut app, &Theme::no_color(), 80, 24);
    let text = lines_of(&buffer).join("\n");
    assert_eq!(underlined(&buffer, row_of(&buffer, "os.system(v)")), "os.system");
    // It cannot be posted, so nothing is said of that.
    assert!(!text.contains("[x]") && !text.contains("chosen") && !text.contains(" P "), "{text}");
}

#[test]
fn a_review_is_drawn_at_the_smallest_sizes() {
    for asks in [None, Some(Action::Words), Some(Action::Post)] {
        let mut app = reviewed(|_| {});
        asks.into_iter().for_each(|action| app.review_key(action));
        app.status = "said ".repeat(50);
        for width in [1, 2, 3, 5, 8, 13, 20, 33, 49, 80] {
            for height in 1..=13 {
                drawn(&mut app, &Theme::dark(), width, height);
            }
        }
    }
}
