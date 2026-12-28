//! Tests of the transcript.

use super::entries::entry_lines;
use super::lines::{Source, tool_follows, update_lines};
use super::*;

#[test]
fn humanize_count_uses_k_and_m_suffixes() {
    assert_eq!(humanize_count(0), "0");
    assert_eq!(humanize_count(999), "999");
    assert_eq!(humanize_count(1_000), "1k");
    assert_eq!(humanize_count(1_234), "1.2k");
    assert_eq!(humanize_count(12_500), "12.5k");
    assert_eq!(humanize_count(2_000_000), "2m");
    assert_eq!(humanize_count(3_450_000), "3.5m");
}

use crate::agent::provider::AgentEvent;
use crate::app::Panel;
use crate::model::Summary;
use crate::ui::testing::{SIZES, drawn, lines_of, text_of};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

fn running() -> App {
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    app.chat.active = true;
    app.focus = Panel::Output;
    app.chat.transcript.push(AgentEntry::UserQuery("what is here?".into()));
    app
}

fn made_to_the_end(app: &mut App, theme: &Theme, width: usize) {
    update_lines(app, theme, width);
    let mut cache = std::mem::take(&mut app.chat.lines);
    cache.make(&Source::of(app, theme, width), app.chat.transcript.len() - 1);
    app.chat.lines = cache;
}

/// A transcript of entries of several heights, also none.
fn long() -> App {
    let mut app = running();
    app.chat.active = false;
    for i in 0..400 {
        app.chat.transcript.push(AgentEntry::Text(format!("answer {i}\n").repeat(1 + i % 7) + &"wide ".repeat(i % 50)));
        app.chat.transcript.push(AgentEntry::ToolCall {
            _id: format!("call{i}"),
            name: "read_file".into(),
            input: serde_json::json!({}),
            result: Some("made up\n".repeat(1000)),
            is_error: false,
        });
    }
    app
}

/// Every line of the transcript, made at once.
fn all_lines(app: &App, width: usize) -> Vec<String> {
    app.chat.transcript
        .iter()
        .enumerate()
        .flat_map(|(i, e)| entry_lines(e, &Theme::dark(), width, false, 0, tool_follows(&app.chat.transcript, i)))
        .map(|line| line.to_string())
        .collect()
}

/// The lines of a frame, without drawing it.
fn frame(app: &mut App, width: usize) -> Vec<String> {
    let theme = Theme::dark();
    update_lines(app, &theme, width);
    let mut cache = std::mem::take(&mut app.chat.lines);
    let window = cache.window(&Source::of(app, &theme, width), 20, app.chat.auto_scroll, app.chat.scroll);
    app.chat.lines = cache;
    (app.chat.scroll, app.chat.total_lines, app.chat.viewport) = (window.top, window.total, 20);
    app.chat.auto_scroll = window.follow;
    window.lines.iter().map(|line| line.to_string()).collect()
}

#[test]
fn scrolling_goes_over_every_line_once_in_both_directions() {
    let mut app = long();
    let all = all_lines(&app, 60);
    let last = all.len() - 20;
    assert_eq!(frame(&mut app, 60), all[last..]);
    let mut at = last;
    for step in [1isize, 1, 7, 19, 300].iter().cycle() {
        if at == 0 {
            break;
        }
        app.agent_scroll_lines(-step);
        at = at.saturating_sub(*step as usize);
        assert_eq!(frame(&mut app, 60), all[at..at + 20], "up to {at}");
        assert!(!app.chat.auto_scroll);
    }
    for step in [1isize, 3, 19, 250].iter().cycle() {
        if app.chat.auto_scroll {
            break;
        }
        app.agent_scroll_lines(*step);
        at = (at + *step as usize).min(last);
        assert_eq!(frame(&mut app, 60), all[at..at + 20], "down to {at}");
    }
    assert_eq!(at, last, "following again at the end and not before");
}

#[test]
fn lines_are_made_and_kept_for_what_is_on_screen_only() {
    let mut app = long();
    frame(&mut app, 60);
    assert!(app.chat.lines.made < 40, "{}", app.chat.lines.made);
    app.chat.scroll = 0;
    app.chat.auto_scroll = false;
    assert!(frame(&mut app, 60)[0].contains("what is here?"));
    let holding = app.chat.lines.entries.iter().filter(|e| !e.lines.is_empty()).count();
    assert!(holding < 20, "{holding}");
    // The same frame again makes nothing, and another width only what is shown.
    let made = app.chat.lines.made;
    frame(&mut app, 60);
    assert_eq!(app.chat.lines.made, made);
    frame(&mut app, 100);
    assert!(app.chat.lines.made - made < 20, "{}", app.chat.lines.made - made);
}

#[test]
fn another_width_keeps_the_entry_at_the_top() {
    let mut app = long();
    frame(&mut app, 60);
    app.agent_scroll_lines(-500);
    let first = frame(&mut app, 60).into_iter().find(|l| l.trim_start().starts_with("answer ")).unwrap();
    let again = frame(&mut app, 90);
    assert!(again.contains(&first), "{first}: {again:?}");
}

#[test]
fn text_is_shown_while_it_arrives_and_goes_on_in_one_entry() {
    for (width, height) in SIZES {
        let mut app = running();
        app.apply_agent_event(AgentEvent::ThinkingDelta("Let me ".into()));
        app.apply_agent_event(AgentEvent::ThinkingDelta("look.".into()));
        app.apply_agent_event(AgentEvent::TextDelta("It is a ".into()));
        let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
        assert!(screen.contains("Let me look.") && screen.contains("It is a"), "{width}x{height}");
        app.apply_agent_event(AgentEvent::TextDelta("web shop\u{1b}[2J.".into()));
        let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
        assert!(screen.contains("It is a web shop"), "{width}x{height}");
        assert!(!screen.contains('\u{1b}'));
        app.apply_agent_event(AgentEvent::Done);
        assert_eq!(app.chat.transcript.len(), 4, "query, thinking, text, done");
        assert!(!app.chat.active && !app.chat.streaming);
    }
}

#[test]
fn the_lines_of_finished_entries_are_made_once() {
    let mut app = running();
    for i in 0..20 {
        app.chat.transcript.push(AgentEntry::Text(format!("answer {i}")));
    }
    app.apply_agent_event(AgentEvent::TextDelta("more".into()));
    drawn(&mut app, &Theme::dark(), 80, 24);
    let first = app.chat.lines.made;
    assert!(first > 0 && first <= app.chat.transcript.len());
    drawn(&mut app, &Theme::dark(), 80, 24);
    assert_eq!(app.chat.lines.made, first);
    app.apply_agent_event(AgentEvent::TextDelta(" and more".into()));
    drawn(&mut app, &Theme::dark(), 80, 24);
    assert_eq!(app.chat.lines.made, first + 1);
    // Another width or theme needs other lines, and only for what is on screen.
    drawn(&mut app, &Theme::dark(), 120, 40);
    assert!(app.chat.lines.made > first + 1 && app.chat.lines.made <= first + 1 + app.chat.transcript.len());
    app.clear_transcript();
    app.chat.transcript.push(AgentEntry::Text("new".into()));
    assert!(text_of(&drawn(&mut app, &Theme::dark(), 120, 40)).contains("new"));
}

#[test]
fn a_growing_answer_looks_as_it_does_when_it_is_made_at_once() {
    let answer = "# Head\nsome **text** that is long enough to be wrapped, twice over, at this width\n\n\
                  ```java\nint a = 1; /* b\n*/\n```\n| a | b |\n|---|---|\n| 1 | 2 |\nafter\u{2028}```\ncode\n```\n\n- end\n\
                  | x | y |\n";
    let chars: Vec<char> = answer.chars().collect();
    for step in [1, 3, 7, 40] {
        let mut app = running();
        let mut text = String::new();
        for piece in chars.chunks(step) {
            text.extend(piece);
            app.apply_agent_event(AgentEvent::TextDelta(piece.iter().collect()));
            let theme = Theme::dark();
            made_to_the_end(&mut app, &theme, 40);
            let whole = entry_lines(&AgentEntry::Text(text.clone()), &Theme::dark(), 40, false, 0, false);
            assert_eq!(app.chat.lines.entries.last().unwrap().lines, whole, "{step}: {text:?}");
        }
        app.apply_agent_event(AgentEvent::Done);
        made_to_the_end(&mut app, &Theme::dark(), 40);
        assert!(app.chat.lines.entries.iter().all(|e| e.head.text.is_empty()));
    }
}

#[test]
fn only_the_open_end_of_a_growing_answer_is_read_again() {
    let mut app = running();
    app.apply_agent_event(AgentEvent::TextDelta("a line of the answer\n".repeat(1000)));
    app.apply_agent_event(AgentEvent::TextDelta("and the end".into()));
    made_to_the_end(&mut app, &Theme::dark(), 80);
    let head = &app.chat.lines.entries.last().unwrap().head;
    assert_eq!((head.text.len(), head.lines), (21_000, 1000));
}

#[test]
fn the_code_of_an_answer_is_highlighted_also_while_the_block_is_open() {
    let theme = Theme::dark();
    let mut app = running();
    app.apply_agent_event(AgentEvent::TextDelta("```java\nreturn \"a\";\n".into()));
    let screen = drawn(&mut app, &theme, 80, 24);
    let lines = lines_of(&screen);
    let row = lines.iter().position(|l| l.contains("return \"a\";")).unwrap();
    let column = lines[row].chars().position(|c| c == 'r').unwrap() as u16;
    assert_eq!(screen[(column, row as u16)].fg, theme.keyword);
}

/// What one entry is made into, one text for each line.
fn made(entry: AgentEntry, theme: &Theme, width: usize) -> Vec<String> {
    entry_lines(&entry, theme, width, false, 0, false).iter().map(|l| l.to_string()).collect()
}

fn call(name: &str, result: Option<&str>, is_error: bool) -> AgentEntry {
    AgentEntry::ToolCall {
        _id: name.into(),
        name: name.into(),
        input: serde_json::json!({"name": "execute"}),
        result: result.map(String::from),
        is_error,
    }
}

#[test]
fn the_question_fills_the_width_of_the_panel_behind_its_bar() {
    for theme in [Theme::dark(), Theme::light(), Theme::no_color()] {
        let query = AgentEntry::UserQuery("where is \u{6f22}\u{5b57} read? ".repeat(8));
        let lines = entry_lines(&query, &theme, 50, false, 0, false);
        assert!(lines.len() > 2);
        for line in &lines[..lines.len() - 1] {
            assert_eq!((line.width(), line.spans[0].content.as_ref()), (50, "\u{258c}"), "{}", theme.name);
            assert_eq!(line.style.bg, Some(theme.surface));
        }
    }
}

#[test]
fn a_tool_call_is_one_line_with_the_glyph_of_its_state() {
    let theme = Theme::dark();
    for (entry, mark) in [
        (call("atom_reaches", None, false), SPINNER_FRAMES[0]),
        (call("atom_reaches", Some("ok"), false), "\u{2713}"),
        (call("atom_reaches", Some("no such method\nand more"), true), "\u{2717}"),
    ] {
        let lines = made(entry, &theme, 80);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with(&format!("  {mark} atom_reaches  execute")), "{lines:?}");
    }
    assert!(made(call("x", Some("no such method\nmore"), true), &theme, 80)[0].ends_with("no such method"));
    for width in [10, 20, 40] {
        let line = &made(call(&"\u{6f22}".repeat(40), Some("why"), true), &theme, width)[0];
        assert!(crate::ui::draw::width_of(line) <= width, "{width}: {line}");
    }
    // Calls that follow each other stand together.
    let mut app = running();
    app.chat.transcript.extend([call("first", Some("ok"), false), call("second", None, false)]);
    let lines = frame(&mut app, 60);
    let first = lines.iter().position(|l| l.contains("first")).unwrap();
    assert!(lines[first + 1].contains("second"), "{lines:?}");
}

#[test]
fn every_line_of_an_answer_fits_the_panel_and_long_prose_stops_at_its_measure() {
    let answer = format!(
        "# \u{6f22}\u{5b57} {words}\n\n- {words} `{words}`\n\n```python\n\t{words} = '{wide}'\n```\n\n| a | {words} |\n|---|---|\n| {wide} | b |\n> {words}\n---\n",
        words = "value ".repeat(30),
        wide = "\u{6f22}".repeat(90),
    );
    for theme in [Theme::dark(), Theme::no_color()] {
        for width in [24, 77, 117, 197] {
            let lines = made(AgentEntry::Text(answer.clone()), &theme, width);
            let longest = lines.iter().map(|l| crate::ui::draw::width_of(l)).max().unwrap();
            assert!(longest <= (width - 1).min(112), "{width}: {longest}");
        }
    }
}

#[test]
fn the_transcript_is_drawn_at_every_size_with_and_without_color() {
    for (width, height) in SIZES {
        for theme in [Theme::dark(), Theme::light(), Theme::no_color()] {
            let mut app = running();
            app.chat.transcript.push(AgentEntry::Text("an answer with `code`".into()));
            let screen = drawn(&mut app, &theme, width, height);
            let lines = lines_of(&screen);
            assert!(lines.iter().any(|l| l.contains("\u{258c} what is here?")), "{width}x{height}: {lines:#?}");
            assert!(lines.iter().any(|l| l.contains("working") && l.contains(" Esc ")));
            if theme.mono {
                assert!(screen.content().iter().all(|c| (c.fg, c.bg) == (Color::Reset, Color::Reset)));
            }
        }
    }
}

#[test]
fn a_panel_without_an_answer_says_what_to_do_in_its_middle() {
    for (width, height) in SIZES {
        let mut app = running();
        app.chat.transcript.clear();
        app.chat.active = false;
        let theme = Theme::dark();
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| render_agent_transcript(f, &mut app, &theme, f.area(), true)).unwrap();
        let lines = lines_of(terminal.backend().buffer());
        let row = lines.iter().position(|l| l.contains("Ask the agent about this project")).unwrap();
        assert!(row.abs_diff(height as usize / 2) < 4, "{width}x{height}: {row}");
    }
}

#[test]
fn a_click_on_a_starter_question_finds_the_row_it_is_drawn_in() {
    for (width, height) in SIZES {
        for theme in [Theme::dark(), Theme::no_color()] {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
            app.agent_enabled = true;
            app.focus = Panel::Output;
            app.starter_questions = ["first question", "\u{6f22}\u{5b57} second", "third one"]
                .map(|q| crate::model::StarterQuestion { label: q.into(), command: q.into() })
                .to_vec();
            app.output_state.selected = 1;
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal.draw(|f| render_starters(f, &mut app, &theme, f.area(), true)).unwrap();
            let screen = terminal.backend().buffer().clone();
            let lines = lines_of(&screen);
            let area = app.starter_questions_area.unwrap();
            assert_eq!(area.height, 3);
            for (i, label) in ["first question", "\u{6f22}", "third one"].iter().enumerate() {
                let line = &lines[area.y as usize + i];
                assert!(line.contains(label), "{width}x{height}: {line}");
                assert_eq!(line.contains('\u{258c}'), i == 1);
            }
            assert_eq!(screen[(area.x, area.y + 1)].symbol(), "\u{258c}");
        }
    }
}
