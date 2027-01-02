//! Rendering: the bar at the top, the panels (Summary and Output), the input box and the status
//! line.

pub(crate) mod agent;
mod bar;
mod code;
mod compare;
mod fuzz;
mod detail;
pub(crate) mod draw;
mod failure;
pub mod findings;
mod fix;
mod flows;
mod flow_words;
#[cfg(test)]
pub(crate) use flows::tests::flow_app as flows_app;
pub mod help;
mod markdown;
pub mod palette;
pub mod projects;
mod repl;
mod review;
pub mod sessions;
mod status;
mod summary;
mod table;
pub mod theme;
pub mod theme_picker;
mod tree;
mod triage;

use crate::app::{App, Panel, Screen};
use agent::render_agent_transcript;
use flows::render_flows;
use repl::{input_height, render_completion_popup, render_repl};
use status::render_status;
use summary::{render_summary, summary_height, summary_panel};
use table::{render_output_table, table_panel};
use detail::{detail_panels, render_node_detail};
use theme::Theme;

use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::Style;
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};
use ratatui::Frame;

pub use draw::paint;
pub(crate) use tree::indent;
/// The transcript of the agent alone, in a pane that follows an interface.
pub fn render_agent_pane(frame: &mut Frame, app: &mut App, theme: &Theme) {
    let area = frame.area();
    agent::render_agent_transcript(frame, app, theme, area, true);
}

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme) {
    render_in(frame, app, theme, frame.area());
    paint(frame, theme);
}

/// Draw a session into `area`, which is the screen or what a strip of sessions leaves of it. What
/// lies over the session, such as the palette, may cover the whole screen.
pub fn render_in(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    render_panels(frame, app, theme, area);
    // Drawn last, over the panels.
    fix::render(frame, app, theme, area);
    compare::render(frame, app, theme, area);
    fuzz::render(frame, app, theme, area);
    review::render(frame, app, theme, area);
    palette::render(frame, app, theme);
    help::render(frame, app, theme);
}

fn render_panels(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    app.panel_rects.clear();
    let input = input_height(app, area);

    // Atom-supported languages have the Summary panel. Once a result is showing, the bar at the
    // top stands for it, and it opens again when it has the focus (Tab or a click on the bar).
    // The other projects have no such panel.
    let collapsed = !app.non_atom && app.focus != Panel::Summary && app.screen() != Screen::Start;
    let summary = !app.non_atom && !collapsed;
    let [bar, top, mut output, repl, status] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(if summary { summary_height(app, area.height) } else { 0 }),
        Constraint::Min(6),
        Constraint::Length(input),
        Constraint::Length(1),
    ])
    .areas(area);
    // The two panels share a line. The note of an analysis stands above the findings, so there
    // is no line to share then.
    let noted = app.screen() == Screen::Findings && app.analysis.note.is_some();
    // A screen that is too low has no room for the summary.
    let shared = summary && !noted && top.height > 0 && output.y > 0;
    if shared {
        output = Rect { y: output.y - 1, height: output.height + 1, ..output };
    }

    if summary {
        let hit = Rect { height: top.height - u16::from(shared), ..top };
        app.panel_rects.push((Panel::Summary, hit));
    } else if collapsed {
        app.panel_rects.push((Panel::Summary, bar));
    }
    app.panel_rects.push((Panel::Output, output));
    app.panel_rects.push((Panel::Repl, repl));

    bar::render(frame, app, theme, bar, collapsed);
    if summary {
        draw::frame_panels(frame, theme, &[summary_panel(app, top)]);
        render_summary(frame, app, theme, top);
    } else {
        app.summary_rows_area = None; // no rows to hit-test while it is not shown
    }
    render_output(frame, app, theme, output);
    if shared && app.focus == Panel::Summary {
        mark_shared_line(frame, theme, top);
    }
    render_repl(frame, app, theme, repl);
    render_status(frame, app, theme, status);
    // Drawn last so it overlays the panels below the REPL input.
    render_completion_popup(frame, app, theme);
}

/// Render a vertical scrollbar on the right edge of `area` when content overflows.
fn render_scrollbar(frame: &mut Frame, area: Rect, theme: &Theme, len: usize, pos: usize, viewport: usize) {
    if len <= viewport {
        return;
    }
    let mut state = ScrollbarState::new(len).position(pos).viewport_content_length(viewport);
    // A thin thumb on the border, without a track.
    let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(None)
        .end_symbol(None)
        .track_symbol(None)
        .thumb_symbol("\u{2590}")
        .thumb_style(Style::default().fg(theme.line));
    frame.render_stateful_widget(bar, area.inner(Margin { vertical: 1, horizontal: 0 }), &mut state);
}

fn render_output(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    app.table_header_cells.clear();
    let screen = app.screen();
    if screen != Screen::Start {
        app.starter_questions_area = None;
    }

    // The findings say why there is no analysis. Without them the panel says it.
    if screen == Screen::Start
        && let Some(why) = app.start_problem()
    {
        app.starter_questions_area = None;
        failure::render_start_problem(frame, app, theme, area, &why);
        return;
    }

    match screen {
        Screen::Failure => failure::render(frame, app, theme, area),
        Screen::Findings if app.round.is_some() => triage::render(frame, app, theme, area),
        Screen::Findings => findings::render(frame, app, theme, area),
        Screen::Agent => render_agent_transcript(frame, app, theme, area, focused),
        // A flow result takes over the Output panel as a view of its own.
        Screen::Tree => tree::render(frame, app, theme, area),
        Screen::Flows => render_flows(frame, app, theme, area, focused),
        // With the details of a row open, the table takes two fifths and they take the rest.
        Screen::Table if app.detail.is_some() => {
            let [table, detail] =
                Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)]).spacing(-1).areas(area);
            let mut panels = vec![table_panel(app, table)];
            panels.extend(detail_panels(app, detail));
            draw::frame_panels(frame, theme, &panels);
            render_output_table(frame, app, theme, table);
            render_node_detail(frame, app, theme, &panels[1..]);
        }
        Screen::Table | Screen::Start => {
            draw::frame_panels(frame, theme, &[table_panel(app, area)]);
            render_output_table(frame, app, theme, area);
        }
    }
}

/// The bottom line of the focused Summary panel is also the top line of the panel below, which
/// was drawn after it. Its border takes the accent again, and the titles on it stay.
fn mark_shared_line(frame: &mut Frame, theme: &Theme, summary: Rect) {
    let y = summary.bottom() - 1;
    let buffer = frame.buffer_mut();
    for x in summary.left()..summary.right() {
        let cell = &mut buffer[(x, y)];
        if !cell.symbol().chars().all(|c| ('\u{2500}'..='\u{257f}').contains(&c)) {
            continue;
        }
        cell.set_fg(theme.accent);
        // Without colors the focus is told by the thick line.
        if theme.mono && cell.symbol() == "\u{2500}" {
            cell.set_symbol("\u{2501}");
        }
    }
}

/// `text` in at most `max` columns. A path keeps its end, where the file name and the line are,
/// and other text keeps its beginning.
fn shorten(text: &str, max: usize) -> String {
    let path = text.contains(['/', '\\']) && !text.contains(char::is_whitespace);
    match path {
        true => draw::cut_start(text, max),
        false => draw::cut(text, max),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;

    /// The sizes that screens are checked at.
    pub const SIZES: [(u16, u16); 3] = [(80, 24), (120, 40), (200, 60)];

    pub fn drawn(app: &mut App, theme: &Theme, width: u16, height: u16) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| render(f, app, theme)).unwrap();
        terminal.backend().buffer().clone()
    }

    pub fn text_of(buffer: &Buffer) -> String {
        buffer.content().iter().map(|c| c.symbol()).collect()
    }

    /// The screen, one line for each row.
    pub fn lines_of(buffer: &Buffer) -> Vec<String> {
        buffer.content().chunks(buffer.area.width as usize).map(|row| row.iter().map(|c| c.symbol()).collect()).collect()
    }

    pub fn rendered_text(app: &mut App) -> String {
        text_of(&drawn(app, &Theme::dark(), 100, 40))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::Modifier;
    use super::testing::{SIZES, drawn, lines_of, rendered_text};
    use super::repl::REPL_PROMPT;
    use ratatui::style::Color;
    use crate::model::{Summary, SummaryRow};

    /// Texts in which characters make others wider, or narrower, or have no width.
    fn odd() -> [String; 2] {
        ["\u{2602}\u{fe0f}".repeat(40), "\u{6f22}e\u{301}\u{1f468}\u{200d}\u{1f4bb}\u{1f1ee}\u{1f1f3}".repeat(12)]
    }

    #[test]
    fn every_screen_can_be_drawn_at_every_size_with_odd_text() {
        for odd in odd() {
            draw_every_screen(&odd);
        }
    }

    fn draw_every_screen(odd: &str) {
        let odd = odd.to_string();
        use crate::agent::finding::Severity;
        use crate::app::{AgentEntry, FlowPane};
        let bare = || App::new(None, "x.atom".into(), Summary::default(), None);
        let start = || {
            let mut app = bare();
            app.summary = Summary { language: odd.clone(), rows: vec![SummaryRow { label: "files".into(), count: 3 }], ..Default::default() };
            app.focus = Panel::Summary;
            // The line of the findings over the kept runs, with the base of a change that is odd.
            let point = crate::trend::Point { folder: "x".into(), when: odd.clone(), counts: [1, 0, 0, 0, 0], complete: false };
            let series = crate::trend::Series { kind: "scan", scope: odd.clone(), points: vec![point.clone(), point] };
            app.trend = std::sync::Arc::new(crate::trend::Trend { series: vec![series] });
            app
        };
        let flows = |pane| {
            let mut app = super::flows::tests::flow_app();
            for step in app.flows.iter_mut().flat_map(|f| &mut f.flows).flat_map(|f| &mut f.steps) {
                step.file = format!("src/{}", odd.clone());
            }
            app.focus_flow_pane(pane);
            app
        };
        let explained = || {
            let mut app = flows(FlowPane::List);
            for flow in app.flows.iter_mut().flat_map(|f| &mut f.flows) {
                (flow.source, flow.sink) = (odd.clone(), odd.clone());
            }
            app.focus = Panel::Output;
            app.toggle_flow_words();
            app
        };
        let found = || {
            let mut app = bare();
            let file = odd.clone();
            let found = crate::findings::tests::finding(&odd, (&file, 3), Severity::High, &[(&file, 3, &file)]);
            app.open_findings(std::path::Path::new("."), vec![found]);
            app
        };
        let answered = || {
            let mut app = bare();
            app.focus = Panel::Output;
            let input = serde_json::json!({ "path": odd.clone() });
            let call = |result: Option<String>| AgentEntry::ToolCall {
                _id: "1".into(),
                name: "read_file".into(),
                input: input.clone(),
                is_error: result.is_some(),
                result,
            };
            let table = format!("| a | {} |\n|---|---|\n| {} | b |\n", odd.clone(), odd.clone());
            app.chat.transcript =
                vec![AgentEntry::UserQuery(odd.clone()), call(None), call(Some(odd.clone())), AgentEntry::Text(format!("{}\n\n{table}", odd.clone()))];
            app
        };
        let help = || {
            let mut app = found();
            app.help = Some(0);
            app
        };
        let triage = |end: bool| {
            let mut app = found();
            app.focus = Panel::Output;
            app.start_triage();
            app.ask_reason();
            if end {
                app.findings.asking = None;
                app.triage_skip();
            }
            app
        };
        let fix = |loaded: bool| {
            let mut app = found();
            let proposal = crate::fix::Proposal {
                trusted: true,
                number: 1,
                verdict: None,
                title: odd.clone(),
                explanation: odd.clone(),
                why: vec![odd.clone()],
                path: odd.clone().into(),
                files: crate::diff::parse(&format!("--- a/{odd}\n+++ b/{odd}\n@@ -1 +1 @@\n-{odd}\n+{odd}x\n"), |_, code| {
                    code.iter().map(|_| Vec::new()).collect()
                }),
                warnings: vec![odd.clone()],
                command: Ok(odd.clone()),
            };
            let proposals = if loaded { vec![proposal.clone(), proposal] } else { Vec::new() };
            let read = crate::fix::Loaded { proposals, notes: vec![odd.clone()] };
            app.fix = Some(Box::new(crate::fix::Page::of(&odd, read)));
            app
        };
        let compared = || {
            let mut app = found();
            let report = crate::agent::report::Report::of_findings(app.findings.all.clone());
            let diff = crate::agent::diff::diff(&report, &report);
            let mut page = crate::compare::Page::of(diff);
            page.toggle_unchanged();
            app.compare = Some(Box::new(page));
            app
        };
        let reviewed = |typing: bool| {
            let mut app = bare();
            app.review = Some(Box::new(crate::app::review::tests::odd(&odd)));
            app.status = odd.clone();
            if typing {
                app.review_key(crate::keys::Action::Words);
            }
            app
        };
        let fuzzed = |asks: bool| {
            let mut app = bare();
            let mut open = crate::app::fuzz_tests::page(&odd);
            if asks {
                crate::app::fuzz_tests::ask(&mut open, 9);
            }
            (app.fuzz, app.status) = (Some(Box::new(open)), odd.clone());
            app
        };
        let tree = |recorded: bool| {
            let part = |id: &str| serde_json::json!({"type": "library", "name": odd, "version": odd, "bom-ref": id});
            let needs = serde_json::json!([{"ref": "app", "dependsOn": ["a", "b"]}, {"ref": "a", "dependsOn": ["b"]}]);
            let bom = serde_json::json!({
                "bomFormat": "CycloneDX",
                "metadata": {"component": part("app")},
                "components": [part("a"), part("b"), part("c")],
                "dependencies": if recorded { needs } else { serde_json::Value::Null },
            });
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("bom.json"), bom.to_string()).unwrap();
            let mut store = crate::bom::BomStore::new();
            store.load_path(dir.path()).unwrap();
            let mut app = bare();
            app.bom_store = Some(store);
            app.execute("bom tree");
            app.tree_key(crate::keys::Action::UnfoldAll);
            app.tree_key(crate::keys::Action::Down);
            assert!(app.tree_page().is_some_and(|p| p.view.tree.is_recorded() == recorded));
            app
        };
        let mut screens = [
            start(), flows(FlowPane::List), flows(FlowPane::Steps), explained(), found(), answered(), help(), triage(false),
            triage(true), fix(false), fix(true), compared(), reviewed(false), reviewed(true), tree(true), tree(false), fuzzed(false), fuzzed(true),
        ];
        let widths = [1, 2, 3, 5, 8, 13, 20, 33, 49, 80, 120];
        for theme in [Theme::dark(), Theme::no_color()] {
            for app in &mut screens {
                for (width, height) in widths.into_iter().flat_map(|w| (1..=13).chain([24]).map(move |h| (w, h))) {
                    drawn(app, &theme, width, height);
                }
            }
            // The pane of the agent, with an answer and before one.
            let mut followed = [answered(), bare()];
            for app in &mut followed {
                app.chat.read_only = true;
                let sizes = widths.into_iter().flat_map(|w| (1..=13).chain([24, 60]).map(move |h| (w, h)));
                for (width, height) in sizes.chain([(200, 60)]) {
                    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
                    terminal.draw(|frame| super::render_agent_pane(frame, app, &theme)).unwrap();
                }
            }
        }
        // The list of themes lies over a screen.
        let mut appearance = theme_picker::tests::appearance(std::path::Path::new("unused"), theme::Wanted::Dark, None);
        appearance.open();
        for c in odd.chars().take(12) {
            appearance.key(ratatui::crossterm::event::KeyCode::Char(c).into());
        }
        for (width, height) in widths.into_iter().flat_map(|w| (1..=13).chain([24]).map(move |h| (w, h))) {
            let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| appearance.render(frame)).unwrap();
        }
        // The page of all projects, with the text of a hostile folder for its names.
        let mut read = crate::projects::Project::of_test(&odd);
        read.changed = Some(true);
        let mut page = crate::projects::Page::of(vec![read]);
        page.search = odd.clone();
        page.note = Some(odd.clone());
        for (width, height) in [(1, 1), (2, 3), (5, 2), (20, 8), (80, 24), (200, 60)] {
            let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
            terminal.draw(|f| projects::render(f, &Theme::dark(), f.area(), &mut page)).unwrap();
            page.search.clear();
        }

        // The screens with the places of their files marked for links, at the smallest sizes and
        // at one of everyday use.
        let env = |name: &str| (name == "TERM_PROGRAM").then(|| "ghostty".to_string());
        let links = crate::outside::Links::of(env, "host".into());
        for app in &mut screens {
            for (width, height) in [(1, 1), (2, 3), (5, 2), (20, 8), (80, 24)] {
                crate::outside::places::begin(&links);
                drawn(app, &Theme::dark(), width, height);
                let area = ratatui::layout::Rect::new(0, 0, width, height);
                let cells = ratatui::buffer::Buffer::empty(area);
                crate::outside::places::folder(&cells, area, &std::env::temp_dir());
                crate::outside::places::end(&cells);
            }
        }
    }

    #[test]
    fn cut_text_is_never_wider_than_its_room() {
        for text in odd().into_iter().chain(["a\u{6f22}".repeat(20)]) {
            for max in 1..60 {
                let (start, end) = (draw::cut(&text, max), draw::cut_start(&text, max));
                assert!(draw::width_of(&start) <= max && draw::width_of(&end) <= max, "{max}: {start} {end}");
            }
        }
    }

    #[test]
    fn renders_three_panels_with_repl_prompt() {
        let summary = Summary {
            language: "JSSRC".into(),
            version: "0.1".into(),
            rows: vec![
                SummaryRow { label: "Files".into(), count: 8 },
                SummaryRow { label: "Methods".into(), count: 349 },
            ],
        };
        let mut app = App::new(None, "js-app.atom".into(), summary, None);
        let text = rendered_text(&mut app);
        assert!(text.contains("Summary"));
        assert!(text.contains("REPL"));
        assert!(text.contains("Output"));
        assert!(text.contains(REPL_PROMPT.trim()));
        assert!(text.contains("Files"));
        assert!(text.contains("349"));
    }

    #[test]
    fn a_path_that_is_too_long_keeps_its_file_name() {
        assert_eq!(shorten("src/main/java/org/shop/Orders.java:12", 17), "…p/Orders.java:12");
        assert_eq!(shorten("a/b.c", 16), "a/b.c");
        assert_eq!(shorten("a long sentence with a/b in it", 10), "a long se…");
    }

    #[test]
    fn without_colors_nothing_is_drawn_in_color_and_the_focus_and_the_choice_still_show() {
        let theme = Theme::no_color();
        for (width, height) in SIZES {
            let summary = Summary {
                language: "JSSRC".into(),
                version: "1".into(),
                rows: vec![SummaryRow { label: "Files".into(), count: 8 }, SummaryRow { label: "Methods".into(), count: 3 }],
            };
            let mut app = App::new(None, "x.atom".into(), summary, None);
            app.repl.record("atom.file", "done".into(), true);
            let screen = drawn(&mut app, &theme, width, height);
            for cell in screen.content() {
                assert_eq!((cell.fg, cell.bg), (Color::Reset, Color::Reset), "{:?}", cell.symbol());
            }
            // The thick border is the one of the focused panel, and the chosen row is reversed.
            let lines = lines_of(&screen);
            assert!(lines[1].starts_with('┏'), "{width}x{height}: {}", lines[1]);
            let row = lines.iter().position(|l| l.contains("Files") && l.starts_with('┃')).unwrap();
            let cell = &screen[(2u16, row as u16)];
            assert!(cell.modifier.contains(Modifier::REVERSED | Modifier::BOLD));
        }
    }

    #[test]
    fn a_light_theme_draws_the_input_in_its_own_colors() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.focus = Panel::Repl;
        let theme = Theme::light();
        let screen = drawn(&mut app, &theme, 80, 24);
        let prompt = screen.content().iter().find(|c| c.symbol() == REPL_PROMPT.trim()).unwrap();
        assert_eq!(prompt.fg, theme.accent);
        let dark = Theme::dark();
        assert!(screen.content().iter().all(|c| c.fg != dark.accent && c.bg != dark.raised));
    }

    #[test]
    fn the_summary_and_the_output_share_a_line_that_shows_which_has_the_focus() {
        for (width, height) in SIZES {
            for theme in [Theme::dark(), Theme::no_color()] {
                let summary = Summary {
                    language: "JSSRC".into(),
                    version: "1".into(),
                    rows: vec![SummaryRow { label: "Files".into(), count: 8 }],
                };
                let mut app = App::new(None, "x.atom".into(), summary, None);
                let screen = drawn(&mut app, &theme, width, height);
                let lines = lines_of(&screen);
                let shared = lines.iter().position(|l| l.contains("Output")).unwrap();
                assert!(!lines[shared - 1].contains('\u{2570}') && !lines[shared - 1].contains('\u{2517}'));
                let cell = &screen[(width / 2, shared as u16)];
                match theme.mono {
                    true => assert_eq!(cell.symbol(), "\u{2501}", "{width}x{height}"),
                    false => assert_eq!(cell.fg, theme.accent, "{width}x{height}"),
                }
                // The line belongs to the panel whose title is on it.
                app.on_click(width / 2, shared as u16);
                assert_eq!(app.focus, Panel::Output);
            }
        }
    }
}
