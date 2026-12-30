//! The explanation of the chosen flow: what a model wrote or what can be said without one, and the
//! related flows below it.

use super::draw::{self, cut, width_of};
use super::flows::{Part, THREE, TWO};
use super::{agent, render_scrollbar, theme::Theme};
use crate::agent::explain_flow::Answer;
use crate::app::{App, Words};
use crate::marks::Role;
use crate::views::{one_line, wrap};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// The widest that prose is.
const PROSE: usize = 90;

/// Where the parts are while the explanation takes the place of the code. Neighbours share a line.
pub(super) fn parts(area: Rect) -> Vec<(Part, Rect)> {
    if area.width >= THREE {
        let [list, steps, words] = Layout::horizontal([Constraint::Fill(3), Constraint::Fill(4), Constraint::Fill(5)])
            .spacing(-1)
            .areas(area);
        vec![(Part::List, list), (Part::Steps, steps), (Part::Words, words)]
    } else if area.width >= TWO {
        let [left, words] =
            Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)]).spacing(-1).areas(area);
        let [list, steps] = Layout::vertical([Constraint::Percentage(45), Constraint::Min(3)]).spacing(-1).areas(left);
        vec![(Part::List, list), (Part::Steps, steps), (Part::Words, words)]
    } else {
        let [list, words] = Layout::vertical([Constraint::Percentage(30), Constraint::Min(3)]).spacing(-1).areas(area);
        vec![(Part::List, list), (Part::Words, words)]
    }
}

fn text_lines(app: &App, theme: &Theme, words: &Words, width: usize) -> Vec<Line<'static>> {
    let room = width.saturating_sub(2).clamp(1, PROSE);
    let mut lines: Vec<Line> = Vec::new();
    let plain = Style::default().fg(theme.text);
    let dim = Style::default().fg(theme.dim);
    let say = |lines: &mut Vec<Line<'static>>, text: &str, style: Style| {
        lines.extend(wrap(text, room).into_iter().map(|l| Line::styled(format!(" {l}"), style)));
    };
    let model = match app.explanations.model.as_str() {
        "" => "the model".to_string(),
        name => one_line(name),
    };
    match &words.answer {
        None if app.agent_enabled => {
            let text = format!(
                "Press r to have {model} explain this flow in prose. That sends its steps and a few lines of code around them. \
                 Nothing is sent before."
            );
            say(&mut lines, &text, dim);
        }
        None => {
            say(&mut lines, &format!("An explanation in prose needs a model. {} What is below needs none.", app.no_model()), dim);
        }
        Some(Answer::Waiting) => say(&mut lines, &format!("Asking {model}. c stops it."), dim),
        Some(Answer::Writing(text)) => lines.extend(agent::answer_lines(text, theme, width)),
        Some(Answer::Done { text, note, tokens }) => {
            lines.extend(agent::answer_lines(text, theme, width));
            lines.push(Line::default());
            if let Some(note) = note {
                say(&mut lines, note, Style::default().fg(theme.high));
            }
            let used = tokens.map_or_else(String::new, |(input, output)| {
                format!(" with {} tokens in and {} out", agent::humanize_count(input), agent::humanize_count(output))
            });
            say(&mut lines, &format!("Written by {model}{used}. It can be wrong and is no verdict. r asks again."), dim);
        }
        Some(Answer::Failed(why)) => {
            say(&mut lines, &format!("There is no explanation: {why}"), Style::default().fg(theme.high));
            say(&mut lines, "Press r to try again.", dim);
        }
    }
    let bold = plain.add_modifier(Modifier::BOLD);
    // An answer has a diagram of its own.
    if !matches!(words.answer, Some(Answer::Done { .. } | Answer::Writing(_))) {
        lines.push(Line::default());
        lines.extend(words.diagram.lines().map(|l| Line::styled(format!(" {}", cut(l, width.saturating_sub(2))), plain)));
    }
    lines.push(Line::default());
    say(&mut lines, "Without a model", dim);
    for told in &words.told {
        say(&mut lines, told.heading, bold);
        say(&mut lines, &told.text, plain);
    }
    lines
}

/// The related flows, the chosen one marked while the keys are in the pane.
fn related_lines(app: &App, theme: &Theme, words: &Words, width: usize, rows: usize, focused: bool) -> Vec<Line<'static>> {
    let found = &words.related;
    let dim = Style::default().fg(theme.dim);
    let title = match found.list.len() {
        0 => " No related flow in this result".to_string(),
        n if found.left_out > 0 => format!(" Related flows, {n} of {}", n + found.left_out),
        n => format!(" Related flows, {n}"),
    };
    let back = if words.back { "Backspace goes back " } else { "" };
    let head = draw::apart(
        vec![Span::styled(cut(&title, width), Style::default().fg(theme.text).add_modifier(Modifier::BOLD))],
        if width_of(&title) + back.len() < width { vec![Span::styled(back, dim)] } else { Vec::new() },
        width,
    );
    let mut lines = vec![Line::from(head)];
    let rows = rows.saturating_sub(1);
    let from = (app.flow_words.chosen + 1).saturating_sub(rows.max(1));
    let flows = app.flows.as_ref().map(|f| f.flows.as_slice()).unwrap_or_default();
    for (i, related) in found.list.iter().enumerate().skip(from).take(rows) {
        let Some(flow) = flows.get(related.flow) else { continue };
        let reason = cut(&related.reason, (width * 3 / 5).max(8));
        // The two marks and the arrow stay in sight.
        let left = width.saturating_sub(width_of(&reason) + 11);
        let sink = one_line(&flow.sink);
        let source = cut(&one_line(&flow.source), left.saturating_sub(width_of(&sink)).max(left / 2));
        let sink = cut(&sink, left.saturating_sub(width_of(&source)));
        let end = |role, name| {
            let mark = draw::role_mark(theme, role, theme.high);
            [Span::styled(format!("{} ", mark.content), mark.style), Span::styled(name, dim)]
        };
        let mut spans = vec![Span::styled(format!("{reason}  "), Style::default().fg(theme.text))];
        spans.extend(end(Role::Source, source));
        spans.push(Span::styled(" \u{2192} ", dim));
        spans.extend(end(Role::Sink, sink));
        if app.flow_work.work.hides(related.flow) {
            spans.push(Span::styled("  set aside", dim));
        }
        lines.push(draw::row(theme, spans, width, focused && i == app.flow_words.chosen, focused));
    }
    lines
}

pub(super) fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect, inner: Rect) {
    app.flow_words_area = Some(inner);
    let Some(words) = app.words_of_flow() else { return };
    let width = inner.width as usize;
    let below = u16::try_from(words.related.list.len() + 1).unwrap_or(u16::MAX).min(inner.height / 3);
    let [text, _, related] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(u16::from(below > 0)), Constraint::Length(below)]).areas(inner);
    let lines = text_lines(app, theme, &words, width);
    let room = text.height as usize;
    app.flow_words.lines = (lines.len(), room);
    let scroll = app.flow_words.scroll.min(lines.len().saturating_sub(room));
    app.flow_words.scroll = scroll;
    let total = lines.len();
    frame.render_widget(Paragraph::new(lines.into_iter().skip(scroll).take(room).collect::<Vec<_>>()), text);
    let focused = app.in_flow_words();
    let lines = related_lines(app, theme, &words, width, below as usize, focused);
    if below > 0 {
        frame.render_widget(Paragraph::new(lines), related);
    }
    let bar = Rect { height: area.height.min(text.height + 2), ..area };
    render_scrollbar(frame, bar, theme, total, scroll, room);
}

#[cfg(test)]
mod tests {
    use super::super::flows::tests::flow_app;
    use crate::agent::explain_flow::Answer;
    use crate::app::{App, Panel};
    use crate::findings::tests::screen;

    fn open() -> App {
        let mut app = flow_app();
        app.focus = Panel::Output;
        app.toggle_flow_words();
        app
    }

    #[test]
    fn without_a_model_the_pane_has_the_diagram_the_templates_and_the_related_flows() {
        for (width, height) in [(180, 40), (120, 40), (80, 40)] {
            let mut app = open();
            let text = screen(&mut app, width, height);
            for part in ["Explanation", "needs a model", "[\u{25cf} source] views.py:10", "Related flows, 1", "A part of this flow"] {
                assert!(text.contains(part), "{part} at {width}\n{text}");
            }
            assert!(!text.contains("Press r to have"), "{text}");
        }
    }

    #[test]
    fn with_a_model_nothing_is_asked_until_the_key_is_pressed() {
        let mut app = open();
        app.enable_agent();
        app.explanations.model = "made-up".into();
        assert!(screen(&mut app, 120, 40).contains("Press r to have made-up explain"));
        assert!(!app.explanations.is_busy());
        app.ask_flow_words();
        assert_eq!(app.words_of_flow().unwrap().answer, Some(Answer::Waiting));
        assert!(screen(&mut app, 120, 40).contains("Asking made-up"));
        // Going to another flow gives the request up.
        app.go_to_related();
        assert!(!app.explanations.is_busy());
    }
}
