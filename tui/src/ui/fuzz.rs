//! The fuzz targets and runs: the list, and beside or below it everything about the chosen line.

use super::draw::{self, cut, fit_path, key_chip, keys, width_of};
use super::render_scrollbar;
use super::theme::Theme;
use crate::app::{App, FuzzPage};
use crate::fuzz::page::{Data, Question, Row};
use crate::fuzz::{State, Verdict};
use crate::views::{one_line, wrap};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

/// From this width on, the details stand beside the list.
const WIDE: u16 = 110;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let App { fuzz, status, .. } = app;
    let Some(open) = fuzz.as_deref_mut() else { return };
    frame.render_widget(Clear, area);
    open.rows.clear();
    open.acts.clear();
    let [top, acts, body, foot] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Min(0), Constraint::Length(1)]).areas(area);
    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let about = match open.known() {
        Some(data) if data.is_going() => "a run goes on",
        _ => "readers of input, and what runs found in them",
    };
    let title = vec![draw::accent_chip(theme, "Fuzz"), Span::raw(" "), Span::styled(cut(about, (area.width as usize).saturating_sub(8)), bold)];
    frame.render_widget(Paragraph::new(Line::from(title)), top);
    render_acts(frame, theme, open, acts);
    let (list, detail) = match body.width >= WIDE {
        true => {
            let [list, detail] = Layout::horizontal([Constraint::Percentage(45), Constraint::Min(0)]).areas(body);
            (list, detail)
        }
        false => {
            let [list, detail] = Layout::vertical([Constraint::Percentage(45), Constraint::Min(0)]).areas(body);
            (list, detail)
        }
    };
    render_list(frame, theme, open, list);
    render_detail(frame, theme, open, detail);
    frame.render_widget(Paragraph::new(footer(theme, status, foot.width as usize)), foot);
    if let Some((_, question)) = &open.asking {
        render_question(frame, theme, question, area);
    }
}

/// What can be done with the chosen line, each with its key.
fn render_acts(frame: &mut Frame, theme: &Theme, open: &mut FuzzPage, area: Rect) {
    let mut x = area.x.saturating_add(1);
    let mut spans = vec![Span::raw(" ")];
    for act in open.can_do() {
        let chip = key_chip(theme, act.key().encode_utf8(&mut [0; 4]));
        let words = format!(" {}   ", act.words());
        let wide = (width_of(&chip.content) + width_of(&words)) as u16;
        if x + wide > area.right() {
            break;
        }
        open.acts.push((Rect { x, width: wide.saturating_sub(2), height: 1, ..area }, act));
        x += wide;
        spans.extend([chip, Span::styled(words, Style::default().fg(theme.text))]);
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Draw a border and give the room for text inside.
fn bordered(frame: &mut Frame, theme: &Theme, area: Rect, focused: bool) -> Rect {
    let block = draw::border(theme, focused);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    Rect { x: inner.x + 1.min(inner.width), width: inner.width.saturating_sub(2), ..inner }
}

fn render_list(frame: &mut Frame, theme: &Theme, open: &mut FuzzPage, area: Rect) {
    let at = bordered(frame, theme, area, true);
    let width = at.width as usize;
    let dim = Style::default().fg(theme.dim);
    let said = match &open.data {
        Some(Ok(_)) => None,
        Some(Err(why)) => Some(one_line(why).to_string()),
        None => Some("Looking for functions that read input".into()),
    };
    if let Some(said) = said {
        let lines: Vec<Line> = wrap(&said, width.max(1)).into_iter().map(|l| Line::styled(l, dim)).collect();
        return frame.render_widget(Paragraph::new(lines), at);
    }
    let Some(data) = open.known() else { return };
    let rows = data.rows();
    // What is said between the rows takes as many lines as it needs, because none of it may be lost.
    let all: Vec<(usize, Line)> = rows
        .iter()
        .enumerate()
        .flat_map(|(index, row)| match row {
            Row::Said(said) => wrap(said, width.saturating_sub(2).max(1)).into_iter().map(|l| (index, Line::styled(format!("  {l}"), dim))).collect(),
            _ => vec![(index, line_of(theme, data, *row, width, index == open.at))],
        })
        .collect();
    let chosen = all.iter().position(|(index, _)| *index == open.at).unwrap_or(0);
    let viewport = at.height as usize;
    let mut top = open.top;
    if chosen < top {
        top = chosen;
    } else if viewport > 0 && chosen >= top + viewport {
        top = chosen + 1 - viewport;
    }
    // With the first line that can be chosen, the heading above it is shown.
    if rows.iter().position(|row| Data::can_choose(*row)) == Some(open.at) && chosen < viewport {
        top = 0;
    }
    top = top.min(all.len().saturating_sub(viewport));
    let count = all.len();
    let (places, lines): (Vec<_>, Vec<_>) = all
        .into_iter()
        .skip(top)
        .take(viewport)
        .enumerate()
        .map(|(y, (index, line))| ((Rect { y: at.y + y as u16, height: 1, ..at }, index), line))
        .unzip();
    (open.top, open.rows) = (top, places);
    frame.render_widget(Paragraph::new(lines), at);
    render_scrollbar(frame, area, theme, count, top, viewport);
}

fn line_of(theme: &Theme, data: &Data, row: Row, width: usize, chosen: bool) -> Line<'static> {
    let (left, right) = data.line(row);
    let dim = Style::default().fg(theme.dim);
    let text = Style::default().fg(theme.text);
    let (style, indent) = match row {
        Row::Head(_) => return Line::styled(cut(&left, width), text.add_modifier(Modifier::BOLD)),
        Row::Said(_) => return Line::default(),
        Row::Result(at, n) => match data.result(at, n) {
            Some((_, found)) if found.verdict == Verdict::Confirmed => (Style::default().fg(theme.high), "  "),
            _ => (dim, "  "),
        },
        Row::Run(at) => match data.runs.get(at).map(|r| r.state) {
            Some(State::Failed) => (Style::default().fg(theme.medium), ""),
            _ => (text, ""),
        },
        Row::Target(_) => (text, ""),
    };
    let right = fit_path(&right, (width / 2).max(8));
    // The bar of the row, and a space on each side.
    let room = width.saturating_sub(width_of(&right) + 4);
    let left = cut(&format!("{indent}{left}"), room);
    let gap = room.saturating_sub(width_of(&left)) + 1;
    draw::row(theme, vec![Span::styled(left, style), Span::raw(" ".repeat(gap)), Span::styled(right, dim)], width, chosen, true)
}

fn render_detail(frame: &mut Frame, theme: &Theme, open: &mut FuzzPage, area: Rect) {
    let at = bordered(frame, theme, area, false);
    let width = (at.width as usize).max(1);
    let lines: Vec<String> = open
        .detail
        .lines()
        .flat_map(|line| indented(line, width))
        .collect();
    let viewport = at.height as usize;
    open.detail_top = open.detail_top.min(lines.len().saturating_sub(viewport));
    let style = Style::default().fg(theme.text);
    let shown: Vec<Line> = lines.iter().skip(open.detail_top).take(viewport).map(|l| Line::styled(l.clone(), style)).collect();
    frame.render_widget(Paragraph::new(shown), at);
    render_scrollbar(frame, area, theme, lines.len(), open.detail_top, viewport);
}

/// A line in as many as it needs, each as far in as the first.
fn indented(line: &str, width: usize) -> Vec<String> {
    let words = line.trim_start();
    let far = (line.len() - words.len()).min(width / 4);
    if words.is_empty() {
        return vec![String::new()];
    }
    wrap(words, width.saturating_sub(far).max(1)).into_iter().map(|l| format!("{}{l}", " ".repeat(far))).collect()
}

/// The question before code of the project runs.
fn render_question(frame: &mut Frame, theme: &Theme, question: &Question, area: Rect) {
    let width = 84.min(area.width);
    let text = (width as usize).saturating_sub(4).max(1);
    let style = Style::default().fg(theme.text);
    let mut lines: Vec<Line> = Vec::new();
    for said in &question.lines {
        lines.extend(wrap(&one_line(said), text).into_iter().map(|l| Line::styled(format!(" {l}"), style)));
    }
    let keys = match question.unseen.is_empty() {
        true => keys(theme, &[("Enter", "run it"), ("Esc", "do not")]),
        false => keys(theme, &[("Enter", "I read them, run it"), ("o", "open"), ("Esc", "do not")]),
    };
    // The keys always stay in sight, and what does not fit of the files is counted.
    let room = (area.height as usize).saturating_sub(lines.len() + 5).max(1);
    let shown = if question.unseen.len() > room { room - 1 } else { question.unseen.len() };
    for file in &question.unseen[..shown] {
        lines.push(Line::styled(format!("   {}", fit_path(&one_line(&file.display().to_string()), text.saturating_sub(2))), Style::default().fg(theme.accent)));
    }
    if shown < question.unseen.len() {
        lines.push(Line::styled(format!("   and {} more in the same folder", question.unseen.len() - shown), Style::default().fg(theme.dim)));
    }
    let most = (area.height as usize).saturating_sub(4);
    lines.truncate(most);
    lines.extend([Line::default(), Line::from(keys)]);
    let height = (lines.len() as u16 + 2).min(area.height);
    let at = Rect { x: area.x + (area.width - width) / 2, y: area.y + (area.height - height) / 2, width, height };
    draw::recede(frame, theme, area);
    frame.render_widget(Clear, at);
    let title = format!(" {} ", one_line(&question.title));
    let block = draw::popup(theme).title(Line::styled(cut(&title, width.saturating_sub(4) as usize), draw::title_style(theme, true)));
    let inner = block.inner(at);
    frame.render_widget(block, at);
    frame.render_widget(Paragraph::new(lines), inner);
}

fn footer(theme: &Theme, status: &str, width: usize) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    spans.extend(keys(theme, &[("\u{2191}\u{2193}", "choose"), ("PgDn", "details"), ("o", "code"), ("?", "keys"), ("Esc", "close")]));
    if !status.is_empty() {
        let used = draw::spans_width(&spans) + 3;
        // What was just done comes first on a narrow screen.
        match width.saturating_sub(used) >= 40 {
            true => spans.push(Span::styled(format!("   {}", cut(&one_line(status), width - used)), Style::default().fg(theme.dim))),
            false => return Line::styled(cut(&format!(" {}", one_line(status)), width), Style::default().fg(theme.text)),
        }
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use crate::app::App;
    use crate::app::fuzz_tests::page;
    use crate::keys::Action;
    use crate::model::Summary;
    use crate::ui::testing::{SIZES, drawn, lines_of};
    use crate::ui::theme::Theme;

    fn app() -> App {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.fuzz = Some(Box::new(page("came\x1b]0;x\x07")));
        app
    }

    #[test]
    fn targets_runs_and_results_are_drawn_at_every_size_and_without_color() {
        for theme in [Theme::dark(), Theme::no_color()] {
            for (width, height) in SIZES {
                let text = lines_of(&drawn(&mut app(), &theme, width, height)).join("\n");
                for word in ["Fuzz", "Runs", "Targets", "no harness", "came", "Pause", "Stop and judge", "there are none"] {
                    assert!(text.contains(word), "{width}: {word}\n{text}");
                }
                assert!(!text.contains('\u{1b}'));
            }
        }
    }

    #[test]
    fn a_click_chooses_a_line_and_the_actions_follow_it() {
        let mut app = app();
        drawn(&mut app, &Theme::dark(), 120, 40);
        let open = app.fuzz.as_ref().unwrap();
        let (last, _) = *open.rows.last().unwrap();
        assert!(open.acts.len() == 2);
        app.click_fuzz(last.x, last.y);
        let text = lines_of(&drawn(&mut app, &Theme::dark(), 120, 40)).join("\n");
        assert!(text.contains("Write a harness") && !text.contains("Stop and judge"), "{text}");
    }

    #[test]
    fn the_question_keeps_its_keys_in_sight_with_many_files() {
        let mut app = app();
        let open = app.fuzz.as_mut().unwrap();
        crate::app::fuzz_tests::ask(open, 90);
        for (width, height) in SIZES {
            let text = lines_of(&drawn(&mut app, &Theme::dark(), width, height)).join("\n");
            assert!(text.contains("run it") && text.contains("more in the same folder"), "{text}");
        }
        app.fuzz_key(Action::Leave);
        assert!(app.fuzz.as_ref().unwrap().asking.is_none() && app.requested.is_none());
    }
}
