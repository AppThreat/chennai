//! The findings view: the list, the path of the chosen finding and the code around the chosen
//! step.
//!
//! On a wide terminal the three are next to each other. Otherwise the list is above, with the
//! path and the code side by side below it.

use super::{code, panel_block, render_scrollbar, row_style, theme::Theme, truncate};
use crate::agent::finding::{Finding, Severity};
use crate::app::{App, Panel};
use crate::highlight;
use crate::findings::{
    Findings, Pane, Place, Progress, explained_lines, has_path, notes_lines, same_call, set_aside, severity_name,
    without_findings,
};
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// From this width on, the list is beside the path and the code.
const WIDE: u16 = 150;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    let findings = &mut app.findings;
    findings.list_rows.clear();
    findings.path_rows.clear();
    (findings.path_area, findings.code_area) = (None, None);
    findings.list_area = Some(area);
    let area = match &findings.asking {
        Some(reason) => {
            let [rest, line] = Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).areas(area);
            let title = " Why is it dismissed? Enter records it, Esc cancels ";
            let block = panel_block(title.into(), focused, theme);
            let inner = block.inner(line);
            let text = format!("{}_", end_of(one_line(reason), (inner.width as usize).saturating_sub(1)));
            frame.render_widget(block, line);
            frame.render_widget(Paragraph::new(text).style(Style::default().fg(theme.fg)), inner);
            rest
        }
        None => area,
    };

    if findings.all.is_empty() {
        let state = match &findings.progress {
            Progress::Waiting | Progress::Running => "Findings: the rules are being applied",
            Progress::Failed(_) => "Findings: the rules were not applied",
            Progress::Done if findings.complete => "Findings: none reported",
            Progress::Done => "Findings: none reported, and the scan is not complete",
        };
        text_pane(frame, findings, theme, area, state, focused, without_findings);
        return;
    }

    let (list, path, code) = if area.width >= WIDE {
        let [list, path, code] =
            Layout::horizontal([Constraint::Fill(3), Constraint::Fill(2), Constraint::Fill(4)]).areas(area);
        (list, path, code)
    } else {
        // Two lines for each finding, but the code keeps more than half of the height.
        let wanted = (findings.all.len() * 2 + 3).min(area.height as usize * 2 / 5).max(5) as u16;
        let [list, below] = Layout::vertical([Constraint::Length(wanted), Constraint::Min(4)]).areas(area);
        let [path, code] = Layout::horizontal([Constraint::Fill(2), Constraint::Fill(3)]).areas(below);
        (list, path, code)
    };
    render_list(frame, findings, theme, list, focused && findings.pane == Pane::List);
    if findings.pane == Pane::Explained && findings.selected().is_some() {
        let below = path.union(code);
        findings.code_area = Some(below);
        text_pane(frame, findings, theme, below, "In words (e closes)", focused, explained_lines);
        return;
    }
    match findings.load_code() {
        Some(place) => {
            render_path(frame, findings, theme, path, focused && findings.pane == Pane::Path);
            let focus = focused && findings.pane == Pane::Code;
            render_code(frame, findings, &mut app.highlights, &place, theme, code, focus);
        }
        None => {
            let below = path.union(code);
            findings.code_area = Some(below);
            let inside = focused && findings.pane != Pane::List;
            text_pane(frame, findings, theme, below, "What was left out", inside, notes_lines);
        }
    }
}

/// Text in the place of findings or of code. It scrolls as code does.
fn text_pane(
    frame: &mut Frame,
    findings: &mut Findings,
    theme: &Theme,
    area: Rect,
    title: &str,
    focused: bool,
    text: fn(&Findings, usize) -> Vec<String>,
) {
    let block = panel_block(format!(" {title} "), focused, theme);
    let inner = block.inner(area);
    let lines = text(findings, inner.width as usize);
    let viewport = inner.height as usize;
    let top = (findings.code_offset.max(0) as usize).min(lines.len().saturating_sub(viewport));
    findings.code_offset = top as isize;
    let shown: Vec<Line> = lines.iter().skip(top).take(viewport).map(|l| Line::raw(l.clone())).collect();
    frame.render_widget(block, area);
    frame.render_widget(Paragraph::new(shown).style(Style::default().fg(theme.fg)), inner);
    render_scrollbar(frame, area, theme, lines.len(), top, viewport);
}

fn severity_style(severity: &Severity, theme: &Theme) -> Style {
    let style = Style::default();
    match severity {
        Severity::Critical | Severity::High => style.fg(theme.error).add_modifier(Modifier::BOLD),
        Severity::Medium => style.fg(theme.accent),
        Severity::Low | Severity::Info => style.fg(theme.muted),
    }
}

fn at(file: &str, line: Option<u32>) -> String {
    let file = one_line(file);
    line.map_or(file.clone(), |l| format!("{file}:{l}"))
}

/// `text` with its end kept when it has more than `max` characters, because a path ends with the
/// file and the line.
fn end_of(text: String, max: usize) -> String {
    let length = text.chars().count();
    if length <= max {
        return text;
    }
    std::iter::once('…').chain(text.chars().skip(length + 1 - max.max(1))).collect()
}

/// The heading of a call: where it is, and its code when the analyzer has it.
fn call_line(finding: &Finding, theme: &Theme) -> Line<'static> {
    let code = finding.proof.witness.as_ref().and_then(|w| w.steps.last()).map_or("", |s| s.code.as_str());
    let code = if code.trim().is_empty() { finding.sink.tag.as_deref().unwrap_or("") } else { code };
    Line::from(vec![
        Span::styled(at(&finding.sink.file, finding.sink.line), Style::default().fg(theme.link)),
        Span::raw("  "),
        Span::styled(one_line(code), Style::default().fg(theme.code)),
    ])
}

fn finding_line(finding: &Finding, theme: &Theme, width: usize) -> Line<'static> {
    let sources = match 1 + finding.other_sources.len() {
        _ if set_aside(finding) || !has_path(finding) => String::new(),
        1 => "  1 source".into(),
        n => format!("  {n} sources"),
    };
    // The reason of a decision is in the text that explains the finding.
    let state = match &finding.triage {
        Some(t) => format!("  {}{}", t.state.words(), t.until.map(|d| format!(" until {d}")).unwrap_or_default()),
        None if !finding.asserted => "  uncertain".into(),
        None => String::new(),
    };
    let severity = format!("  {:8} ", severity_name(&finding.severity));
    let cwe = format!("{:8} ", one_line(finding.cwe.as_deref().unwrap_or("")));
    let used = severity.len() + cwe.len() + sources.len() + state.len();
    Line::from(vec![
        Span::styled(severity, severity_style(&finding.severity, theme)),
        Span::styled(cwe, Style::default().fg(theme.num)),
        Span::raw(truncate(&one_line(&finding.title), width.saturating_sub(used).max(12))),
        Span::styled(sources, Style::default().fg(theme.muted)),
        Span::styled(state, Style::default().fg(theme.accent)),
    ])
}

fn render_list(frame: &mut Frame, findings: &mut Findings, theme: &Theme, area: Rect, focused: bool) {
    let open = findings.open_count();
    let paths = findings.all[..open].iter().all(has_path);
    let mut title = format!(" Findings ({open}): {}not reviewed", if paths { "path found, " } else { "" });
    if findings.all.len() > open {
        title.push_str(&format!(" · {} set aside", findings.all.len() - open));
    }
    if !findings.complete {
        title.push_str(" · scan not complete");
    }
    title.push(' ');
    let block = panel_block(title, focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    findings.list_area = Some(area);

    // The lines, and the finding that each one belongs to.
    let mut lines: Vec<(Line, usize)> = Vec::new();
    let mut chosen = 0..0;
    for (i, finding) in findings.all.iter().enumerate() {
        let start = lines.len();
        if i == open {
            lines.push((Line::styled("Set aside by a decision (u takes it back)", Style::default().fg(theme.accent)), i));
        }
        if i == 0 || i == open || !same_call(&findings.all[i - 1], finding) {
            lines.push((call_line(finding, theme), i));
        }
        let selected = i == findings.list.selected;
        let line = finding_line(finding, theme, inner.width as usize);
        lines.push((line.style(row_style(selected, focused, theme)), i));
        if selected {
            chosen = start..lines.len();
        }
    }
    if findings.has_notes() {
        let i = findings.all.len();
        let text = match (findings.left_out.len(), findings.complete) {
            (0, _) => "Not all of the paths were read".to_string(),
            (n, true) => format!("What was left out ({n})"),
            (n, false) => format!("What was left out ({n}), and the scan is not complete"),
        };
        if findings.list.selected == i {
            chosen = lines.len()..lines.len() + 1;
        }
        let style = row_style(findings.list.selected == i, focused, theme);
        lines.push((Line::styled(text, Style::default().fg(theme.accent)).style(style), i));
    }

    let viewport = inner.height as usize;
    let mut top = findings.list_top.min(lines.len().saturating_sub(viewport));
    if chosen.end > top + viewport {
        top = chosen.end - viewport;
    }
    top = top.min(chosen.start);
    findings.list_top = top;
    let total = lines.len();
    let mut shown = Vec::new();
    for (row, (line, i)) in lines.into_iter().skip(top).take(viewport).enumerate() {
        findings.list_rows.push((inner.y + row as u16, i));
        shown.push(line);
    }
    frame.render_widget(Paragraph::new(shown), inner);
    render_scrollbar(frame, area, theme, total, top, viewport);
}

fn render_path(frame: &mut Frame, findings: &mut Findings, theme: &Theme, area: Rect, focused: bool) {
    let places = findings.places_of_selected();
    let title = format!(" Path ({}/{}) ", findings.places.selected + 1, places.len());
    let block = panel_block(title, focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    findings.path_area = Some(area);

    // Every place has a line for where it is and one for its code.
    let viewport = inner.height as usize;
    let fits = (viewport / 2).max(1);
    findings.places.visible = fits;
    let top = &mut findings.places.scroll;
    *top = (*top).min(findings.places.selected).max((findings.places.selected + 1).saturating_sub(fits));
    *top = (*top).min(places.len().saturating_sub(fits));
    let mut lines = Vec::new();
    for (i, place) in places.iter().enumerate().skip(*top) {
        if lines.len() >= viewport {
            break;
        }
        let row = inner.y + lines.len() as u16;
        findings.path_rows.extend([(row, i), (row + 1, i)]);
        let role = match place.role {
            "source" => Style::default().fg(theme.header).add_modifier(Modifier::BOLD),
            "sink" => Style::default().fg(theme.error).add_modifier(Modifier::BOLD),
            _ => Style::default().fg(theme.muted),
        };
        let style = row_style(i == findings.places.selected, focused, theme);
        let room = (inner.width as usize).saturating_sub(place.role.len() + 1);
        lines.push(
            Line::from(vec![
                Span::styled(format!("{} ", place.role), role),
                Span::styled(end_of(at(&place.file, place.line), room), Style::default().fg(theme.link)),
                Span::styled(format!(" {}", one_line(&place.method)), Style::default().fg(theme.muted)),
            ])
            .style(style),
        );
        lines.push(Line::styled(format!("  {}", one_line(&place.code)), Style::default().fg(theme.code)).style(style));
    }
    lines.truncate(viewport);
    let first = findings.places.scroll;
    frame.render_widget(Paragraph::new(lines), inner);
    render_scrollbar(frame, area, theme, places.len(), first, fits);
}

fn render_code(
    frame: &mut Frame,
    findings: &mut Findings,
    highlights: &mut highlight::Cache,
    place: &Place,
    theme: &Theme,
    area: Rect,
    focused: bool,
) {
    let room = (area.width as usize).saturating_sub(4);
    let block = panel_block(format!(" {} ", end_of(at(&place.file, place.line), room)), focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    findings.code_area = Some(area);
    let Some(source) = &findings.code else { return };
    let lines = match &source.lines {
        Ok(lines) => lines,
        Err(why) => {
            let text = crate::views::wrap(why, inner.width as usize).into_iter().map(Line::raw).collect::<Vec<_>>();
            frame.render_widget(Paragraph::new(text).style(Style::default().fg(theme.muted)), inner);
            return;
        }
    };
    let marks = highlights.of(&source.file, lines);
    let viewport = inner.height as usize;
    let step = place.line.map_or(0, |l| (l as usize).saturating_sub(1));
    let start = step.saturating_sub(viewport / 2) as isize;
    let last = lines.len().saturating_sub(viewport) as isize;
    let top = (start + findings.code_offset).clamp(0, last);
    // Scrolling back starts to move at once, however far a key was pressed beyond the end.
    findings.code_offset = findings.code_offset.clamp(-start, (last - start).max(-start));
    let top = top as usize;
    let shown = &lines[top..(top + viewport).min(lines.len())];
    let indent = |l: &&String| l.len() - l.trim_start().len();
    let shared = shown.iter().filter(|l| !l.trim().is_empty()).map(|l| indent(&l)).min().unwrap_or(0);
    let digits = (top + shown.len()).to_string().len();
    let text: Vec<Line> = shown
        .iter()
        .enumerate()
        .map(|(i, line)| {
            let number = top + i;
            let here = number == step && place.line.is_some();
            let mark = if here { ">" } else { " " };
            let style = if here { theme.chosen_line() } else { Style::default() };
            let mut spans =
                vec![Span::styled(format!("{mark}{:digits$} ", number + 1), Style::default().fg(theme.muted))];
            spans.extend(code::spans(line, marks.get(number).map_or(&[], Vec::as_slice), shared, theme));
            Line::from(spans).style(style)
        })
        .collect();
    frame.render_widget(Paragraph::new(text), inner);
    render_scrollbar(frame, area, theme, lines.len(), top, viewport);
}

#[cfg(test)]
mod tests {
    use crate::app::App;
    use crate::findings::tests::finding;
    use crate::agent::finding::Severity;
    use crate::model::Summary;
    use crate::ui::testing::{SIZES, drawn, lines_of};
    use crate::ui::theme::Theme;

    #[test]
    fn the_code_of_a_finding_is_highlighted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.go"), "package a\n\treturn run(1)\n").unwrap();
        let theme = Theme::dark();
        for (width, height) in SIZES {
            let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
            app.open_findings(dir.path(), vec![finding("One", ("a.go", 2), Severity::High, &[("a.go", 2, "run(1)")])]);
            let screen = drawn(&mut app, &theme, width, height);
            let lines = lines_of(&screen);
            let row = lines.iter().position(|l| l.contains(">2     return run(1)")).unwrap_or_else(|| {
                panic!("{width}x{height}:\n{}", lines.join("\n"))
            });
            let column = lines[row].find("return").map(|at| lines[row][..at].chars().count()).unwrap();
            assert_eq!(screen[(column as u16, row as u16)].fg, theme.keyword);
        }
    }
}
