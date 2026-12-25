//! The findings view: the list, the path of the chosen finding and the code around the chosen
//! step. Drawing reads no file and changes nothing but the places that the mouse can hit and how
//! far a pane is scrolled.
//!
//! On a wide terminal the list is on the left, with the path above the code on the right. On a
//! narrow one the list is above, and one of path, code and explanation is below it, as tabs.

use super::{code, panel_block, render_scrollbar, row_style, theme::Theme, truncate};
use crate::agent::finding::{Finding, Severity};
use crate::app::{App, Panel};
use crate::highlight::Cache;
use crate::findings::{
    Findings, Grouping, Pane, Place, Progress, explained_lines, has_path, name_of, notes_lines, set_aside,
    severity_mark, short_title, without_findings,
};
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};

/// From this width on, the list is beside the path and the code.
const WIDE: u16 = 100;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    let findings = &mut app.findings;
    let marks = &mut app.highlights;
    findings.list_rows.clear();
    findings.path_rows.clear();
    findings.tab_areas.clear();
    (findings.path_area, findings.code_area) = (None, None);
    let area = match &app.analysis.note {
        Some(note) => {
            let width = (area.width as usize).saturating_sub(2).max(1);
            let lines = crate::views::wrap(note, width);
            let height = (lines.len() as u16).min(area.height / 3);
            let [banner, rest] = Layout::vertical([Constraint::Length(height), Constraint::Min(3)]).areas(area);
            let lines: Vec<_> = lines.into_iter().map(ratatui::text::Line::from).collect();
            let style = Style::default().fg(theme.fg).add_modifier(ratatui::style::Modifier::BOLD);
            frame.render_widget(Paragraph::new(lines).style(style), banner);
            rest
        }
        None => area,
    };
    findings.list_area = Some(area);
    let area = match &findings.asking {
        Some(reason) => {
            let [rest, line] = Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).areas(area);
            let name = findings.selected().map(name_of).unwrap_or_default();
            let title = format!(" Why is it dismissed? Enter records, Esc cancels: {name} ");
            let block = panel_block(title, focused, theme);
            let inner = block.inner(line);
            let text = format!("{}_", end_of(one_line(reason), (inner.width as usize).saturating_sub(1)));
            frame.render_widget(block, line);
            frame.render_widget(Paragraph::new(text).style(Style::default().fg(theme.fg)), inner);
            rest
        }
        None => area,
    };

    if findings.all.is_empty() {
        let looking = findings.looking.as_deref().map(|part| format!("Findings: none yet, looking at {}", one_line(part)));
        let state = match &findings.progress {
            _ if looking.is_some() => looking.as_deref().unwrap_or_default(),
            Progress::Waiting | Progress::Running => "Findings: the rules are being applied",
            Progress::Failed(_) => "Findings: the rules were not applied",
            Progress::Done if findings.complete => "Findings: none reported",
            Progress::Done => "Findings: none reported, and the scan is not complete",
        };
        let block = titled(state, focused, theme);
        text_pane(frame, findings, theme, area, block, without_findings);
        return;
    }

    if area.width >= WIDE {
        let [list, right] = Layout::horizontal([Constraint::Fill(1), Constraint::Fill(1)]).areas(area);
        render_list(frame, findings, theme, list, focused && findings.pane == Pane::List);
        render_beside(frame, findings, marks, theme, right, focused);
    } else {
        // The list takes what it needs, up to half of the height.
        let wanted = (findings.entries() * 2 + 2).min(area.height as usize / 2).max(5) as u16;
        let [list, below] = Layout::vertical([Constraint::Length(wanted), Constraint::Min(4)]).areas(area);
        render_list(frame, findings, theme, list, focused && findings.pane == Pane::List);
        render_tabbed(frame, findings, marks, theme, below, focused);
    }
}

fn titled<'a>(title: &str, focused: bool, theme: &Theme) -> Block<'a> {
    panel_block(format!(" {title} "), focused, theme)
}

/// The path above the code, or what is said in words.
fn render_beside(frame: &mut Frame, findings: &mut Findings, marks: &mut Cache, theme: &Theme, area: Rect, focused: bool) {
    if findings.pane == Pane::Explained && findings.selected().is_some() {
        findings.code_area = Some(area);
        let block = titled("In words (e closes)", focused, theme);
        text_pane(frame, findings, theme, area, block, explained_lines);
        return;
    }
    let Some(place) = findings.selected().and(findings.place()) else {
        render_no_finding(frame, findings, theme, area, focused);
        return;
    };
    let places = findings.places_of_selected().len();
    let high = (places * 2 + 2).min(area.height as usize * 2 / 5).max(4) as u16;
    let [path, code] = Layout::vertical([Constraint::Length(high), Constraint::Min(4)]).areas(area);

    let title = format!(" Path ({}/{places}) ", findings.places.selected + 1);
    let block = panel_block(title, focused && findings.pane == Pane::Path, theme);
    let inner = block.inner(path);
    frame.render_widget(block, path);
    findings.path_area = Some(path);
    render_path(frame, findings, theme, inner, path, focused && findings.pane == Pane::Path);

    let room = (code.width as usize).saturating_sub(4);
    let title = format!(" {} ", end_of(at(&place.file, place.line), room));
    let block = panel_block(title, focused && findings.pane == Pane::Code, theme);
    let inner = block.inner(code);
    frame.render_widget(block, code);
    findings.code_area = Some(code);
    render_code(frame, findings, marks, &place, theme, inner, code);
}

/// One of path, code and explanation, with the names of all three above it.
fn render_tabbed(frame: &mut Frame, findings: &mut Findings, marks: &mut Cache, theme: &Theme, area: Rect, focused: bool) {
    let Some(place) = findings.selected().and(findings.place()) else {
        render_no_finding(frame, findings, theme, area, focused);
        return;
    };
    let tab = findings.tab();
    let places = findings.places_of_selected().len();
    let path = format!("Path {}/{places}", findings.places.selected + 1);
    let names = [(path, Pane::Path), ("Code".into(), Pane::Code), ("In words".into(), Pane::Explained)];
    let mut title = String::new();
    // The title starts behind the corner.
    let mut x = area.x + 1;
    for (name, pane) in names {
        let shown = if pane == tab { format!("[{name}]") } else { format!(" {name} ") };
        let width = shown.chars().count() as u16;
        if x + width < area.right() {
            findings.tab_areas.push((Rect { x, y: area.y, width, height: 1 }, pane));
        }
        x += width;
        title.push_str(&shown);
    }
    if tab == Pane::Code {
        let room = (area.right().saturating_sub(x) as usize).saturating_sub(3);
        if room > 8 {
            title.push_str(&format!(" {} ", end_of(at(&place.file, place.line), room)));
        }
    }
    let inside = focused && findings.pane != Pane::List;
    let block = panel_block(title, inside, theme);
    let inner = block.inner(area);
    match tab {
        Pane::Explained => {
            findings.code_area = Some(area);
            text_pane(frame, findings, theme, area, block, explained_lines);
        }
        Pane::Path => {
            frame.render_widget(block, area);
            findings.path_area = Some(area);
            render_path(frame, findings, theme, inner, area, inside);
        }
        _ => {
            frame.render_widget(block, area);
            findings.code_area = Some(area);
            render_code(frame, findings, marks, &place, theme, inner, area);
        }
    }
}

/// Where no finding is chosen: what was left out, or that the filter hides all.
fn render_no_finding(frame: &mut Frame, findings: &mut Findings, theme: &Theme, area: Rect, focused: bool) {
    findings.code_area = Some(area);
    let inside = focused && findings.pane != Pane::List;
    if findings.entries() > 0 {
        let block = titled("What was left out", inside, theme);
        text_pane(frame, findings, theme, area, block, notes_lines);
    } else {
        frame.render_widget(titled("No finding is chosen", inside, theme), area);
    }
}

/// Text in the place of findings or of code. It scrolls as code does.
fn text_pane(
    frame: &mut Frame,
    findings: &mut Findings,
    theme: &Theme,
    area: Rect,
    block: Block,
    text: fn(&Findings, usize) -> Vec<String>,
) {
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

fn line_of(line: Option<u32>) -> String {
    line.map(|l| format!(":{l}")).unwrap_or_default()
}

fn at(file: &str, line: Option<u32>) -> String {
    format!("{}{}", one_line(file), line_of(line))
}

fn file_name(file: &str) -> &str {
    file.rsplit(['/', '\\']).next().unwrap_or(file)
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

/// The heading over the findings of the group that starts with `finding`, which has `count`.
fn heading(finding: &Finding, grouping: Grouping, count: usize, theme: &Theme, width: usize) -> Line<'static> {
    let place = Style::default().fg(theme.link);
    match grouping {
        Grouping::Call => {
            let code = finding.proof.witness.as_ref().and_then(|w| w.steps.last()).map_or("", |s| s.code.as_str());
            let code = if code.trim().is_empty() { finding.sink.tag.as_deref().unwrap_or("") } else { code };
            let code = one_line(code);
            // The code keeps a third of the line when the place is long.
            let room = width.saturating_sub(code.chars().count().min(width / 3) + 2);
            Line::from(vec![
                Span::styled(end_of(at(&finding.sink.file, finding.sink.line), room), place),
                Span::raw("  "),
                Span::styled(code, Style::default().fg(theme.code)),
            ])
        }
        Grouping::File => Line::styled(end_of(one_line(&finding.sink.file), width), place),
        Grouping::Cwe => {
            let cwe = one_line(finding.cwe.as_deref().unwrap_or("No CWE"));
            Line::styled(format!("{cwe}  {} ({count})", one_line(&finding.title)), place)
        }
        Grouping::Severity => Line::styled(
            format!("{} ({count})", crate::findings::severity_name(&finding.severity)),
            severity_style(&finding.severity, theme),
        ),
    }
}

/// One finding in one line: its severity, what tells it apart under its heading, and where it is.
fn finding_line(finding: &Finding, grouping: Grouping, theme: &Theme, width: usize) -> Line<'static> {
    #[cfg(test)]
    MADE.set(MADE.get() + 1);
    let severity = format!(" {} ", severity_mark(&finding.severity));
    let what = match grouping {
        // The heading has the title, so the line has the place.
        Grouping::Cwe => at(&finding.sink.file, finding.sink.line),
        Grouping::Severity => format!("{}  {}", file_name(&finding.sink.file), short_title(&finding.title)),
        _ => short_title(&finding.title),
    };
    let what = one_line(&what);
    let line = match grouping {
        Grouping::Cwe => String::new(),
        _ => format!("  {}", line_of(finding.sink.line)),
    };
    let sources = match 1 + finding.other_sources.len() {
        n if n > 1 && !set_aside(finding) && has_path(finding) => format!("  {n} sources"),
        _ => String::new(),
    };
    // The reason of a decision is in the text that explains the finding.
    let state = match &finding.triage {
        Some(t) => format!("  {}{}", t.state.words(), t.until.map(|d| format!(" until {d}")).unwrap_or_default()),
        None if crate::findings::found_by_audit(finding) => "  audit".into(),
        None if !finding.asserted => "  uncertain".into(),
        None => String::new(),
    };
    let mut used: usize = [&severity, &line, &sources, &state].iter().map(|s| s.chars().count()).sum();
    // The kind of weakness gives way to the title where both do not fit.
    let mut cwe = match (&finding.cwe, grouping) {
        (Some(cwe), grouping) if grouping != Grouping::Cwe => format!("  {}", one_line(cwe)),
        _ => String::new(),
    };
    if used + cwe.chars().count() + what.chars().count() > width {
        cwe.clear();
    }
    used += cwe.chars().count();
    let room = width.saturating_sub(used).max(12);
    let what = if grouping == Grouping::Cwe { end_of(what, room) } else { truncate(&what, room) };
    Line::from(vec![
        Span::styled(severity, severity_style(&finding.severity, theme)),
        Span::raw(what),
        Span::styled(line, Style::default().fg(theme.link)),
        Span::styled(cwe, Style::default().fg(theme.num)),
        Span::styled(sources, Style::default().fg(theme.muted)),
        Span::styled(state, Style::default().fg(theme.accent)),
    ])
}

fn list_title(findings: &Findings) -> String {
    let open = findings.open_count();
    let aside = findings.all.len() - open;
    let by = match findings.grouping {
        Grouping::File => String::new(),
        grouping => format!(" · by {}", grouping.words()),
    };
    if findings.filtering || !findings.filter.is_empty() {
        let caret = if findings.filtering { "_" } else { "" };
        // Those that are set aside are counted apart, as without a filter.
        let shown = findings.visible_open();
        let listed_aside = match findings.visible.len() - shown {
            0 => String::new(),
            n => format!(" · {n} set aside"),
        };
        return format!(" Findings {shown} of {open} · /{}{caret}{listed_aside}{by} ", one_line(&findings.filter));
    }
    let paths = findings.all.iter().filter(|f| !set_aside(f)).all(has_path);
    let reviewed = findings.all.iter().filter(|f| !set_aside(f) && f.review.is_some()).count();
    let review = match reviewed {
        0 => "not reviewed".to_string(),
        n => format!("{n} reviewed by an audit"),
    };
    let mut title = format!(" Findings ({open}): {}{review}", if paths { "path found, " } else { "" });
    if let Some(part) = &findings.looking {
        title.push_str(&format!(" · looking at {}", one_line(part)));
    }
    if aside > 0 {
        title.push_str(&format!(" · {aside} set aside"));
    }
    if !findings.complete {
        title.push_str(" · scan not complete");
    }
    title + &by + " "
}

#[cfg(test)]
thread_local! {
    /// How many lines of findings were put into words.
    static MADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a line of the list is.
enum Row {
    SetAside,
    Heading,
    Finding,
    Notes,
}

fn render_list(frame: &mut Frame, findings: &mut Findings, theme: &Theme, area: Rect, focused: bool) {
    let block = panel_block(list_title(findings), focused, theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    findings.list_area = Some(area);
    let width = inner.width as usize;

    if findings.entries() == 0 {
        let filter = one_line(&findings.filter);
        let text = format!("No finding of {} matches \"{filter}\". Esc lists all of them.", findings.open_count());
        let lines: Vec<Line> = crate::views::wrap(&text, width).into_iter().map(Line::raw).collect();
        frame.render_widget(Paragraph::new(lines).style(Style::default().fg(theme.accent)), inner);
        return;
    }

    let shown: Vec<&Finding> = findings.visible.iter().map(|i| &findings.all[*i]).collect();
    let open = findings.visible_open();
    let grouping = findings.grouping;
    // What each line is, with the finding that it belongs to. Only the lines that are shown are
    // then put into words, so that a long list costs no more than a short one.
    let mut layout: Vec<(Row, usize)> = Vec::with_capacity(shown.len() * 2);
    let mut chosen = 0..0;
    for (i, finding) in shown.iter().enumerate() {
        let start = layout.len();
        if i == open {
            layout.push((Row::SetAside, i));
        }
        if i == 0 || i == open || !grouping.same(shown[i - 1], finding) {
            layout.push((Row::Heading, i));
        }
        layout.push((Row::Finding, i));
        if i == findings.list.selected {
            chosen = start..layout.len();
        }
    }
    if findings.has_notes() {
        let i = shown.len();
        if findings.list.selected == i {
            chosen = layout.len()..layout.len() + 1;
        }
        layout.push((Row::Notes, i));
    }

    let viewport = inner.height as usize;
    let mut top = findings.list_top.min(layout.len().saturating_sub(viewport));
    if chosen.end > top + viewport {
        top = chosen.end - viewport;
    }
    top = top.min(chosen.start);
    findings.list_top = top;
    let total = layout.len();
    let mut rows = Vec::new();
    for (row, (kind, i)) in layout.into_iter().skip(top).take(viewport).enumerate() {
        findings.list_rows.push((inner.y + row as u16, i));
        rows.push(match kind {
            Row::SetAside => {
                Line::styled("Set aside by a decision (u undoes)", Style::default().fg(theme.accent))
            }
            Row::Heading => {
                let end = if i < open { open } else { shown.len() };
                let count = shown[i..end].iter().take_while(|f| grouping.same(shown[i], f)).count();
                heading(shown[i], grouping, count, theme, width)
            }
            Row::Finding => {
                let selected = i == findings.list.selected;
                finding_line(shown[i], grouping, theme, width).style(row_style(selected, focused, theme))
            }
            Row::Notes => {
                let text = match (findings.left_out.len(), findings.complete) {
                    (0, _) => "Not all of the paths were read".to_string(),
                    (n, true) => format!("What was left out ({n})"),
                    (n, false) => format!("What was left out ({n}), and the scan is not complete"),
                };
                let style = row_style(findings.list.selected == i, focused, theme);
                Line::styled(text, Style::default().fg(theme.accent)).style(style)
            }
        });
    }
    frame.render_widget(Paragraph::new(rows), inner);
    render_scrollbar(frame, area, theme, total, top, viewport);
}

fn render_path(frame: &mut Frame, findings: &mut Findings, theme: &Theme, inner: Rect, area: Rect, focused: bool) {
    let places = findings.places_of_selected();
    let viewport = inner.height as usize;
    // Every place has a line for where it is and one for its code, when all of that fits.
    let tall = places.len() * 2 <= viewport;
    let fits = if tall { places.len() } else { viewport }.max(1);
    findings.places.visible = fits;
    let top = &mut findings.places.scroll;
    *top = (*top).min(findings.places.selected).max((findings.places.selected + 1).saturating_sub(fits));
    *top = (*top).min(places.len().saturating_sub(fits));
    let mut lines = Vec::new();
    for (i, place) in places.iter().enumerate().skip(*top).take(fits) {
        let row = inner.y + lines.len() as u16;
        findings.path_rows.push((row, i));
        let role = match place.role {
            "source" => Style::default().fg(theme.header).add_modifier(Modifier::BOLD),
            "sink" => Style::default().fg(theme.error).add_modifier(Modifier::BOLD),
            _ => Style::default().fg(theme.muted),
        };
        let style = row_style(i == findings.places.selected, focused, theme);
        let room = (inner.width as usize).saturating_sub(place.role.len() + 1);
        let code = Span::styled(one_line(&place.code), Style::default().fg(theme.code));
        let mut first = vec![Span::styled(format!("{} ", place.role), role)];
        if tall {
            first.push(Span::styled(end_of(at(&place.file, place.line), room), Style::default().fg(theme.link)));
            first.push(Span::styled(format!(" {}", one_line(&place.method)), Style::default().fg(theme.muted)));
            lines.push(Line::from(first).style(style));
            findings.path_rows.push((row + 1, i));
            lines.push(Line::from(vec![Span::raw("  "), code]).style(style));
        } else {
            let at = at(file_name(&place.file), place.line);
            first.push(Span::styled(end_of(at, room), Style::default().fg(theme.link)));
            first.extend([Span::raw("  "), code]);
            lines.push(Line::from(first).style(style));
        }
    }
    let first = findings.places.scroll;
    frame.render_widget(Paragraph::new(lines), inner);
    render_scrollbar(frame, area, theme, places.len(), first, fits);
}

/// `spans` without their first `columns` characters.
fn scrolled(spans: Vec<Span<'static>>, mut columns: usize) -> impl Iterator<Item = Span<'static>> {
    spans.into_iter().filter_map(move |span| {
        let length = span.content.chars().count();
        if columns >= length {
            columns -= length;
            return None;
        }
        let rest: String = span.content.chars().skip(std::mem::take(&mut columns)).collect();
        Some(Span::styled(rest, span.style))
    })
}

fn render_code(
    frame: &mut Frame,
    findings: &mut Findings,
    highlights: &mut Cache,
    place: &Place,
    theme: &Theme,
    inner: Rect,
    area: Rect,
) {
    let Some(code) = findings.code.as_ref().filter(|c| c.file == place.file) else { return };
    let lines = match &code.lines {
        Ok(lines) => lines,
        Err(why) => {
            let text = crate::views::wrap(why, inner.width as usize).into_iter().map(Line::raw).collect::<Vec<_>>();
            frame.render_widget(Paragraph::new(text).style(Style::default().fg(theme.muted)), inner);
            return;
        }
    };
    let marks = highlights.of(&code.file, lines);
    let viewport = inner.height as usize;
    let step = place.line.map_or(0, |l| (l as usize).saturating_sub(1));
    let start = step.saturating_sub(viewport / 2) as isize;
    let last = lines.len().saturating_sub(viewport) as isize;
    let top = (start + findings.code_offset).clamp(0, last);
    // Scrolling back starts to move at once, however far a key was pressed beyond the end.
    findings.code_offset = findings.code_offset.clamp(-start, (last - start).max(-start));
    let top = top as usize;
    let shown = &lines[top.min(lines.len())..(top + viewport).min(lines.len())];
    let digits = (top + shown.len()).to_string().len();
    let width = (inner.width as usize).saturating_sub(digits + 2);
    let longest = shown.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    findings.code_column = findings.code_column.min(longest.saturating_sub(width));
    let column = findings.code_column;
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
            let marked = marks.get(number).map(Vec::as_slice).unwrap_or_default();
            spans.extend(scrolled(code::spans(line, marked, 0, theme), column));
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
    fn only_the_findings_that_are_shown_are_put_into_words() {
        let found = (1..=2_000).map(|i| finding("One", ("a.go", i), Severity::High, &[("a.go", i, "run(1)")]));
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.open_findings(std::path::Path::new("."), found.collect());
        super::MADE.set(0);
        drawn(&mut app, &Theme::dark(), 120, 40);
        assert!((1..40).contains(&super::MADE.get()), "{}", super::MADE.get());
    }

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
