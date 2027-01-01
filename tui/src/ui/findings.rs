//! The findings view: the list, the path of the chosen finding and the code around the chosen
//! step. Drawing reads no file and changes nothing but the places that the mouse can hit and how
//! far a pane is scrolled.
//!
//! On a wide terminal the list is on the left, with the path above the code on the right. On a
//! narrow one the list is above, and one of path, code and explanation is below it, as tabs.
//! Panels that lie next to each other share their border. The shared line belongs, for the mouse,
//! to the panel on the right or below, whose title is on it.

use super::draw::{self, Framed, badge, breadcrumb, chip, cut, cut_start, fit_path, split_path, width_of};
use super::{code, render_scrollbar, theme::Theme};
use crate::agent::finding::{Finding, Severity};
use crate::app::{App, Panel};
use crate::highlight::Cache;
use crate::marks::Role;
use crate::outside::places;
use crate::findings::{
    Findings, Grouping, Pane, Place, Progress, explained_lines, has_path, name_of, notes_lines, set_aside,
    short_title, without_findings,
};
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// From this width on, the list is beside the path and the code.
const WIDE: u16 = 100;
/// The columns that a title keeps before the column of the CWE is left out.
const TITLE: usize = 24;

pub fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    let turning = draw::spinner(app.chat.spinner);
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
            let lines: Vec<_> = lines.into_iter().map(|l| Line::from(format!(" {l}"))).collect();
            let style = Style::default().fg(theme.medium).add_modifier(Modifier::BOLD);
            frame.render_widget(Paragraph::new(lines).style(style), banner);
            rest
        }
        None => area,
    };
    findings.list_area = Some(area);
    let area = render_reason(frame, findings, theme, area, focused);

    if findings.all.is_empty() {
        render_without(frame, findings, theme, area, turning, focused);
        return;
    }

    if area.width >= WIDE {
        let [list, right] =
            Layout::horizontal([Constraint::Fill(1), Constraint::Fill(1)]).spacing(-1).areas(area);
        render_beside(frame, findings, marks, theme, list, right, focused);
    } else {
        // The list takes what it needs, up to half of the height.
        let wanted = (findings.entries() * 2 + 2).min(area.height as usize / 2).max(5) as u16;
        let [list, below] =
            Layout::vertical([Constraint::Length(wanted), Constraint::Min(4)]).spacing(-1).areas(area);
        render_tabbed(frame, findings, marks, theme, list, below, focused);
    }
}

/// The whole view where there is no finding: what was looked at, or why nothing was.
fn render_without(
    frame: &mut Frame,
    findings: &mut Findings,
    theme: &Theme,
    area: Rect,
    turning: &str,
    focused: bool,
) {
    let looking = findings.looking.as_deref().map(|part| format!("Findings: none yet, looking at {}", one_line(part)));
    let state = match &findings.progress {
        _ if looking.is_some() => looking.unwrap_or_default(),
        Progress::Waiting => "The rules are not applied yet".into(),
        Progress::Running => format!("{turning} The rules are being applied"),
        Progress::Failed(_) => "The rules were not applied".into(),
        Progress::Done if findings.complete => "No findings: none reported".into(),
        Progress::Done => "No findings: none reported, and the scan is not complete".into(),
    };
    let panel = Framed::new(area, " Findings ", focused);
    let inner = panel.inner();
    draw::frame_panels(frame, theme, &[panel]);
    findings.list_area = Some(area);
    let detail = without_findings(findings, draw::column(inner) as usize);
    let shortcuts = [("v", "next view"), ("^P", "search")];
    let scroll = findings.code_offset.max(0) as usize;
    let (top, total) = draw::empty_state(frame, theme, inner, &state, &detail, &shortcuts, scroll);
    findings.code_offset = top as isize;
    render_scrollbar(frame, area, theme, total, top, inner.height as usize);
}

/// What the panel beside or below the list shows.
enum Shown {
    Words,
    Path(Place),
    /// No finding is chosen: what was left out, or that the filter hides all.
    Notes,
    Nothing,
}

fn shown_beside(findings: &Findings, explained: bool) -> Shown {
    match findings.selected().and(findings.place()) {
        _ if explained && findings.selected().is_some() => Shown::Words,
        Some(place) => Shown::Path(place),
        None if findings.entries() > 0 => Shown::Notes,
        None => Shown::Nothing,
    }
}

/// The list, and the path above the code, or what is said in words.
fn render_beside(
    frame: &mut Frame,
    findings: &mut Findings,
    marks: &mut Cache,
    theme: &Theme,
    list: Rect,
    right: Rect,
    focused: bool,
) {
    let at = |pane| focused && findings.pane == pane;
    let list_panel = list_panel(findings, theme, list, at(Pane::List));
    let inside = focused && findings.pane != Pane::List;
    // The shared column is that of the panel on the right.
    let list_hit = Rect { width: list.width.saturating_sub(1), ..list };
    match shown_beside(findings, findings.pane == Pane::Explained) {
        Shown::Path(place) => {
            let places = findings.places_of_selected().len();
            let high = (places * 2 + 2).min(right.height as usize * 2 / 5).max(4) as u16;
            let [path, code] =
                Layout::vertical([Constraint::Length(high), Constraint::Min(4)]).spacing(-1).areas(right);
            let title = format!(" Path {}/{places} ", findings.places.selected + 1);
            let path_panel = Framed::new(path, title, at(Pane::Path));
            let room = (code.width as usize).saturating_sub(4);
            let code_panel = Framed::new(code, breadcrumb(theme, &place.file, &line_of(place.line), room), at(Pane::Code));
            let (in_path, in_code) = (path_panel.inner(), code_panel.inner());
            let path_focus = path_panel.focused;
            draw::frame_panels(frame, theme, &[list_panel, path_panel, code_panel]);
            render_list(frame, findings, theme, list, path_or_list(focused, findings.pane));
            findings.path_area = Some(Rect { height: path.height.saturating_sub(1), ..path });
            render_path(frame, findings, theme, in_path, path, path_focus);
            findings.code_area = Some(code);
            render_code(frame, findings, marks, &place, theme, in_code, code);
            let title = Rect { height: 1, ..code };
            places::place(frame.buffer_mut(), title, findings.root(), &place.file, place.line);
        }
        shown => {
            let (title, note) = match shown {
                Shown::Words => (" In words ", "e closes "),
                Shown::Notes => (" What was left out ", ""),
                _ => (" No finding is chosen ", ""),
            };
            let focus = match shown {
                Shown::Words => focused,
                _ => inside,
            };
            let panel = Framed::new(right, title, focus).note(note);
            let inner = panel.inner();
            draw::frame_panels(frame, theme, &[list_panel, panel]);
            render_list(frame, findings, theme, list, path_or_list(focused, findings.pane));
            findings.code_area = Some(right);
            match shown {
                Shown::Words => text_pane(frame, findings, theme, inner, right, explained_lines),
                Shown::Notes => text_pane(frame, findings, theme, inner, right, notes_lines),
                _ => nothing_chosen(frame, theme, inner),
            }
        }
    }
    findings.list_area = Some(list_hit);
}

/// The box in which the reason for dismissing the chosen finding is typed, at the bottom of
/// `area`. Returns what is left of it.
pub(super) fn render_reason(frame: &mut Frame, findings: &Findings, theme: &Theme, area: Rect, focused: bool) -> Rect {
    let Some(reason) = &findings.asking else { return area };
    let [rest, line] = Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).areas(area);
    let name = findings.selected().map(name_of).unwrap_or_default();
    let asked = "Why is it dismissed? Enter records, Esc cancels:";
    let room = (line.width as usize).saturating_sub(asked.len() + 5);
    let title = Line::from(vec![
        Span::raw(format!(" {asked} ")),
        Span::styled(format!("{} ", cut(&name, room)), Style::default().fg(theme.dim)),
    ]);
    let panel = Framed::new(line, title, focused);
    let inner = panel.inner();
    draw::frame_panels(frame, theme, &[panel]);
    frame.render_widget(Paragraph::new(typed(theme, reason, inner.width)), inner);
    rest
}

/// The end of what is typed as a reason.
pub(super) fn typed(theme: &Theme, reason: &str, width: u16) -> Line<'static> {
    let typed = cut_start(&one_line(reason), (width as usize).saturating_sub(4));
    Line::from(vec![
        Span::styled(" \u{203a} ", Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{typed}_"), Style::default().fg(theme.text)),
    ])
}

/// Whether the list has the keys.
fn path_or_list(focused: bool, pane: Pane) -> bool {
    focused && pane == Pane::List
}

fn nothing_chosen(frame: &mut Frame, theme: &Theme, area: Rect) {
    draw::empty_state(frame, theme, area, "No finding is chosen", &[], &[("Esc", "list all")], 0);
}

/// The list, and one of path, code and explanation below it, with the names of all three.
fn render_tabbed(
    frame: &mut Frame,
    findings: &mut Findings,
    marks: &mut Cache,
    theme: &Theme,
    list: Rect,
    area: Rect,
    focused: bool,
) {
    let list_panel = list_panel(findings, theme, list, path_or_list(focused, findings.pane));
    let inside = focused && findings.pane != Pane::List;
    // The row that the two share is that of the tabs.
    let list_hit = Rect { height: list.height.saturating_sub(1), ..list };
    let Some(place) = findings.selected().and(findings.place()) else {
        let notes = findings.entries() > 0;
        let title = if notes { " What was left out " } else { " No finding is chosen " };
        let panel = Framed::new(area, title, inside);
        let inner = panel.inner();
        draw::frame_panels(frame, theme, &[list_panel, panel]);
        render_list(frame, findings, theme, list, path_or_list(focused, findings.pane));
        findings.list_area = Some(list_hit);
        findings.code_area = Some(area);
        match notes {
            true => text_pane(frame, findings, theme, inner, area, notes_lines),
            false => nothing_chosen(frame, theme, inner),
        }
        return;
    };
    let tab = findings.tab();
    let places = findings.places_of_selected().len();
    let path = format!("Path {}/{places}", findings.places.selected + 1);
    let names = [(path, Pane::Path), ("Code".into(), Pane::Code), ("In words".into(), Pane::Explained)];
    let mut tabs = Vec::new();
    // The title starts behind the corner.
    let mut x = area.x + 1;
    for (name, pane) in names {
        let style = match (pane == tab, theme.mono) {
            (false, _) => Style::default().fg(theme.dim),
            (true, true) => Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED),
            (true, false) => {
                let color = if inside { theme.accent } else { theme.text };
                Style::default().fg(color).bg(theme.raised).add_modifier(Modifier::BOLD)
            }
        };
        let shown = format!(" {name} ");
        let width = width_of(&shown) as u16;
        if x + width < area.right() {
            findings.tab_areas.push((Rect { x, y: area.y, width, height: 1 }, pane));
        }
        x += width;
        tabs.push(Span::styled(shown, style));
    }
    let mut panel = Framed::new(area, Line::from(tabs), inside);
    let room = (area.right().saturating_sub(x) as usize).saturating_sub(3);
    if tab == Pane::Code && room > 8 {
        panel = panel.note(breadcrumb(theme, &place.file, &line_of(place.line), room));
    }
    let inner = panel.inner();
    draw::frame_panels(frame, theme, &[list_panel, panel]);
    render_list(frame, findings, theme, list, path_or_list(focused, findings.pane));
    findings.list_area = Some(list_hit);
    let title = Rect { height: 1, ..area };
    places::place(frame.buffer_mut(), title, findings.root(), &place.file, place.line);
    match tab {
        Pane::Explained => {
            findings.code_area = Some(area);
            text_pane(frame, findings, theme, inner, area, explained_lines);
        }
        Pane::Path => {
            findings.path_area = Some(area);
            render_path(frame, findings, theme, inner, area, inside);
        }
        _ => {
            findings.code_area = Some(area);
            render_code(frame, findings, marks, &place, theme, inner, area);
        }
    }
}

/// Text in the place of findings or of code. It scrolls as code does.
fn text_pane(
    frame: &mut Frame,
    findings: &mut Findings,
    theme: &Theme,
    inner: Rect,
    area: Rect,
    text: fn(&Findings, usize) -> Vec<String>,
) {
    let lines = text(findings, (inner.width as usize).saturating_sub(2));
    let viewport = inner.height as usize;
    let top = (findings.code_offset.max(0) as usize).min(lines.len().saturating_sub(viewport));
    findings.code_offset = top as isize;
    let shown: Vec<Line> = lines.iter().skip(top).take(viewport).map(|l| Line::raw(format!(" {l}"))).collect();
    frame.render_widget(Paragraph::new(shown).style(Style::default().fg(theme.text)), inner);
    render_scrollbar(frame, area, theme, lines.len(), top, viewport);
}

fn line_of(line: Option<u32>) -> String {
    line.map(|l| format!(":{l}")).unwrap_or_default()
}

fn at(file: &str, line: Option<u32>) -> String {
    format!("{}{}", one_line(file), line_of(line))
}

fn file_name(file: &str) -> &str {
    split_path(file).1
}

/// The heading over the findings of the group that starts with `finding`, which has `count`, in
/// `width` columns.
fn heading(finding: &Finding, grouping: Grouping, count: usize, theme: &Theme, width: usize) -> Vec<Span<'static>> {
    let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let dim = Style::default().fg(theme.dim);
    let count = format!("  {count} ");
    let room = width.saturating_sub(count.len());
    let left = match grouping {
        Grouping::Call => {
            let code = finding.proof.witness.as_ref().and_then(|w| w.steps.last()).map_or("", |s| s.code.as_str());
            let code = if code.trim().is_empty() { finding.sink.tag.as_deref().unwrap_or("") } else { code };
            let code = one_line(code);
            // The code keeps a third of the line when the place is long.
            let place = cut_start(
                &at(&finding.sink.file, finding.sink.line),
                room.saturating_sub(width_of(&code).min(room / 3) + 2),
            );
            let code = cut(&code, room.saturating_sub(width_of(&place) + 2));
            vec![
                Span::styled(place, Style::default().fg(theme.secondary).add_modifier(Modifier::BOLD)),
                Span::raw("  "),
                Span::styled(code, Style::default().fg(theme.text)),
            ]
        }
        Grouping::File => {
            let file = one_line(&finding.sink.file);
            let (folder, name) = split_path(&file);
            let name = cut_start(name, room);
            let folder = fit_path(folder.trim_end_matches(['/', '\\']), room.saturating_sub(width_of(&name) + 2));
            let folder = if room < width_of(&name) + 8 { String::new() } else { folder };
            vec![Span::styled(name, bold), Span::raw("  "), Span::styled(folder, dim)]
        }
        Grouping::Cwe => {
            let cwe = one_line(finding.cwe.as_deref().unwrap_or("No CWE"));
            let title = cut(&one_line(&finding.title), room.saturating_sub(width_of(&cwe) + 2));
            vec![Span::styled(cwe, bold), Span::raw("  "), Span::styled(title, dim)]
        }
        Grouping::Severity => {
            let style = Style::default().fg(theme.severity(&finding.severity)).add_modifier(Modifier::BOLD);
            vec![Span::styled(crate::findings::severity_name(&finding.severity), style)]
        }
    };
    draw::apart(left, vec![Span::styled(count, Style::default().fg(theme.faint))], width)
}

/// The widths of the columns at the right of the list, which are the same for all its lines.
#[derive(Default, Clone, Copy)]
struct Columns {
    cwe: usize,
    line: usize,
}

impl Columns {
    fn of<'a>(shown: impl Iterator<Item = &'a Finding>) -> Columns {
        shown.fold(Columns::default(), |columns, finding| {
            let digits = finding.sink.line.map_or(0, |l| l.checked_ilog10().unwrap_or(0) as usize + 2);
            let cwe = finding.cwe.as_deref().map_or(0, |c| c.chars().count().min(12));
            Columns { cwe: columns.cwe.max(cwe), line: columns.line.max(digits) }
        })
    }
}

/// One finding in one line of `width` columns: its severity, what tells it apart under its
/// heading, and its CWE and line in their columns.
fn finding_line(
    finding: &Finding,
    grouping: Grouping,
    theme: &Theme,
    width: usize,
    columns: Columns,
) -> Vec<Span<'static>> {
    #[cfg(test)]
    MADE.set(MADE.get() + 1);
    let dim = Style::default().fg(theme.dim);
    let what = match grouping {
        // The heading has the title, so the line has the place.
        Grouping::Cwe => at(&finding.sink.file, finding.sink.line),
        Grouping::Severity => format!("{}  {}", file_name(&finding.sink.file), short_title(&finding.title)),
        _ => short_title(&finding.title),
    };
    let what = one_line(&what);
    // The reason of a decision is in the text that explains the finding.
    let state = match &finding.triage {
        Some(t) => Some(format!("{}{}", t.state.words(), t.until.map(|d| format!(" until {d}")).unwrap_or_default())),
        None if crate::findings::found_by(finding).is_some() => crate::findings::found_by(finding).map(Into::into),
        None if !finding.asserted => Some("uncertain".into()),
        None => None,
    };
    let line_width = if grouping == Grouping::Cwe { 0 } else { columns.line };
    let right = |w: usize| if w == 0 { 0 } else { w + 2 };
    // The indent, the badge and the space after it, and the space at the end.
    let fixed = 1 + 4 + 1 + right(line_width) + 1;
    let mut cwe_width = if grouping == Grouping::Cwe { 0 } else { columns.cwe };
    if width < fixed + right(cwe_width) + TITLE {
        cwe_width = 0;
    }
    let room = width.saturating_sub(fixed + right(cwe_width));

    let mut extras = Vec::new();
    if let Some(state) = state {
        extras.push(Span::raw(" "));
        extras.push(chip(theme, &state));
    }
    let more = finding.other_sources.len();
    if more > 0 && !set_aside(finding) && has_path(finding) {
        let free = room.saturating_sub(width_of(&what) + draw::spans_width(&extras));
        let words = format!("  {} sources", more + 1);
        if words.len() <= free {
            extras.push(Span::styled(words, dim));
        } else {
            extras.push(Span::styled(format!(" +{more}"), dim));
        }
    }
    let title_room = room.saturating_sub(draw::spans_width(&extras)).max(4);
    let what = if grouping == Grouping::Cwe { cut_start(&what, title_room) } else { cut(&what, title_room) };

    let mut left = vec![Span::raw(" "), badge(theme, &finding.severity), Span::raw(" ")];
    match what.strip_prefix("\u{2192} ") {
        Some(rest) => left.extend([
            Span::styled("\u{2192} ", Style::default().fg(theme.faint)),
            Span::raw(rest.to_string()),
        ]),
        None => left.push(Span::raw(what)),
    }
    left.extend(extras);
    let mut end = Vec::new();
    if cwe_width > 0 {
        let cwe = cut(&one_line(finding.cwe.as_deref().unwrap_or("")), cwe_width);
        end.push(Span::styled(format!("  {cwe:>cwe_width$}"), dim));
    }
    if line_width > 0 {
        let line = line_of(finding.sink.line);
        end.push(Span::styled(format!("  {line:>line_width$}"), Style::default().fg(theme.secondary)));
    }
    end.push(Span::raw(" "));
    draw::apart(left, end, width)
}

/// The panel of the list: its title with the count, and what else there is to say of the list.
fn list_panel(findings: &Findings, theme: &Theme, area: Rect, focused: bool) -> Framed {
    let open = findings.open_count();
    let aside = findings.all.len() - open;
    let filtered = findings.filtering || !findings.filter.is_empty();
    // In the order of what is kept when there is no room for all.
    let mut notes = Vec::new();
    let title = if filtered {
        let caret = if findings.filtering { "_" } else { "" };
        let shown = findings.visible_open();
        notes.push(format!("/{}{caret}", one_line(&findings.filter)));
        // Those that are set aside are counted apart, as without a filter.
        match findings.visible.len() - shown {
            0 => {}
            n => notes.push(format!("{n} set aside")),
        }
        format!(" Findings {shown} / {open} ")
    } else {
        if !findings.complete {
            notes.push("scan not complete".into());
        }
        if aside > 0 {
            notes.push(format!("{aside} set aside"));
        }
        if let Some(part) = &findings.looking {
            notes.push(format!("looking at {}", one_line(part)));
        }
        format!(" Findings {open} ")
    };
    if findings.grouping != Grouping::File {
        notes.push(format!("by {}", findings.grouping.words()));
    }
    if !filtered {
        let reviewed = findings.all.iter().filter(|f| !set_aside(f) && f.review.is_some()).count();
        notes.push(match reviewed {
            0 => "not reviewed".to_string(),
            n => format!("{n} reviewed by an audit"),
        });
        if findings.all.iter().filter(|f| !set_aside(f)).all(has_path) {
            notes.push("path found".into());
        }
    }
    let room = (area.width as usize).saturating_sub(width_of(&title) + 5);
    let mut said = String::new();
    for note in notes {
        let joint = if said.is_empty() { "" } else { " \u{b7} " };
        if width_of(&said) + joint.len() + width_of(&note) <= room {
            said = said + joint + &note;
        }
    }
    let note = match said.is_empty() {
        true => Line::default(),
        false if filtered => Line::styled(format!(" {said} "), Style::default().fg(theme.accent)),
        false => Line::from(format!(" {said} ")),
    };
    Framed::new(area, title, focused).note(note)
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

/// The rows of the list, inside its border.
fn render_list(frame: &mut Frame, findings: &mut Findings, theme: &Theme, area: Rect, focused: bool) {
    let inner = Framed::new(area, "", focused).inner();
    let width = inner.width as usize;

    if findings.entries() == 0 {
        let filter = one_line(&findings.filter);
        let headline = format!("No finding of {} matches \"{filter}\"", findings.open_count());
        draw::empty_state(frame, theme, inner, &headline, &[], &[("Esc", "list all")], 0);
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
    let columns = Columns::of(shown.iter().copied());
    // The first column is that of the bar of the chosen row.
    let cells = width.saturating_sub(1);
    let plain = |spans| draw::filled(spans, width, Style::default().fg(theme.text), None);
    let mut rows = Vec::new();
    for (row, (kind, i)) in layout.into_iter().skip(top).take(viewport).enumerate() {
        findings.list_rows.push((inner.y + row as u16, i));
        rows.push(match kind {
            Row::SetAside => plain(vec![Span::styled(
                "Set aside by a decision (u undoes)",
                Style::default().fg(theme.accent),
            )]),
            Row::Heading => {
                let end = if i < open { open } else { shown.len() };
                let count = shown[i..end].iter().take_while(|f| grouping.same(shown[i], f)).count();
                plain(heading(shown[i], grouping, count, theme, cells))
            }
            Row::Finding => {
                let selected = i == findings.list.selected;
                let spans = finding_line(shown[i], grouping, theme, cells, columns);
                draw::row(theme, spans, width, selected, focused)
            }
            Row::Notes => {
                let text = match (findings.left_out.len(), findings.complete) {
                    (0, _) => "Not all of the paths were read".to_string(),
                    (n, true) => format!("What was left out ({n})"),
                    (n, false) => format!("What was left out ({n}), and the scan is not complete"),
                };
                let spans = vec![Span::styled(text, Style::default().fg(theme.accent))];
                draw::row(theme, spans, width, findings.list.selected == i, focused)
            }
        });
    }
    frame.render_widget(Paragraph::new(rows), inner);
    render_scrollbar(frame, area, theme, total, top, viewport);
    if !places::collecting() {
        return;
    }
    // The rows that show where a finding is, and the headings that name a file or a place.
    for &(y, i) in &findings.list_rows {
        let Some(finding) = findings.visible.get(i).map(|&at| &findings.all[at]) else { continue };
        let row = Rect { y, height: 1, ..inner };
        let (file, line) = (finding.sink.file.as_str(), finding.sink.line);
        places::place(frame.buffer_mut(), row, findings.root(), file, line);
    }
}

/// The path as a line of places from the source to the sink, each with a mark, where it is and
/// its code.
pub(super) fn render_path(frame: &mut Frame, findings: &mut Findings, theme: &Theme, inner: Rect, area: Rect, focused: bool) {
    let severity = findings.selected().map_or(theme.high, |f| theme.severity(&f.severity));
    let places = findings.places_of_selected();
    let viewport = inner.height as usize;
    // Every place has a line for where it is and one for its code, when all of that fits.
    let tall = places.len() * 2 <= viewport;
    let fits = if tall { places.len() } else { viewport }.max(1);
    findings.places.visible = fits;
    let top = &mut findings.places.scroll;
    *top = (*top).min(findings.places.selected).max((findings.places.selected + 1).saturating_sub(fits));
    *top = (*top).min(places.len().saturating_sub(fits));

    let width = inner.width as usize;
    let dim = Style::default().fg(theme.dim);
    // The line of the path ends at the sink; other sources follow it.
    let sink = places.iter().position(|p| p.role == "sink").unwrap_or(places.len().saturating_sub(1));
    // Only the sources and the sink are named, the steps between them are told by their marks.
    let label = places.iter().map(|p| if p.role == "step" { 0 } else { p.role.len() }).max().unwrap_or(0);
    let shown_at = |place: &Place| match tall {
        true => at(&place.file, place.line),
        false => at(file_name(&place.file), place.line),
    };
    // One column for where the places are, so that what follows them is in line.
    let place_room = width.saturating_sub(label + 6) * if tall { 3 } else { 2 } / if tall { 4 } else { 5 };
    let place_width = places.iter().map(|p| width_of(&shown_at(p))).max().unwrap_or(0).min(place_room.max(8));

    let mut lines = Vec::new();
    for (i, place) in places.iter().enumerate().skip(findings.places.scroll).take(fits) {
        let row = inner.y + lines.len() as u16;
        findings.path_rows.push((row, i));
        let selected = i == findings.places.selected;
        let bold = Style::default().add_modifier(Modifier::BOLD);
        let mark = draw::role_mark(theme, Role::of(place.role), severity);
        let name = match place.role {
            "sink" => mark.style,
            "source" => bold.fg(theme.text),
            _ => dim,
        };
        let at = cut_start(&shown_at(place), place_width);
        let padding = " ".repeat(place_width.saturating_sub(width_of(&at)));
        let code = one_line(&place.code);
        let role = (label > 0).then(|| {
            let role = if place.role == "step" { "" } else { place.role };
            Span::styled(format!("{role:label$} "), name)
        });
        let beside = match (tall, place.role) {
            (true, _) => vec![Span::styled(one_line(&place.method), Style::default().fg(theme.faint))],
            (false, "also from") => vec![Span::styled("also from", Style::default().fg(theme.faint))],
            (false, _) => Vec::new(),
        };
        let stop = draw::Stop {
            mark: Span::styled(format!("{} ", mark.content), mark.style),
            role,
            at: vec![Span::styled(at, dim), Span::raw(padding)],
            beside,
            code: vec![Span::styled(code, Style::default().fg(theme.text))],
            stem: i < sink,
        };
        if tall {
            findings.path_rows.push((row + 1, i));
        }
        lines.extend(draw::stop_lines(theme, stop, tall, width, selected, focused));
    }
    let first = findings.places.scroll;
    frame.render_widget(Paragraph::new(lines), inner);
    for (row, place) in places.iter().skip(first).take(fits).enumerate() {
        let y = inner.y + (row * if tall { 2 } else { 1 }) as u16;
        let at = Rect { y, height: 1, ..inner };
        places::place(frame.buffer_mut(), at, findings.root(), &place.file, place.line);
    }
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

pub(super) fn render_code(
    frame: &mut Frame,
    findings: &mut Findings,
    highlights: &mut Cache,
    place: &Place,
    theme: &Theme,
    inner: Rect,
    area: Rect,
) {
    let severity = findings.selected().map_or(Severity::High, |f| f.severity.clone());
    let places = findings.places_of_selected();
    let mark = |number: usize| {
        let here = places.iter().filter(|p| p.file == place.file && p.line == u32::try_from(number).ok());
        code::mark_of(theme, here.map(|p| Role::of(p.role)), theme.severity(&severity))
    };
    let Some(code) = findings.code.as_ref().filter(|c| c.file == place.file) else { return };
    let lines = match &code.lines {
        Ok(lines) => lines,
        Err(why) => {
            let text = crate::views::wrap(why, (inner.width as usize).saturating_sub(2));
            let text: Vec<Line> = text.into_iter().map(|l| Line::raw(format!(" {l}"))).collect();
            frame.render_widget(Paragraph::new(text).style(Style::default().fg(theme.dim)), inner);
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
    let width = (inner.width as usize).saturating_sub(digits + 3);
    let longest = shown.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    findings.code_column = findings.code_column.min(longest.saturating_sub(width));
    let column = findings.code_column;
    let text: Vec<Line> = shown
        .iter()
        .enumerate()
        .map(|(i, line)| {
            let number = top + i;
            let here = number == step && place.line.is_some();
            let marked = marks.get(number).map(Vec::as_slice).unwrap_or_default();
            let spans = scrolled(code::spans(line, marked, 0, theme), column).collect();
            let bar = Style::default().fg(theme.severity(&severity));
            let (width, here) = (inner.width as usize, here.then_some(bar));
            code::on_path(theme, mark(number + 1), number + 1, digits, spans, width, here)
        })
        .collect();
    frame.render_widget(Paragraph::new(text), inner);
    render_scrollbar(frame, area, theme, lines.len(), top, viewport);
}

#[cfg(test)]
mod tests;
