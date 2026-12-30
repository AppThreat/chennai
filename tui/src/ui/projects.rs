//! The page of all projects, which is the start page without a project or with several, and what
//! `:projects` shows. Severity is told by its word as well as its color.

use super::draw::{Framed, apart, column, cut, cut_start, empty_state, fit_path, frame_panels, keys, row, width_of};
use super::theme::Theme;
use crate::agent::finding::Severity;
use crate::projects::{Counts, Page, Project, Scan};
use crate::startup::asking::OPENS;
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

/// The most columns of a project's name.
const NAME_MOST: usize = 28;
/// From this height on each project has a second line with its path and facts.
const TALL: u16 = 12;

fn style(color: ratatui::style::Color) -> Style {
    Style::default().fg(color)
}

fn counts(theme: &Theme, counts: &Counts) -> Vec<Span<'static>> {
    if counts.total() == 0 {
        return vec![Span::styled("no undecided findings", style(theme.ok))];
    }
    let named = [
        (counts.critical, "critical", Severity::Critical),
        (counts.high, "high", Severity::High),
        (counts.medium, "medium", Severity::Medium),
        (counts.low, "low", Severity::Low),
    ];
    let mut spans = Vec::new();
    for (count, word, severity) in named.iter().filter(|(n, ..)| *n > 0) {
        if !spans.is_empty() {
            spans.push(Span::styled(", ", style(theme.dim)));
        }
        let strong = Style::default().fg(theme.severity(severity)).add_modifier(Modifier::BOLD);
        spans.push(Span::styled(format!("{count} {word}"), strong));
    }
    spans
}

fn said(theme: &Theme, project: &Project) -> Vec<Span<'static>> {
    match &project.scan {
        Some(Scan { undecided: Some(undecided), .. }) if !project.gone => counts(theme, undecided),
        scan => {
            let warns = scan.is_some() || project.gone || project.foreign || project.problem.is_some();
            let color = if warns { theme.medium } else { theme.dim };
            vec![Span::styled(project.findings_words(), style(color))]
        }
    }
}

/// The one or two lines of a project.
fn entry(theme: &Theme, page: &Page, project: &Project, width: usize, two: bool, chosen: bool) -> Vec<Line<'static>> {
    let marked = if page.marked.contains(&project.path) { "+ " } else { "  " };
    let room = NAME_MOST.min(width / 3).max(6);
    let name = cut(&one_line(&project.name), room);
    let fill = " ".repeat(room.saturating_sub(width_of(&name)));
    let mut spans = vec![
        Span::styled(marked, Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
        Span::styled(name, Style::default().fg(theme.text).add_modifier(Modifier::BOLD)),
        Span::raw(format!("{fill}  ")),
    ];
    spans.extend(said(theme, project));
    if page.open_here.contains(&project.path) {
        spans.push(Span::styled("  open here", style(theme.accent)));
    }
    let width = width.saturating_sub(1);
    let fit = |spans: Vec<Span<'static>>| cut_spans(spans, width);
    let mut lines = vec![row(theme, fit(spans), width + 1, chosen, true)];
    if two {
        let facts = project.facts().join(" \u{b7} ");
        let facts = cut(&one_line(&facts), width.saturating_sub(6));
        let path = fit_path(
            &one_line(&project.path.display().to_string()),
            width.saturating_sub(width_of(&facts) + 6).max(12),
        );
        let changed = project.changed == Some(true);
        let tone = if changed { theme.medium } else { theme.dim };
        let spans = apart(
            vec![Span::styled(format!("    {path}"), style(theme.faint))],
            vec![Span::styled(facts, style(tone))],
            width,
        );
        lines.push(row(theme, fit(spans), width + 1, chosen, true));
    }
    lines
}

/// `spans` in at most `width` columns.
fn cut_spans(spans: Vec<Span<'static>>, width: usize) -> Vec<Span<'static>> {
    let mut left = width;
    spans
        .into_iter()
        .map_while(|span| {
            if left == 0 {
                return None;
            }
            let text = cut(&span.content, left);
            left -= width_of(&text).min(left);
            Some(Span::styled(text, span.style))
        })
        .collect()
}

/// What somebody who has no project yet can do, in lines of at most `width` columns.
fn first_steps(width: usize) -> Vec<String> {
    let mut lines = crate::views::wrap(
        "chennai finds weaknesses in code and shows the way that input takes to each. `chennai PATH` opens one of these \
         and adds it here:",
        width,
    );
    lines.push(String::new());
    for (name, what) in OPENS {
        lines.extend(crate::views::wrap(&format!("{name}: {what}"), width));
    }
    lines
}

/// Draw the page over `area`. It moves the first shown project so that the chosen one is seen.
pub fn render(frame: &mut Frame, theme: &Theme, area: Rect, page: &mut Page) {
    let area = area.intersection(frame.area());
    if area.width == 0 || area.height == 0 {
        return;
    }
    frame.render_widget(Clear, area);
    let footer = Rect { y: area.bottom() - 1, height: 1, ..area };
    let body = Rect { height: area.height - 1, ..area };
    let mut shortcuts = vec![("Enter", "open"), ("\u{2191}\u{2193}", "choose"), ("Tab", "mark"), ("Esc", "leave")];
    if page.here.is_some() {
        shortcuts.push(("Ctrl+O", "this folder"));
    }
    if page.projects.iter().any(|p| p.last_open) {
        shortcuts.push(("Ctrl+A", "last time"));
    }
    frame.render_widget(Paragraph::new(Line::from(cut_spans(keys(theme, &shortcuts), area.width as usize))), footer);
    if body.width < 4 || body.height < 3 {
        return;
    }
    let found = page.found();
    let count = match (found.len(), page.projects.len()) {
        (a, b) if a == b => format!(" {b} "),
        (a, b) => format!(" {a} of {b} "),
    };
    let note = match page.is_reading() {
        true => format!(" reading\u{2026}{count}"),
        false => count,
    };
    let panel = Framed::new(body, " Projects ", true).note(note);
    let inner = panel.inner();
    frame_panels(frame, theme, &[panel]);
    let width = inner.width as usize;

    let mut lines: Vec<Line<'static>> = Vec::new();
    let typed = cut_start(&one_line(&page.search), width.saturating_sub(4));
    let mut search = vec![
        Span::styled("\u{203a} ", Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
        Span::styled(typed, style(theme.text)),
        Span::styled("\u{2588}", style(theme.accent)),
    ];
    if page.search.is_empty() {
        search.push(Span::styled(" type to search", style(theme.faint)));
    }
    lines.push(Line::from(cut_spans(search, width)));
    let note = page.note.as_deref().map(|n| Line::styled(cut(&one_line(n), width), style(theme.medium)));
    lines.extend(note);
    let head = lines.len() as u16;
    frame.render_widget(Paragraph::new(lines), Rect { height: head.min(inner.height), ..inner });
    let list = Rect { y: inner.y + head.min(inner.height), height: inner.height.saturating_sub(head), ..inner };
    if list.height == 0 {
        return;
    }
    if found.is_empty() {
        let (headline, detail) = match page.projects.is_empty() {
            true if page.is_reading() => ("Reading the projects", vec![String::new()]),
            true => ("No projects yet", first_steps(column(list) as usize)),
            false => ("No project fits", vec!["Backspace removes letters.".to_string()]),
        };
        empty_state(frame, theme, list, headline, &detail, &[], 0);
        return;
    }
    let two = area.height >= TALL && width >= 40;
    let each = if two { 2 } else { 1 };
    let fits = (list.height as usize / each).max(1);
    page.chosen = page.chosen.min(found.len() - 1);
    page.top = page.top.clamp(page.chosen.saturating_sub(fits - 1), page.chosen);
    let lines: Vec<Line<'static>> = found
        .iter()
        .enumerate()
        .skip(page.top)
        .take(fits)
        .flat_map(|(at, &i)| entry(theme, page, &page.projects[i], width, two, at == page.chosen))
        .collect();
    frame.render_widget(Paragraph::new(lines), list);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projects::Running;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::path::PathBuf;

    fn odd() -> Page {
        let name = "\u{1b}[31mshop #(x); \u{202e}\u{6f22}\u{5b57}".repeat(6);
        let project = |path: &str, gone: bool| Project {
            path: PathBuf::from(path),
            name: name.clone(),
            gone,
            read: true,
            scan: Some(Scan { at: 1_700_000_000, undecided: Some(Counts { critical: 2, high: 40, medium: 1, low: 0 }), partial: true }),
            foreign: true,
            problem: None,
            changed: Some(true),
            running: vec![Running { terminal: "tmux", working: Some("scanning".into()) }],
            last_open: true,
        };
        let mut none = project("/b", false);
        none.scan = None;
        let mut page = Page::of(vec![project(&format!("/a/{name}"), false), none, project("/c", true)]);
        page.marked.insert("/b".into());
        page.note = Some(name.clone());
        page.search = String::new();
        page
    }

    #[test]
    fn the_page_is_drawn_at_every_size_without_control_characters() {
        for theme in [Theme::dark(), Theme::light(), Theme::no_color()] {
            for (width, height) in [(1, 1), (3, 3), (10, 4), (40, 8), (80, 24), (120, 40), (200, 60)] {
                for mut page in [odd(), Page::of(Vec::new())] {
                    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
                    terminal.draw(|f| render(f, &theme, f.area(), &mut page)).unwrap();
                    let buffer = terminal.backend().buffer();
                    assert!(buffer.content.iter().all(|c| !c.symbol().chars().any(|c| c.is_control() || c == '\u{202e}')));
                }
            }
        }
    }

    #[test]
    fn severity_is_said_in_words_and_the_chosen_project_stays_in_view() {
        let mut page = odd();
        let mut terminal = Terminal::new(TestBackend::new(100, 14)).unwrap();
        page.choose(2);
        terminal.draw(|f| render(f, &Theme::no_color(), f.area(), &mut page)).unwrap();
        let text: String = terminal.backend().buffer().content.iter().map(|c| c.symbol()).collect();
        assert!(text.contains("the folder is gone"), "{text}");
        page.choose(0);
        terminal.draw(|f| render(f, &Theme::no_color(), f.area(), &mut page)).unwrap();
        let text: String = terminal.backend().buffer().content.iter().map(|c| c.symbol()).collect();
        assert!(text.contains("2 critical, 40 high, 1 medium"), "{text}");
    }
}
