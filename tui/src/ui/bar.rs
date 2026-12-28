//! The line at the top: the project and what it is made of, how many findings are open by their
//! severity, and the work that runs.

use super::draw::{accent_chip, cut, spans_width, spinner};
use super::theme::Theme;
use crate::agent::finding::Severity;
use crate::app::{App, BgStatus};
use crate::findings::set_aside;
use crate::views::one_line;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// The name of the project: that of its folder, or else of what was opened.
fn project(app: &App) -> String {
    let path = app.source_root.as_deref().filter(|p| !p.is_empty()).unwrap_or(&app.atom_path);
    let name = std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned());
    one_line(&name.unwrap_or_else(|| path.to_string()))
}

/// The language in words, where the analysis names it by the frontend of atom.
pub(super) fn language(app: &App) -> String {
    let named = app.project_language.as_deref().unwrap_or(&app.summary.language);
    let words = match named.to_ascii_uppercase().as_str() {
        "PYTHONSRC" | "PYTHON" => "Python",
        "JSSRC" | "JAVASCRIPT" => "JavaScript",
        "JAVASRC" | "JAVA" | "JAR" => "Java",
        "NEWC" | "C" => "C/C++",
        "PHP" => "PHP",
        "RUBYSRC" | "RUBY" => "Ruby",
        "RUST" => "Rust",
        "GO" => "Go",
        _ => named,
    };
    one_line(words)
}

/// A number with its thousands set apart.
pub(super) fn grouped(count: i64) -> String {
    let digits = count.unsigned_abs().to_string();
    let mut out = String::from(if count < 0 { "-" } else { "" });
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// The first counts of the analysis, such as "117 files · 1,567 methods".
fn counts(app: &App) -> String {
    let rows = app.summary.rows.iter().take(2);
    rows.map(|r| format!("{} {}", grouped(r.count), one_line(&r.label).to_lowercase()))
        .collect::<Vec<_>>()
        .join(" \u{b7} ")
}

/// The open findings of each severity, as colored dots with numbers. Without colors the
/// severity is named.
fn severities(app: &App, theme: &Theme) -> Vec<Span<'static>> {
    let mut found = [0usize; 4];
    for finding in app.findings.all.iter().filter(|f| !set_aside(f)) {
        found[match finding.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low | Severity::Info => 3,
        }] += 1;
    }
    let named = [("crit", theme.critical), ("high", theme.high), ("med", theme.medium), ("low", theme.low)];
    let mut spans = Vec::new();
    for (count, (name, color)) in found.into_iter().zip(named).filter(|(n, _)| *n > 0) {
        let mark = if theme.mono { name.to_string() } else { "\u{25cf}".to_string() };
        spans.push(Span::styled(format!("  {mark} "), Style::default().fg(color)));
        spans.push(Span::styled(count.to_string(), Style::default().fg(theme.text).add_modifier(Modifier::BOLD)));
    }
    spans
}

/// The work that runs, each with what it is.
fn work(app: &App, theme: &Theme) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let turning = spinner(app.chat.spinner);
    let busy = Style::default().fg(theme.accent);
    if let Ok(tasks) = app.bg_progress.lock() {
        // What went well is no news once everything is done.
        let starting = tasks.iter().any(|t| t.status == BgStatus::Running);
        for task in tasks.iter().filter(|t| starting || t.status != BgStatus::Done) {
            let (color, icon) = match &task.status {
                BgStatus::Running => (theme.accent, turning),
                BgStatus::Done => (theme.ok, "\u{2713}"),
                BgStatus::Failed(_) => (theme.critical, "\u{2717}"),
            };
            spans.push(Span::styled(format!("  {icon} {}", task.name), Style::default().fg(color)));
        }
    }
    if app.scan_is_running() {
        spans.push(Span::styled(format!("  {turning} applying rules"), busy));
    }
    let calls = crate::shared::slots::waiting(crate::shared::slots::Kind::Model);
    if calls > 0 {
        let wait = if calls == 1 { "call waits" } else { "calls wait" };
        spans.push(Span::styled(format!("  {calls} model {wait} for a free one"), busy));
    }
    spans
}

/// Draw the bar. `collapsed` says that it stands for the summary panel, which a click opens.
pub(super) fn render(frame: &mut Frame, app: &App, theme: &Theme, area: Rect, collapsed: bool) {
    let width = area.width as usize;
    let mut right = work(app, theme);
    right.extend(severities(app, theme));
    right.push(Span::raw(" "));
    let dim = Style::default().fg(theme.dim);
    // The strip above has the chip of the program and the name of each project.
    let mut left = Vec::new();
    if !app.under_strip {
        left.push(accent_chip(theme, "chennai"));
        left.push(Span::raw(" "));
        let room = width.saturating_sub(spans_width(&right) + spans_width(&left) + 1);
        let bold = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
        left.push(Span::styled(cut(&project(app), room.clamp(8, 40)), bold));
    }
    // What does not fit is left out, the counts before the language.
    let fits = |left: &[Span], more: &str| spans_width(left) + more.chars().count() + spans_width(&right) <= width;
    // Under the strip the line begins where the text of the chip above it does.
    let apart = if app.under_strip { " " } else { "  " };
    let spoken = format!("{apart}{}", language(app));
    if spoken.trim() != "" && fits(&left, &spoken) {
        left.push(Span::styled(spoken, dim));
    }
    let counted = counts(app);
    if !counted.is_empty() {
        let marker = if collapsed { "\u{25b8} " } else { "" };
        let gap = if left.is_empty() { " " } else { "  " };
        let shown = format!("{gap}{marker}{counted}");
        if fits(&left, &shown) {
            left.push(Span::styled(shown, Style::default().fg(theme.faint)));
        }
    }
    let line = super::draw::apart(left, right, width);
    frame.render_widget(Paragraph::new(Line::from(line)), area);
}
