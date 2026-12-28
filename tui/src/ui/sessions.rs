//! The sessions of a [`Hub`] on the screen: the strip over the current one, the page of a session
//! that is not open yet, and what lies over a session when the user deals with several.

use super::theme::Theme;
use crate::hub::{Hub, Row, State};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

/// What lies over the current session and takes the keys.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Over {
    #[default]
    Nothing,
    /// Ctrl+T was pressed, and the next key says what about.
    Leader,
    /// The list of sessions, with what was typed to search it and the chosen line.
    List { search: String, chosen: usize },
    /// The path of a project that is being typed.
    Open(String),
    /// A session that works is to be closed.
    Close(crate::hub::SessionId),
    /// Leaving was asked for while other sessions work.
    Quit,
    /// The objective of an audit or a question for the agents is being typed.
    Ask { question: bool, typed: String },
    /// The workflows of now and of earlier times, with the chosen line.
    Workflows { chosen: usize },
    /// A file of a run, such as a patch or a log, and the line of the workflows to go back to.
    Read { title: String, lines: Vec<String>, top: usize, back: usize },
}

/// The most of a file that is read.
const MAX_READ: u64 = 1 << 20;

/// The lines of `files`, each under its path, with control characters made visible.
pub fn read(files: &[std::path::PathBuf]) -> Vec<String> {
    use std::io::Read;
    let mut lines = Vec::new();
    for file in files {
        let mut bytes = Vec::new();
        // A link could lead out of the folder of the run, and a pipe might never end.
        let plain = file.symlink_metadata().and_then(|m| match m.is_file() {
            true => std::fs::File::open(file),
            false => Err(std::io::Error::other("it is not a plain file")),
        });
        let opened = plain.and_then(|f| f.take(MAX_READ).read_to_end(&mut bytes));
        lines.push(format!("== {}", crate::views::one_line(&file.display().to_string())));
        match opened {
            Ok(_) => {
                let text = String::from_utf8_lossy(&bytes).replace('\t', "    ");
                lines.extend(text.lines().map(crate::agent::markdown::visible));
            }
            Err(why) => lines.push(why.to_string()),
        }
        lines.push(String::new());
    }
    lines
}

/// The projects of `recent` that no session has, at most as many as the box lists.
pub fn not_open(hub: &Hub, recent: Vec<std::path::PathBuf>) -> Vec<std::path::PathBuf> {
    let open = hub.paths();
    let open: Vec<_> = open.iter().map(|path| std::path::absolute(path).unwrap_or_else(|_| path.clone())).collect();
    recent.into_iter().filter(|path| !open.contains(path)).take(8).collect()
}

/// The sessions that the list shows for `search`, by their place in the hub.
pub fn found(hub: &Hub, search: &str) -> Vec<usize> {
    let words: Vec<String> = search.to_lowercase().split_whitespace().map(String::from).collect();
    let fits = |at: &usize| {
        let session = &hub.sessions()[*at];
        let text = format!("{} {} {}", session.name(), session.path.display(), session.row().state).to_lowercase();
        words.iter().all(|word| text.contains(word))
    };
    (0..hub.sessions().len()).filter(fits).collect()
}

/// Whether the sessions have a strip. One session without a workflow looks as it did without a hub.
pub fn has_strip(hub: &Hub) -> bool {
    hub.sessions().len() > 1 || !hub.workflows().is_empty()
}

/// The part of the screen for the strip and the part for the current session.
pub fn areas(screen: Rect, hub: &Hub) -> (Option<Rect>, Rect) {
    if !has_strip(hub) || screen.height < 2 {
        return (None, screen);
    }
    let strip = Rect { height: 1, ..screen };
    let session = Rect { y: screen.y + 1, height: screen.height - 1, ..screen };
    (Some(strip), session)
}

/// Where a session is named in the strip: the columns, and its place in the hub.
pub type Named = Vec<(std::ops::Range<u16>, usize)>;

fn mark(row: &Row) -> char {
    match (row.needs_you(), row.working.is_some()) {
        (true, _) => '!',
        (false, true) => '~',
        _ => ' ',
    }
}

fn row_style(row: &Row, current: bool, theme: &Theme) -> Style {
    match (current, row.needs_you()) {
        (true, _) => Style::default().fg(theme.accent).add_modifier(Modifier::BOLD | Modifier::REVERSED),
        (false, true) => Style::default().fg(theme.critical).add_modifier(Modifier::BOLD),
        _ => Style::default().fg(theme.text),
    }
}

/// At most `width` characters of a line without control characters.
fn cut(text: &str, width: usize) -> String {
    super::truncate(&crate::agent::markdown::visible(text).replace(['\r', '\n', '\t'], " "), width)
}

/// Every session is named. The room that is left says first what needs the user, then what works,
/// then what the others have.
fn strip_parts(rows: &[&Row], current: usize, width: usize) -> Vec<String> {
    let count = rows.len().max(1);
    let share = (width / count).saturating_sub(1).max(4);
    let heads: Vec<String> = rows
        .iter()
        .enumerate()
        .map(|(n, row)| cut(&format!("{}{} {}", n + 1, mark(row), row.name), share))
        .collect();
    let mut left = width.saturating_sub(heads.iter().map(|h| h.chars().count() + 1).sum());
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by_key(|&i| (!rows[i].needs_you(), rows[i].working.is_none(), i != current));
    let mut parts = heads;
    for (place, &i) in order.iter().enumerate() {
        // What waits or works takes what it needs, and the others share the rest.
        let urgent = rows[i].needs_you() || rows[i].working.is_some();
        let shares = if urgent { 1 } else { order.len() - place };
        let room = (left / shares).saturating_sub(2);
        if room >= 6 {
            let state = format!(": {}", cut(&rows[i].state, room));
            left = left.saturating_sub(state.chars().count());
            parts[i].push_str(&state);
        }
    }
    parts
}

/// Draw the strip and say where each session is named in it.
pub fn render_strip(frame: &mut Frame, hub: &Hub, theme: &Theme, area: Rect) -> Named {
    let rows: Vec<&Row> = hub.sessions().iter().map(|s| s.row()).collect();
    let current = hub.current_index();
    let parts = strip_parts(&rows, current, area.width as usize);
    let mut named = Named::new();
    let mut spans = Vec::new();
    let mut at = area.x;
    for (n, (row, part)) in rows.into_iter().zip(parts).enumerate() {
        let width = Span::raw(part.as_str()).width() as u16;
        named.push((at..at.saturating_add(width), n));
        at = at.saturating_add(width + 1);
        spans.push(Span::styled(part, row_style(row, n == current, theme)));
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
    named
}

/// The page of a session that has no analysis to show.
pub fn render_page(frame: &mut Frame, hub: &Hub, theme: &Theme, area: Rect) {
    let Some(session) = hub.current() else { return };
    let plain = |s: &str| Line::raw(crate::agent::markdown::visible(s));
    let strong = Style::default().fg(theme.text).add_modifier(Modifier::BOLD);
    let mut lines = vec![
        Line::styled(crate::views::one_line(&session.path.display().to_string()), strong),
        Line::raw(""),
    ];
    let accent = Style::default().fg(theme.accent);
    match &session.state {
        State::Opening => lines.push(plain("Opening. The other sessions can be used meanwhile.")),
        State::Asking(question, _) => {
            lines.extend(question.lines().map(plain));
            lines.push(Line::raw(""));
            lines.push(Line::styled("y yes   n no", accent));
        }
        State::Failed(why) => {
            lines.extend(why.lines().map(plain));
            lines.push(Line::raw(""));
            lines.push(Line::styled("Ctrl+T w closes this session.", accent));
        }
        State::Open(_) => {}
    }
    let block = Block::default().borders(Borders::ALL).border_style(Style::default().fg(theme.dim));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), area);
}

/// A box in the middle of the screen with `lines`.
fn boxed(frame: &mut Frame, theme: &Theme, title: &str, lines: Vec<Line>, width: u16) {
    let screen = frame.area();
    let width = width.min(screen.width);
    let height = (lines.len() as u16 + 2).min(screen.height);
    let area = Rect::new((screen.width - width) / 2, (screen.height - height) / 2, width, height);
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title.to_string())
        .border_style(Style::default().fg(theme.accent));
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// The keys after Ctrl+T.
const LEADER: [(&str, &str); 13] = [
    ("n p", "next, previous session"),
    ("1-9", "go to a session"),
    ("Ctrl+T", "back to the one before"),
    ("t", "list of sessions"),
    ("o", "open a project"),
    ("w", "close this session"),
    ("s", "start a scan"),
    ("a", "start an audit"),
    ("r", "patch for the chosen finding"),
    ("q", "question for several agents"),
    ("b", "make the SBOM"),
    ("j k", "workflows, stop those here"),
    ("Esc", "nothing"),
];

pub fn render_over(frame: &mut Frame, hub: &Hub, theme: &Theme, over: &Over) {
    let muted = Style::default().fg(theme.dim);
    let accent = Style::default().fg(theme.accent).add_modifier(Modifier::BOLD);
    match over {
        Over::Nothing => {}
        Over::Leader => {
            let lines = LEADER
                .iter()
                .map(|(key, what)| Line::from(vec![Span::styled(format!(" {key:<7}"), accent), Span::raw(*what)]))
                .collect();
            boxed(frame, theme, " Ctrl+T, then ", lines, 36);
        }
        Over::Open(typed) => {
            let mut lines = vec![
                Line::raw(format!("{}\u{2588}", crate::views::one_line(typed))),
                Line::styled("A folder, an atom or a binary. Enter opens it, Esc does not.", muted),
            ];
            let recent = not_open(hub, crate::hub::recent::load().recent);
            if !recent.is_empty() {
                lines.push(Line::styled("Recent projects, chosen with the arrows:", muted));
            }
            for path in &recent {
                let chosen = path.display().to_string() == *typed;
                let style = if chosen { Style::default().add_modifier(Modifier::REVERSED) } else { muted };
                lines.push(Line::styled(cut(&format!("  {}", path.display()), 70), style));
            }
            boxed(frame, theme, " Open a project ", lines, 72);
        }
        Over::List { search, chosen } => list(frame, hub, theme, search, *chosen),
        Over::Close(id) => {
            let Some(session) = hub.index_of(*id).map(|at| &hub.sessions()[at]) else { return };
            let lines = vec![
                Line::raw(format!("{}: {}", session.name(), session.row().state)),
                Line::styled("w stops it and closes the session, Esc keeps it.", accent),
            ];
            boxed(frame, theme, " Still running ", lines, 60);
        }
        Over::Ask { question, typed } => {
            let (title, hint) = match question {
                true => (" Question for several agents ", "Enter asks, Esc does not."),
                false => (" Audit ", "An objective, or nothing for a full audit; --budget N before it sets the tokens."),
            };
            let lines = vec![
                Line::raw(format!("{}\u{2588}", crate::views::one_line(typed))),
                Line::styled(hint, muted),
            ];
            boxed(frame, theme, title, lines, 90);
        }
        Over::Workflows { chosen } => workflows(frame, hub, theme, *chosen),
        Over::Read { title, lines, top, .. } => reader(frame, theme, title, lines, *top),
        Over::Quit => {
            let mut lines: Vec<Line> =
                hub.at_work().into_iter().map(|(name, what)| Line::raw(format!("{name}: {what}"))).collect();
            lines.push(Line::styled("q stops all of it and leaves, Esc stays.", accent));
            boxed(frame, theme, " Still running ", lines, 60);
        }
    }
}

fn list(frame: &mut Frame, hub: &Hub, theme: &Theme, search: &str, chosen: usize) {
    let muted = Style::default().fg(theme.dim);
    let width = frame.area().width.min(100);
    let inner = width.saturating_sub(2) as usize;
    let shown = found(hub, search);
    let mut lines = vec![Line::from(vec![
        Span::styled("Search: ", muted),
        Span::raw(format!("{}_", crate::views::one_line(search))),
    ])];
    // Two lines for each session, and as many as there is room for around the chosen one.
    let room = (frame.area().height.saturating_sub(5) / 2).max(1) as usize;
    let top = chosen.saturating_sub(room - 1);
    for (line, &at) in shown.iter().enumerate().skip(top).take(room) {
        let session = &hub.sessions()[at];
        let row = session.row();
        let text = format!("{}{} {:<22} {}", at + 1, mark(row), cut(&row.name, 22), row.state);
        let mut style = Style::default().fg(if row.needs_you() { theme.critical } else { theme.text });
        if line == chosen {
            style = style.add_modifier(Modifier::REVERSED);
        }
        lines.push(Line::styled(cut(&text, inner), style));
        lines.push(Line::styled(cut(&format!("     {}", session.path.display()), inner), muted));
    }
    if shown.is_empty() {
        lines.push(Line::styled("No session fits. Backspace removes letters.", muted));
    }
    boxed(frame, theme, " Sessions (Enter go, Delete close, Esc) ", lines, width);
}

/// What the workflows page lists: those of now, then the earlier runs of the current project.
pub enum Job {
    Now(u32),
    Past(Box<crate::hub::Past>),
}

pub fn jobs(hub: &Hub) -> Vec<Job> {
    let now = hub.workflows().iter().map(|w| Job::Now(w.number));
    now.chain(hub.past(hub.current_index()).into_iter().map(|p| Job::Past(Box::new(p)))).collect()
}

fn time(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds}s"),
        _ => format!("{}m{:02}s", seconds / 60, seconds % 60),
    }
}

fn stage_lines(record: &crate::hub::workflow::Record, inner: usize) -> Vec<String> {
    let stages = record.stages.iter().map(|stage| {
        let state = match (stage.skipped, stage.ended) {
            (true, _) => "skipped".to_string(),
            (false, false) => "running".to_string(),
            (false, true) => format!(
                "{:>7.1}s {:>8} tokens {:>3} findings",
                stage.seconds.unwrap_or_default(),
                stage.tokens.unwrap_or_default(),
                stage.findings.unwrap_or_default()
            ),
        };
        format!("       {:<20} {state}", cut(&stage.name, 20))
    });
    let problems = record.error.iter().chain(&record.questions).map(|said| format!("       {said}"));
    stages.chain(problems).map(|line| cut(&line, inner)).collect()
}

fn workflows(frame: &mut Frame, hub: &Hub, theme: &Theme, chosen: usize) {
    let muted = Style::default().fg(theme.dim);
    let screen = frame.area();
    let width = screen.width.min(110);
    let inner = width.saturating_sub(2) as usize;
    let mut lines = Vec::new();
    // Where the chosen line is, so that it is kept in sight.
    let mut at_chosen = 0;
    let row = |number: String, project: &str, about: &str, state: &str, time: String, tokens: u64, found: usize| {
        let head = format!("{number:<4}{:<16} {state:<9} {time:>7} {tokens:>8} tok {found:>3} found  ", cut(project, 16));
        cut(&format!("{head}{about}"), inner)
    };
    let mut earlier = false;
    for (n, job) in jobs(hub).iter().enumerate() {
        let (text, detail) = match job {
            Job::Now(number) => {
                let Some(w) = hub.workflows().iter().find(|w| w.number == *number) else { continue };
                let about = format!("{} {}", w.words(), w.kind.about());
                let text = row(
                    format!("#{number}"),
                    &w.project,
                    &about,
                    w.status.words(),
                    time(w.time().as_secs()),
                    w.record.weighted_tokens,
                    w.record.findings,
                );
                let mut detail = stage_lines(&w.record, inner);
                detail.push(cut(&format!("       in {}", w.folder.display()), inner));
                (text, detail)
            }
            Job::Past(past) => {
                if !std::mem::replace(&mut earlier, true) {
                    lines.push(Line::styled("Earlier runs of this project", muted));
                }
                let about = past.about();
                let what = if about.is_empty() { past.kind().to_string() } else { format!("{} {about}", past.kind()) };
                let text = row(
                    "".into(),
                    &past.when(),
                    &what,
                    past.status(),
                    time(past.seconds() as u64),
                    past.record.weighted_tokens,
                    past.record.findings,
                );
                let mut detail = stage_lines(&past.record, inner);
                detail.push(cut(&format!("       in {}", past.folder.display()), inner));
                (text, detail)
            }
        };
        if n == chosen {
            at_chosen = lines.len();
            lines.push(Line::styled(text, Style::default().fg(theme.text).add_modifier(Modifier::REVERSED)));
            lines.extend(detail.into_iter().map(|d| Line::styled(d, muted)));
        } else {
            lines.push(Line::raw(text));
        }
    }
    if lines.is_empty() {
        lines.push(Line::styled("Nothing has run yet. Ctrl+T s starts a scan, Ctrl+T a an audit.", muted));
    }
    let room = screen.height.saturating_sub(4) as usize;
    let skip = (at_chosen + 1).saturating_sub(room.saturating_sub(8).max(1));
    let lines = lines.into_iter().skip(skip).take(room.max(1)).collect();
    let title = " Workflows (Enter result, l log, x stop, r again, Delete remove, Esc) ";
    boxed(frame, theme, title, lines, width);
}

fn reader(frame: &mut Frame, theme: &Theme, title: &str, lines: &[String], top: usize) {
    let area = frame.area();
    let width = area.width.saturating_sub(2) as usize;
    let room = area.height.saturating_sub(2) as usize;
    let shown = lines.iter().skip(top).take(room).map(|line| {
        let color = match line.as_bytes().first() {
            Some(b'+') => theme.string,
            Some(b'-') => theme.critical,
            Some(b'@') => theme.accent,
            Some(b'=') => theme.text,
            _ => theme.text,
        };
        Line::styled(cut(line, width), Style::default().fg(color))
    });
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {} (arrows and Page keys scroll, Esc) ", cut(title, width.saturating_sub(40))))
        .border_style(Style::default().fg(theme.accent));
    frame.render_widget(Paragraph::new(shown.collect::<Vec<_>>()).block(block), area);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, state: &str, asks: bool) -> Row {
        Row { id: 1, name: name.into(), state: state.into(), working: None, asks, unread: false }
    }

    #[test]
    fn a_narrow_strip_names_every_session_and_keeps_the_question_that_waits() {
        let rows = [
            row("java-sec-code", "51 findings", false),
            row("govwa", "ready", false),
            row("NodeGoat", "asks a question", true),
            row("miniserve", "3 findings", false),
        ];
        let line = strip_parts(&rows.iter().collect::<Vec<_>>(), 0, 80).join(" ");
        assert!(line.chars().count() <= 80, "{line}");
        for part in ["1  java-sec", "2  govwa", "3! NodeGoat", "4  miniserve", "asks a"] {
            assert!(line.contains(part), "{part} in {line}");
        }
    }
}
