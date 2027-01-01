//! The sessions of a [`Hub`] on the screen: the strip over the current one, the page of a session
//! that is not open yet, and what lies over a session when the user deals with several.

use super::agent::wrap_line;
use super::draw::{
    Framed, accent_chip, apart, column, cut as cut_columns, cut_start, empty_state, empty_state_of, filled, fit_path,
    frame_panels, keys, popup, recede, spans_width, spinner, title_style, width_of,
};
use super::theme::Theme;
use crate::hub::workflow::{Record, Status};
use crate::hub::{Hub, Row, State};
use crate::reviews::github::Open;
use crate::startup::asking::{ATOM, is_declined};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};
use std::path::Path;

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
    /// What is to be reviewed is being typed.
    Review(AskedReview),
    /// The workflows of now and of earlier times, with the chosen line.
    Workflows { chosen: usize },
    /// A file of a run, such as a patch or a log, and the line of the workflows to go back to.
    Read { title: String, lines: Vec<String>, top: usize, back: usize },
    /// The picker of themes, which the interface draws.
    Themes,
    /// The list of all projects, which the interface draws.
    Projects,
}

/// The question what to review, with the open pull requests to choose from.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AskedReview {
    pub typed: String,
    /// Nothing while they are asked for, and else why they are not known.
    pub pulls: Option<Result<Vec<Open>, String>>,
    /// Why what was typed cannot be reviewed.
    pub why: Option<String>,
}

impl AskedReview {
    /// The place of the pull request whose number is typed.
    pub fn chosen(&self) -> Option<usize> {
        let typed = self.typed.trim();
        self.found().iter().position(|pull| pull.number.to_string() == typed.strip_prefix('#').unwrap_or(typed))
    }

    fn found(&self) -> &[Open] {
        self.pulls.as_ref().and_then(|p| p.as_ref().ok()).map_or(&[], Vec::as_slice)
    }

    /// Put the number of the next pull request into the line, or of the one before.
    pub fn step(&mut self, down: bool) {
        let found = self.found();
        let at = match (self.chosen(), down) {
            (Some(at), true) => (at + 1).min(found.len() - 1),
            (Some(at), false) => at.saturating_sub(1),
            (None, _) => 0,
        };
        if let Some(pull) = found.get(at) {
            self.typed = pull.number.to_string();
        }
    }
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

/// The most columns that a name takes in the strip, and the fewest before projects are left out.
const NAME_MOST: usize = 24;
const NAME_LEAST: usize = 6;
/// The most columns of what is said after a chip.
const STATE_MOST: usize = 28;

/// `text` without control characters, on one line and in at most `width` columns.
fn cut(text: &str, width: usize) -> String {
    cut_columns(&clean(text), width)
}

fn clean(text: &str) -> String {
    crate::agent::markdown::visible(text).replace(['\r', '\n', '\t'], " ")
}

/// `text` in exactly `width` columns, cut or filled with blanks.
fn padded(text: &str, width: usize) -> String {
    let text = cut(text, width);
    let fill = width.saturating_sub(width_of(&text));
    format!("{text}{}", " ".repeat(fill))
}

/// `text` at the right of `width` columns.
fn right(text: &str, width: usize) -> String {
    let text = cut(text, width);
    let fill = width.saturating_sub(width_of(&text));
    format!("{}{text}", " ".repeat(fill))
}

fn dim(theme: &Theme) -> Style {
    Style::default().fg(theme.dim)
}

fn faint(theme: &Theme) -> Style {
    Style::default().fg(theme.faint)
}

fn bold(theme: &Theme) -> Style {
    Style::default().fg(theme.text).add_modifier(Modifier::BOLD)
}

/// The sign for the state of a session: it asks, something ended in it, it works, something
/// failed in it, or nothing of these.
fn glyph(row: &Row, theme: &Theme, tick: usize) -> (&'static str, Style) {
    let strong = |color| Style::default().fg(color).add_modifier(Modifier::BOLD);
    if row.asks {
        ("!", strong(theme.critical))
    } else if row.working.is_some() {
        (spinner(tick), Style::default().fg(theme.accent))
    } else if row.state.starts_with("failed") {
        ("\u{2717}", strong(theme.critical))
    } else if row.unread {
        ("\u{25cf}", strong(theme.accent))
    } else {
        // Not the faintest color, which with 16 colors is that of the chip behind it.
        ("\u{25cb}", dim(theme))
    }
}

/// One project in the strip: its place in the hub, its name as it is shown, and what is said
/// after its chip.
#[derive(Debug)]
struct Chip {
    at: usize,
    name: String,
    state: Option<String>,
}

fn digits(at: usize) -> usize {
    (at + 1).to_string().len()
}

/// The columns of the mark for the projects that there is no room for.
const MORE: usize = 6;

/// The projects that `width` columns show, in their order. Every one is named while names of
/// [`NAME_LEAST`] columns fit, and else those around the current one. The room that is left says
/// first what needs the user, then what works, then what the others have. What the current one
/// has is on the screen below, so only what is urgent is said of it.
fn strip_chips(rows: &[&Row], current: usize, width: usize) -> Vec<Chip> {
    if rows.is_empty() {
        return Vec::new();
    }
    let names: Vec<String> = rows.iter().map(|row| cut(&row.name, NAME_MOST)).collect();
    // The columns of the chips of `range`, with their gaps, the marks for the others, and names
    // of at most `longest` columns.
    let taken = |range: &std::ops::Range<usize>, longest: usize| -> usize {
        let chips: usize = range.clone().map(|i| digits(i) + 5 + width_of(&names[i]).min(longest) + 1).sum();
        let marks = usize::from(range.start > 0) + usize::from(range.end < rows.len());
        (chips + marks * (MORE + 1)).saturating_sub(1)
    };
    let mut range = 0..rows.len();
    if taken(&range, NAME_LEAST) > width {
        range = current..current + 1;
        loop {
            let after = range.start..range.end + 1;
            let before = range.start.saturating_sub(1)..range.end;
            if range.end < rows.len() && taken(&after, NAME_LEAST) <= width {
                range = after;
            } else if range.start > 0 && taken(&before, NAME_LEAST) <= width {
                range = before;
            } else {
                break;
            }
        }
    }
    let longest = (NAME_LEAST..=NAME_MOST).rev().find(|&n| taken(&range, n) <= width).unwrap_or(NAME_LEAST);
    let mut chips: Vec<Chip> =
        range.clone().map(|at| Chip { at, name: cut_columns(&names[at], longest), state: None }).collect();
    let mut left = width.saturating_sub(taken(&range, longest));
    let urgent = |row: &Row| row.needs_you() || row.working.is_some();
    let mut order: Vec<usize> = (0..chips.len())
        .filter(|&i| chips[i].at != current || urgent(rows[chips[i].at]))
        .collect();
    order.sort_by_key(|&i| (!rows[chips[i].at].needs_you(), rows[chips[i].at].working.is_none()));
    for (place, &i) in order.iter().enumerate() {
        let row = rows[chips[i].at];
        // What waits or works takes what it needs, and the others share the rest.
        let shares = if urgent(row) { 1 } else { order.len() - place };
        let room = (left / shares).saturating_sub(1).min(STATE_MOST);
        if room >= 6 {
            let state = cut(&row.state, room);
            left = left.saturating_sub(1 + width_of(&state));
            chips[i].state = Some(state);
        }
    }
    // Where there is room, one more blank keeps what is said apart from the next chip.
    let last = chips.len().saturating_sub(1);
    for chip in chips.iter_mut().take(last) {
        if let Some(state) = chip.state.as_mut().filter(|_| left > 0) {
            state.push(' ');
            left -= 1;
        }
    }
    chips
}

/// The mark for the projects before or after those that are shown. It says when one of them
/// needs the user.
fn more(rows: &[&Row], hidden: std::ops::Range<usize>, before: bool, theme: &Theme) -> Span<'static> {
    let asks = rows[hidden.clone()].iter().any(|row| row.needs_you());
    let sign = if asks { "!" } else { "" };
    let text = match before {
        true => format!("\u{2039}{}{sign}", hidden.len()),
        false => format!("{}{sign}\u{203a}", hidden.len()),
    };
    let style = match asks {
        true => Style::default().fg(theme.critical).add_modifier(Modifier::BOLD),
        false => dim(theme),
    };
    Span::styled(format!("{:^MORE$}", text), style.bg(theme.raised))
}

/// Draw the strip and say where each session is named in it.
pub fn render_strip(frame: &mut Frame, hub: &Hub, theme: &Theme, area: Rect) -> Named {
    let rows: Vec<&Row> = hub.sessions().iter().map(|s| s.row()).collect();
    let current = hub.current_index();
    let tick = hub.spinner;
    let mut spans = vec![accent_chip(theme, "chennai"), Span::raw(" ")];
    let mut at = area.x + spans_width(&spans) as u16;
    let chips = strip_chips(&rows, current, (area.right().saturating_sub(at)) as usize);
    let mut named = Named::new();
    let mut put = |spans: &mut Vec<Span<'static>>, part: Vec<Span<'static>>, session: usize| {
        let width = spans_width(&part) as u16;
        let end = at.saturating_add(width).min(area.right());
        if at < end {
            named.push((at..end, session));
        }
        at = at.saturating_add(width + 1);
        spans.extend(part);
        spans.push(Span::raw(" "));
    };
    let first = chips.first().map_or(0, |c| c.at);
    if first > 0 {
        put(&mut spans, vec![more(&rows, 0..first, true, theme)], first - 1);
    }
    for chip in &chips {
        let row = rows[chip.at];
        let chosen = chip.at == current;
        let (sign, sign_style) = glyph(row, theme, tick);
        // The current project is told apart by its bar, its fill and its weight.
        let fill = match (theme.mono, chosen) {
            (true, true) => Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD),
            (true, false) => Style::default(),
            (false, true) => Style::default().bg(theme.selection).fg(theme.text).add_modifier(Modifier::BOLD),
            (false, false) => Style::default().bg(theme.raised).fg(theme.dim),
        };
        let bar = if chosen { Span::styled("\u{258c}", fill.fg(theme.accent)) } else { Span::styled(" ", fill) };
        let mut part = vec![
            bar,
            Span::styled(format!("{} ", chip.at + 1), fill),
            Span::styled(sign, fill.patch(sign_style)),
            Span::styled(format!(" {} ", chip.name), fill),
        ];
        if let Some(state) = &chip.state {
            let style = if row.asks { Style::default().fg(theme.critical) } else { faint(theme) };
            part.push(Span::styled(format!(" {state}"), style));
        }
        put(&mut spans, part, chip.at);
    }
    let after = chips.last().map_or(rows.len(), |c| c.at + 1);
    if after < rows.len() {
        put(&mut spans, vec![more(&rows, after..rows.len(), false, theme)], after);
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
    named
}

/// Dim the strip, as what lies under a box is.
pub fn push_back(frame: &mut Frame, theme: &Theme, strip: Rect) {
    let screen = frame.area();
    recede(frame, theme, Rect { height: strip.height, ..screen });
}

/// What the page of a session that is not open says.
struct Page {
    headline: String,
    detail: Vec<Line<'static>>,
    keys: &'static [(&'static str, &'static str)],
}

/// The page of a session that has no analysis to show. `scroll` is the first line of a text that
/// is longer than the page, and is kept within it.
pub fn render_page(frame: &mut Frame, hub: &Hub, theme: &Theme, area: Rect, scroll: &mut usize) {
    let Some(session) = hub.current() else { return };
    let name = cut(session.name(), 40);
    // The path of the project is at the right of the border, as far as there is room for it.
    let room = (area.width as usize).saturating_sub(width_of(&name) + 8);
    let path = fit_path(&clean(&session.path.display().to_string()), room);
    let note = Line::styled(format!(" {path} "), Style::default().fg(theme.secondary));
    let panel = Framed::new(area, Line::raw(format!(" {name} ")), false).note(note);
    let inner = panel.inner();
    frame_panels(frame, theme, &[panel]);
    let width = column(inner) as usize;
    let text = |s: &str| -> Vec<Line<'static>> {
        let lines = crate::agent::markdown::visible(s);
        lines.split('\n').flat_map(|line| wrap_line(line, width)).map(|l| Line::styled(l, dim(theme))).collect()
    };
    let page = match &session.state {
        State::Opening => Page {
            headline: format!("{} Opening {name}", spinner(hub.spinner)),
            detail: text("The other projects can be used meanwhile."),
            keys: &[("Ctrl+T", "other projects"), ("q", "leave")],
        },
        State::Asking(question, _) => Page {
            headline: format!("A question before {name} opens"),
            detail: text(question),
            keys: &[("y", "yes"), ("n", "no"), ("q", "leave")],
        },
        State::Failed(why) if is_declined(why) => Page {
            headline: format!("{name} is not analyzed"),
            detail: text(&format!("{why}\n\n{ATOM}\n\nPress r to make the atom of this project now.")),
            keys: &[("r", "make the atom"), ("Ctrl+T w", "close"), ("Ctrl+T t", "projects"), ("q", "leave")],
        },
        State::Failed(why) => Page {
            headline: format!("{name} could not be opened"),
            detail: text(why),
            keys: &[("r", "try again"), ("Ctrl+T w", "close"), ("Ctrl+T t", "projects"), ("q", "leave")],
        },
        State::Open(_) => return,
    };
    // Where the text does not fit, the keys stay at the bottom and the text scrolls above them.
    let needed = crate::views::wrap(&page.headline, width).len() + page.detail.len() + 3;
    if needed <= inner.height as usize {
        *scroll = 0;
        empty_state_of(frame, theme, inner, &page.headline, page.detail, page.keys, 0);
        return;
    }
    let above = Rect { height: inner.height.saturating_sub(2), ..inner };
    let (top, total) = empty_state_of(frame, theme, above, &page.headline, page.detail, &[], *scroll);
    *scroll = top;
    let below = Rect { y: inner.bottom().saturating_sub(1), height: 1.min(inner.height), ..inner };
    frame.render_widget(Paragraph::new(Line::from(keys(theme, page.keys)).centered()), below);
    let seen = format!(" {}-{} of {total}, \u{2191}\u{2193} scroll ", top + 1, (top + above.height as usize).min(total));
    let wide = width_of(&seen) as u16;
    if wide + 2 < area.width {
        let at = Rect::new(area.right() - 1 - wide, area.bottom() - 1, wide, 1);
        frame.render_widget(Paragraph::new(Line::styled(seen, dim(theme))), at);
    }
}

/// A box in the middle of the screen over what is dimmed: a title in its border, `lines`, and
/// the keys that it takes at its foot.
fn dialog(
    frame: &mut Frame,
    theme: &Theme,
    title: &str,
    mut lines: Vec<Line<'static>>,
    shortcuts: &[(&str, &str)],
    width: u16,
) {
    let screen = frame.area();
    let width = width.min(screen.width);
    // Keys that do not fit beside each other go to further lines.
    let mut foot: Vec<Vec<(&str, &str)>> = Vec::new();
    for &key in shortcuts {
        let fits = |line: &Vec<(&str, &str)>| {
            let mut more = line.clone();
            more.push(key);
            spans_width(&keys(theme, &more)) <= inner_width(width)
        };
        match foot.last_mut() {
            Some(line) if fits(line) => line.push(key),
            _ => foot.push(vec![key]),
        }
    }
    let below = if foot.is_empty() { 0 } else { foot.len() + 1 };
    let height = ((lines.len() + below + 2) as u16).min(screen.height);
    let area = Rect::new((screen.width - width) / 2, (screen.height - height) / 2, width, height);
    lines.truncate((height as usize).saturating_sub(below + 2));
    if !foot.is_empty() {
        lines.push(Line::default());
        lines.extend(foot.iter().map(|line| Line::from(keys(theme, line))));
    }
    recede(frame, theme, screen);
    frame.render_widget(Clear, area);
    let block = popup(theme).title(Line::styled(format!(" {title} "), title_style(theme, true)));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let padded = Rect { x: inner.x + 1.min(inner.width), width: inner.width.saturating_sub(2), ..inner };
    frame.render_widget(Paragraph::new(lines), padded);
}

/// The columns of the text in a box of `width` columns, without its border and its padding.
fn inner_width(width: u16) -> usize {
    width.saturating_sub(4) as usize
}

/// The columns that a box of at most `width` columns has for its text.
fn text_width(frame: &Frame, width: u16) -> usize {
    inner_width(width.min(frame.area().width))
}

/// The line that is typed, with the prompt of the input and a cursor. It keeps its end.
fn typed_line(theme: &Theme, typed: &str, width: usize) -> Line<'static> {
    let shown = cut_start(&clean(typed), width.saturating_sub(3));
    Line::from(vec![
        Span::styled("\u{203a} ", Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)),
        Span::styled(shown, Style::default().fg(theme.text)),
        Span::styled("\u{2588}", Style::default().fg(theme.accent)),
    ])
}

/// `text` over as many lines as it needs.
fn wrapped(text: &str, width: usize, style: Style) -> Vec<Line<'static>> {
    crate::views::wrap(text, width).into_iter().map(|l| Line::styled(l, style)).collect()
}

/// The keys after Ctrl+T.
const LEADER: [(&str, &str); 16] = [
    ("n p", "next, previous project"),
    ("1-9", "go to a project"),
    ("Ctrl+T", "back to the one before"),
    ("t", "list of projects"),
    ("o", "open a project"),
    ("w", "close this project"),
    ("s", "start a scan"),
    ("a", "start an audit"),
    ("r", "patch for the chosen finding"),
    ("c", "review of a change"),
    ("f", "fuzz targets and runs"),
    ("q", "question for several agents"),
    ("b", "make the SBOM"),
    ("j k", "workflows, stop those here"),
    ("v", "agent in a pane"),
    ("Esc", "nothing"),
];

pub fn render_over(frame: &mut Frame, hub: &Hub, theme: &Theme, over: &Over) {
    match over {
        Over::Nothing | Over::Themes | Over::Projects => {}
        Over::Leader => leader(frame, theme),
        Over::Open(typed) => open(frame, theme, typed, &not_open(hub, crate::hub::recent::load().recent)),
        Over::List { search, chosen } => list(frame, hub, theme, search, *chosen),
        Over::Close(id) => {
            let Some(session) = hub.index_of(*id).map(|at| &hub.sessions()[at]) else { return };
            let width = text_width(frame, 60);
            let mut lines = wrapped(&format!("{} has work that would be lost.", cut(session.name(), 30)), width, bold(theme));
            lines.extend(wrapped(&clean(&session.row().state), width, dim(theme)));
            dialog(frame, theme, "Still running", lines, &[("w", "stop and close"), ("Esc", "keep it")], 60);
        }
        Over::Ask { question, typed } => {
            let (title, hint) = match question {
                true => ("Question for several agents", "Enter asks, Esc does not."),
                false => ("Audit", "An objective, or nothing for a full audit; --budget N before it sets the tokens."),
            };
            let width = text_width(frame, 90);
            let mut lines = vec![typed_line(theme, typed, width), Line::default()];
            lines.extend(wrapped(hint, width, dim(theme)));
            let go = if *question { "ask" } else { "start" };
            dialog(frame, theme, title, lines, &[("Enter", go), ("Esc", "cancel")], 90);
        }
        Over::Review(asked) => ask_review(frame, theme, asked),
        Over::Workflows { chosen } => workflows(frame, hub, theme, *chosen),
        Over::Read { title, lines, top, .. } => reader(frame, theme, title, lines, *top),
        Over::Quit => {
            let width = text_width(frame, 60);
            let work = hub.at_work();
            let named = work.iter().map(|(name, _)| width_of(name)).max().unwrap_or(0).min(width / 2);
            let room = (frame.area().height as usize).saturating_sub(8).max(1);
            let mut lines: Vec<Line> = work
                .iter()
                .take(room)
                .map(|(name, what)| {
                    Line::from(vec![
                        Span::styled(padded(name, named), bold(theme)),
                        Span::styled(format!("  {}", cut(what, width.saturating_sub(named + 2))), dim(theme)),
                    ])
                })
                .collect();
            if work.len() > room {
                lines.push(Line::styled(format!("and {} more", work.len() - room), faint(theme)));
            }
            dialog(frame, theme, "Still running", lines, &[("q", "stop all of it and leave"), ("Esc", "stay")], 60);
        }
    }
}

fn leader(frame: &mut Frame, theme: &Theme) {
    let key = Style::default().bg(theme.raised).fg(theme.text).add_modifier(Modifier::BOLD);
    let named = LEADER.iter().map(|(name, _)| width_of(name)).max().unwrap_or(0);
    // Every key has to be seen, so there are two columns where one does not fit the screen.
    let columns = if frame.area().height as usize >= LEADER.len() + 2 { 1 } else { 2 };
    let each = LEADER.len().div_ceil(columns);
    let cell = named + 4 + 28;
    let lines = (0..each)
        .map(|line| {
            let mut spans = Vec::new();
            for (name, what) in LEADER.iter().skip(line).step_by(each) {
                spans.push(Span::styled(format!(" {name} "), key));
                spans.push(Span::raw(" ".repeat(named.saturating_sub(width_of(name)) + 2)));
                spans.push(Span::styled(padded(what, cell - named - 4), Style::default().fg(theme.text)));
            }
            Line::from(spans)
        })
        .collect();
    dialog(frame, theme, "Ctrl+T, then", lines, &[], (cell * columns + 4) as u16);
}

/// The box that asks what to review, with the open pull requests to choose from.
fn ask_review(frame: &mut Frame, theme: &Theme, asked: &AskedReview) {
    let width = text_width(frame, 90);
    let mut lines = vec![typed_line(theme, &asked.typed, width)];
    // On a low screen the pull requests need the rows more than the hint.
    let low = frame.area().height < 16;
    if !low || asked.why.is_some() {
        lines.push(Line::default());
    }
    match &asked.why {
        Some(why) => lines.extend(wrapped(&clean(why), width, Style::default().fg(theme.critical))),
        None if low => {}
        None => {
            let hint = "Nothing for your changes, a pull request (26 or its address), pr for that of this branch, a \
                        commit, a range such as main...feature, or repo for all of the code.";
            lines.extend(wrapped(hint, width, dim(theme)));
        }
    }
    lines.push(Line::default());
    let found = match &asked.pulls {
        None => {
            lines.push(Line::styled(cut("Asking GitHub for the open pull requests", width), faint(theme)));
            &[]
        }
        Some(Err(why)) => {
            lines.extend(wrapped(&clean(why), width, faint(theme)));
            &[]
        }
        Some(Ok(found)) if found.is_empty() => {
            lines.push(Line::styled(cut("There is no open pull request.", width), faint(theme)));
            &[]
        }
        Some(Ok(found)) => {
            lines.push(Line::styled("Open pull requests", bold(theme)));
            found.as_slice()
        }
    };
    // The border and the keys below take five rows.
    let room = (frame.area().height as usize).saturating_sub(lines.len() + 5).clamp(1, 12);
    let chosen = asked.chosen();
    let top = chosen.map_or(0, |at| (at + 1).saturating_sub(room));
    let digits = found.iter().map(|p| p.number.to_string().len()).max().unwrap_or(0);
    for (at, pull) in found.iter().enumerate().skip(top).take(room) {
        let draft = if pull.draft { ", draft" } else { "" };
        let author = cut(&format!("  {}{draft}", pull.author), width / 3);
        let title = padded(&pull.title, width.saturating_sub(digits + 3 + width_of(&author)));
        let spans = vec![
            Span::styled(format!("{:>digits$}  ", pull.number), Style::default().fg(theme.accent)),
            Span::styled(title, Style::default().fg(theme.text)),
            Span::styled(author, dim(theme)),
        ];
        lines.push(super::draw::row(theme, spans, width, chosen == Some(at), true));
    }
    let mut shortcuts = vec![("Enter", "review")];
    if !found.is_empty() {
        shortcuts.push(("\u{2191}\u{2193}", "pull requests"));
    }
    shortcuts.push(("Esc", "cancel"));
    dialog(frame, theme, "Review what?", lines, &shortcuts, 90);
}

/// The box that asks for the path of a project, with the recent ones to choose from.
fn open(frame: &mut Frame, theme: &Theme, typed: &str, recent: &[std::path::PathBuf]) {
    let width = text_width(frame, 76);
    let mut lines = vec![typed_line(theme, typed, width), Line::default()];
    lines.extend(wrapped("A folder, an atom or a binary.", width, dim(theme)));
    if !recent.is_empty() {
        lines.push(Line::default());
        lines.push(Line::styled("Recent projects", bold(theme)));
    }
    let names: Vec<String> = recent
        .iter()
        .map(|path| path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned()))
        .collect();
    let named = names.iter().map(|n| width_of(&clean(n))).max().unwrap_or(0).min(NAME_MOST);
    for (path, name) in recent.iter().zip(&names) {
        let chosen = path.display().to_string() == typed;
        let folder = path.parent().map(|p| p.display().to_string()).unwrap_or_default();
        let room = width.saturating_sub(named + 3);
        let spans = vec![
            Span::styled(padded(name, named), bold(theme)),
            Span::styled(format!("  {}", fit_path(&clean(&folder), room)), dim(theme)),
        ];
        lines.push(super::draw::row(theme, spans, width, chosen, true));
    }
    let mut shortcuts = vec![("Enter", "open")];
    if !recent.is_empty() {
        shortcuts.push(("\u{2191}\u{2193}", "recent"));
    }
    shortcuts.push(("Esc", "cancel"));
    dialog(frame, theme, "Open a project", lines, &shortcuts, 76);
}

fn list(frame: &mut Frame, hub: &Hub, theme: &Theme, search: &str, chosen: usize) {
    let width = text_width(frame, 90);
    let shown = found(hub, search);
    let mut lines = vec![typed_line(theme, search, width), Line::default()];
    if search.is_empty() {
        lines[0].spans.push(Span::styled(" type to search", faint(theme)));
    }
    // Two lines for each session, and as many as there is room for around the chosen one.
    let room = ((frame.area().height as usize).saturating_sub(6) / 2).max(1);
    let top = chosen.saturating_sub(room - 1);
    let tick = hub.spinner;
    for (line, &at) in shown.iter().enumerate().skip(top).take(room) {
        let session = &hub.sessions()[at];
        let row = session.row();
        let selected = line == chosen;
        let (sign, sign_style) = glyph(row, theme, tick);
        let name = padded(&row.name, NAME_MOST.min(width / 3));
        // The bar of the row, the number, the sign, the name and a blank after the state.
        let used = 1 + 3 + 2 + width_of(&name) + 2 + 1;
        let state_style = if row.asks { Style::default().fg(theme.critical) } else { dim(theme) };
        let spans = vec![
            Span::styled(format!("{:>2} ", at + 1), Style::default().fg(theme.accent)),
            Span::styled(format!("{sign} "), sign_style),
            Span::styled(name, bold(theme)),
            Span::styled(format!("  {}", cut(&row.state, width.saturating_sub(used))), state_style),
        ];
        lines.push(super::draw::row(theme, spans, width, selected, true));
        let path = fit_path(&clean(&session.path.display().to_string()), width.saturating_sub(7));
        let spans = vec![Span::styled(format!("     {path}"), faint(theme))];
        lines.push(super::draw::row(theme, spans, width, selected, true));
    }
    if shown.is_empty() {
        lines.extend(wrapped("No project fits. Backspace removes letters.", width, dim(theme)));
    }
    let shortcuts = [("Enter", "go"), ("Del", "close"), ("Esc", "back")];
    dialog(frame, theme, "Projects", lines, &shortcuts, 90);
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
        60..3600 => format!("{}m{:02}s", seconds / 60, seconds % 60),
        _ => format!("{}h{:02}m", seconds / 3600, seconds / 60 % 60),
    }
}

/// A count of tokens in at most six columns, and a dash for none.
fn tokens(count: u64) -> String {
    match count {
        0 => "-".into(),
        1..1_000 => count.to_string(),
        1_000..1_000_000 => format!("{:.1}k", count as f64 / 1e3),
        _ => format!("{:.1}M", count as f64 / 1e6),
    }
}

/// The sign of the state of a run, in its color.
fn status_sign(status: &str, theme: &Theme, tick: usize) -> (&'static str, Style) {
    let style = |color| Style::default().fg(color).add_modifier(Modifier::BOLD);
    match status {
        "queued" => ("\u{25cb}", faint(theme)),
        "running" | "stopping" | "running elsewhere" => (spinner(tick), style(theme.accent)),
        "done" => ("\u{2713}", style(theme.ok)),
        "partial" => ("\u{25d0}", style(theme.medium)),
        "failed" => ("\u{2717}", style(theme.critical)),
        _ => ("\u{25a0}", dim(theme)),
    }
}

/// What a line of the list and the panels beside it show of a run.
struct Run<'a> {
    number: Option<u32>,
    kind: &'a str,
    /// The project of a run of now, and when an earlier one started.
    project: String,
    status: &'a str,
    about: String,
    seconds: u64,
    record: &'a Record,
    folder: &'a Path,
    /// What it does now, while it runs.
    now: String,
}

fn run<'a>(hub: &'a Hub, job: &'a Job) -> Option<Run<'a>> {
    Some(match job {
        Job::Now(number) => {
            let w = hub.workflows().iter().find(|w| w.number == *number)?;
            Run {
                number: Some(w.number),
                kind: w.kind.name(),
                project: w.project.clone(),
                status: w.status.words(),
                about: clean(&w.kind.about()),
                seconds: w.time().as_secs(),
                record: &w.record,
                folder: &w.folder,
                now: if w.status == Status::Running { clean(w.record.now()) } else { String::new() },
            }
        }
        Job::Past(past) => Run {
            number: None,
            kind: past.kind(),
            project: past.when(),
            status: past.status(),
            about: past.about(),
            seconds: past.seconds() as u64,
            record: &past.record,
            folder: &past.folder,
            now: String::new(),
        },
    })
}

/// The widths of the columns of the list. A column of no width is left out.
struct Columns {
    number: usize,
    kind: usize,
    project: usize,
    status: usize,
    about: usize,
}

const TIME: usize = 7;
const FOUND: usize = 5;
const TOKENS: usize = 7;
/// The fewest columns in which what a run was asked is said in the list.
const ABOUT_LEAST: usize = 16;

impl Columns {
    /// The columns for a list of `width`, with a project column as wide as `longest` asks.
    fn new(width: usize, longest: usize) -> Columns {
        let (number, kind) = (3, 8);
        // The bar, the sign, the number, the kind and the three numbers, with their gaps.
        let fixed = 1 + 2 + number + 1 + kind + 1 + TIME + 1 + FOUND + 1 + TOKENS + 1;
        let status = if width >= fixed + 14 + 9 { 8 } else { 0 };
        let room = width.saturating_sub(fixed + if status > 0 { status + 1 } else { 0 });
        let project = longest.clamp(7, 18).min(room);
        let about = room.saturating_sub(project + 2);
        let about = if about >= ABOUT_LEAST { about } else { 0 };
        Columns { number, kind, project, status, about }
    }

    fn line(&self, sign: Span<'static>, cells: [&str; 8], styles: [Style; 2]) -> Vec<Span<'static>> {
        let [number, kind, project, status, time, found, spent, about] = cells;
        let [text, quiet] = styles;
        let mut spans = vec![sign, Span::raw(" ")];
        spans.push(Span::styled(format!("{} ", padded(number, self.number)), quiet));
        spans.push(Span::styled(format!("{} ", padded(kind, self.kind)), text));
        spans.push(Span::styled(format!("{} ", padded(project, self.project)), text));
        if self.status > 0 {
            spans.push(Span::styled(format!("{} ", padded(status, self.status)), quiet));
        }
        spans.push(Span::styled(format!("{} ", right(time, TIME)), quiet));
        spans.push(Span::styled(format!("{} ", right(found, FOUND)), text));
        spans.push(Span::styled(right(spent, TOKENS), quiet));
        if self.about > 0 {
            spans.push(Span::styled(format!("  {}", cut(about, self.about)), quiet));
        }
        spans
    }
}

/// The list of runs in `area`, with the chosen one kept in sight.
fn run_list(frame: &mut Frame, theme: &Theme, area: Rect, runs: &[Run], chosen: usize, tick: usize) {
    let width = area.width as usize;
    let longest = runs.iter().map(|r| width_of(&r.project)).max().unwrap_or(0);
    let columns = Columns::new(width, longest);
    let head = columns.line(
        Span::raw(" "),
        ["#", "kind", "project", "state", "time", "found", "tokens", if runs.iter().any(|r| !r.about.is_empty()) { "about" } else { "" }],
        [faint(theme), faint(theme)],
    );
    frame.render_widget(Paragraph::new(filled(head, width, Style::default(), None)), Rect { height: 1.min(area.height), ..area });
    let mut lines = Vec::new();
    let mut at_chosen = 0;
    let mut earlier = false;
    for (n, run) in runs.iter().enumerate() {
        if run.number.is_none() && !std::mem::replace(&mut earlier, true) {
            lines.push(Line::styled(cut(" Earlier runs of this project", width), bold(theme)));
        }
        let selected = n == chosen;
        if selected {
            at_chosen = lines.len();
        }
        let (sign, sign_style) = status_sign(run.status, theme, tick);
        let number = run.number.map(|n| format!("#{n}")).unwrap_or_default();
        let found = run.record.findings.to_string();
        let spans = columns.line(
            Span::styled(sign, sign_style),
            [
                &number,
                run.kind,
                &run.project,
                run.status,
                &time(run.seconds),
                &found,
                &tokens(run.record.weighted_tokens),
                &run.about,
            ],
            [Style::default().fg(theme.text), dim(theme)],
        );
        lines.push(super::draw::row(theme, spans, width, selected, true));
    }
    let room = area.height.saturating_sub(1) as usize;
    // The heading of the earlier runs stays with the first of them.
    let skip = (at_chosen + 1).saturating_sub(room);
    let shown: Vec<Line> = lines.into_iter().skip(skip).take(room).collect();
    let below = Rect { y: area.y + 1.min(area.height), height: room as u16, ..area };
    frame.render_widget(Paragraph::new(shown), below);
}

/// What is known of one run: what it was asked, what went wrong, its stages and its folder. The
/// folder keeps the last line, and what does not fit above it is left out.
fn details(theme: &Theme, run: &Run, width: usize, height: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut state = run.status.to_string();
    if !run.now.is_empty() {
        state = format!("{state}: {}", run.now);
    }
    let (_, style) = status_sign(run.status, theme, 0);
    lines.push(Line::styled(cut(&state, width), style));
    if !run.about.is_empty() {
        lines.extend(wrapped(&run.about, width, Style::default().fg(theme.text)));
    }
    let problems = run.record.error.iter().chain(&run.record.questions);
    for said in problems {
        let style = Style::default().fg(theme.critical);
        lines.extend(wrapped(&clean(said), width, style));
    }
    if !run.record.stages.is_empty() {
        let name = width.saturating_sub(TIME + TOKENS + FOUND + 4).min(24);
        lines.push(Line::default());
        lines.push(Line::styled(
            format!("{} {} {} {}", padded("stage", name), right("time", TIME), right("tokens", TOKENS), right("found", FOUND)),
            faint(theme),
        ));
        for stage in &run.record.stages {
            let cells = match (stage.skipped, stage.ended) {
                (true, _) => ["skipped".to_string(), String::new(), String::new()],
                (false, false) => ["running".to_string(), String::new(), String::new()],
                (false, true) => [
                    format!("{:.1}s", stage.seconds.unwrap_or_default()),
                    tokens(stage.tokens.unwrap_or_default()),
                    stage.findings.unwrap_or_default().to_string(),
                ],
            };
            lines.push(Line::from(vec![
                Span::styled(padded(&stage.name, name), Style::default().fg(theme.text)),
                Span::styled(
                    format!(" {} {} {}", right(&cells[0], TIME), right(&cells[1], TOKENS), right(&cells[2], FOUND)),
                    dim(theme),
                ),
            ]));
        }
    }
    let folder = fit_path(&clean(&run.folder.display().to_string()), width.saturating_sub(3));
    lines.truncate(height.saturating_sub(2));
    lines.push(Line::default());
    lines.truncate(height.saturating_sub(1));
    lines.push(Line::from(vec![
        Span::styled("in ", faint(theme)),
        Span::styled(folder, Style::default().fg(theme.secondary)),
    ]));
    lines
}

/// The most of the end of a log that is shown beside the list.
const TAIL: u64 = 1 << 13;

/// The last lines of the log of a run, at most `count`, read as [`read`] reads a file.
fn log_tail(folder: &Path, count: usize) -> Vec<String> {
    use std::io::{Read, Seek};
    let file = folder.join(crate::hub::workflow::LOG);
    if !file.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    let read = std::fs::File::open(&file).and_then(|mut file| {
        let length = file.metadata()?.len();
        file.seek(std::io::SeekFrom::Start(length.saturating_sub(TAIL)))?;
        file.take(TAIL).read_to_end(&mut bytes)
    });
    if read.is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes).replace('\t', "    ");
    let lines: Vec<&str> = text.lines().collect();
    lines.iter().skip(lines.len().saturating_sub(count)).map(|l| crate::agent::markdown::visible(l)).collect()
}

const WORKFLOW_KEYS: [(&str, &str); 7] =
    [("Enter", "result"), ("d", "compare"), ("l", "log"), ("x", "stop"), ("r", "again"), ("Del", "remove"), ("Esc", "back")];

/// The page of the runs: the list, and beside or below it the details and the log of the chosen
/// one. Neighbouring panels share a border.
fn workflows(frame: &mut Frame, hub: &Hub, theme: &Theme, chosen: usize) {
    let (_, area) = areas(frame.area(), hub);
    frame.render_widget(Clear, area);
    let [page, foot] = ratatui::layout::Layout::vertical([
        ratatui::layout::Constraint::Min(0),
        ratatui::layout::Constraint::Length(1),
    ])
    .areas(area);
    let jobs = jobs(hub);
    // Without a run there is only the way back.
    let shortcuts = if jobs.is_empty() { &WORKFLOW_KEYS[6..] } else { &WORKFLOW_KEYS[..] };
    let mut spans = vec![Span::raw(" ")];
    spans.extend(keys(theme, shortcuts));
    frame.render_widget(Paragraph::new(Line::from(spans)), foot);
    let runs: Vec<Run> = jobs.iter().filter_map(|job| run(hub, job)).collect();
    let going = runs.iter().filter(|r| r.number.is_some() && matches!(r.status, "running" | "stopping")).count();
    let mut title = vec![Span::raw(format!(" Workflows {} ", runs.len()))];
    if going > 0 {
        title.push(Span::styled(format!("\u{b7} {going} running "), dim(theme)));
    }
    let Some(picked) = runs.get(chosen.min(runs.len().saturating_sub(1))) else {
        let panel = Framed::new(page, Line::from(title), true);
        let inner = panel.inner();
        frame_panels(frame, theme, &[panel]);
        let detail = ["After Esc, Ctrl+T s starts a scan and Ctrl+T a an audit.".to_string()];
        let detail: Vec<String> = detail.iter().flat_map(|l| crate::views::wrap(l, column(inner) as usize)).collect();
        empty_state(frame, theme, inner, "Nothing has run yet", &detail, &[], 0);
        return;
    };
    // Side by side where the list keeps its columns, and else one above the other. Areas that
    // touch share their line of border. The details take the lines that they have, and the log
    // the rest.
    let beside = page.width >= 118;
    let left = match beside {
        true => (page.width * 11 / 20).clamp(68, 100),
        false => page.width,
    };
    let list = match beside {
        true => Rect { width: left, ..page },
        false => {
            let heading = u16::from(runs.iter().any(|r| r.number.is_none()));
            let wanted = runs.len() as u16 + heading + 3;
            Rect { height: wanted.clamp(5, (page.height / 2).max(5)).min(page.height), ..page }
        }
    };
    let rest = match beside {
        true => Rect { x: page.x + left - 1, width: page.width - left + 1, ..page },
        false => {
            let top = list.bottom().saturating_sub(1);
            Rect { y: top, height: page.bottom() - top, ..page }
        }
    };
    let wanted = details(theme, picked, rest.width.saturating_sub(4) as usize, usize::MAX / 2).len() as u16 + 2;
    // Where there is room for a log, it keeps at least four lines of its own.
    let top = match rest.height >= 14 {
        true => wanted.min(rest.height - 5),
        false => rest.height,
    };
    let detail = Rect { height: top, ..rest };
    let below = rest.height - top;
    let log = Rect { y: detail.bottom().saturating_sub(1), height: if below > 0 { below + 1 } else { 0 }, ..rest };
    let name = match picked.number {
        Some(number) => format!(" #{number} {} \u{b7} {} ", picked.kind, cut(&picked.project, 24)),
        None => format!(" {} \u{b7} {} ", picked.kind, picked.project),
    };
    let mut panels = vec![
        Framed::new(list, Line::from(title), true),
        Framed::new(detail, Line::raw(name), false),
    ];
    if log.height > 2 {
        panels.push(Framed::new(log, Line::raw(" Log "), false).note(Line::raw(" l opens it ")));
    }
    let inner: Vec<Rect> = panels.iter().map(Framed::inner).collect();
    frame_panels(frame, theme, &panels);
    run_list(frame, theme, inner[0], &runs, chosen, hub.spinner);
    let padded = |r: Rect| Rect { x: r.x + 1.min(r.width), width: r.width.saturating_sub(2), ..r };
    let at = padded(inner[1]);
    frame.render_widget(Paragraph::new(details(theme, picked, at.width as usize, at.height as usize)), at);
    crate::outside::places::folder(frame.buffer_mut(), at, picked.folder);
    if let Some(&inside) = inner.get(2) {
        let at = padded(inside);
        let tail = log_tail(picked.folder, at.height as usize);
        let lines: Vec<Line> = match tail.is_empty() {
            true => vec![Line::styled("The log is empty.", faint(theme))],
            false => tail.iter().map(|l| Line::styled(cut(l, at.width as usize), dim(theme))).collect(),
        };
        frame.render_widget(Paragraph::new(lines), at);
    }
}

/// A file of a run over the whole screen.
fn reader(frame: &mut Frame, theme: &Theme, title: &str, lines: &[String], top: usize) {
    let area = frame.area();
    frame.render_widget(Clear, area);
    let [page, foot] = ratatui::layout::Layout::vertical([
        ratatui::layout::Constraint::Min(0),
        ratatui::layout::Constraint::Length(1),
    ])
    .areas(area);
    let place = format!(" line {} of {} ", top.min(lines.len().saturating_sub(1)) + 1, lines.len());
    let title = cut(title, (area.width as usize).saturating_sub(width_of(&place) + 6));
    let panel = Framed::new(page, Line::raw(format!(" {title} ")), true).note(Line::raw(place));
    let inner = panel.inner();
    frame_panels(frame, theme, &[panel]);
    let width = inner.width.saturating_sub(2) as usize;
    let shown = lines.iter().skip(top).take(inner.height as usize).map(|line| {
        // The lines of a diff and the names of files are told apart without color by their
        // first characters.
        let style = match line.as_bytes().first() {
            Some(b'+') => Style::default().fg(theme.ok),
            Some(b'-') => Style::default().fg(theme.critical),
            Some(b'@') => Style::default().fg(theme.accent),
            Some(b'=') => bold(theme),
            _ => Style::default().fg(theme.text),
        };
        Line::styled(cut(line, width), style)
    });
    let at = Rect { x: inner.x + 1.min(inner.width), width: width as u16, ..inner };
    frame.render_widget(Paragraph::new(shown.collect::<Vec<_>>()), at);
    let mut spans = vec![Span::raw(" ")];
    let shortcuts = keys(theme, &[("\u{2191}\u{2193}", "scroll"), ("PgUp PgDn", "page"), ("Esc", "back")]);
    spans.extend(shortcuts);
    frame.render_widget(Paragraph::new(Line::from(apart(spans, Vec::new(), foot.width as usize))), foot);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::style::Color;

    fn row(name: &str, state: &str, asks: bool) -> Row {
        Row { id: 1, name: name.into(), state: state.into(), working: None, asks, unread: false }
    }

    /// The chips as words, and the columns that they take with the gaps between them.
    fn strip(rows: &[Row], current: usize, width: usize) -> (String, usize) {
        let chips = strip_chips(&rows.iter().collect::<Vec<_>>(), current, width);
        let mut columns = chips.len().saturating_sub(1);
        let words: Vec<String> = chips
            .iter()
            .map(|chip| {
                let state = chip.state.as_ref().map(|s| format!(" {s}")).unwrap_or_default();
                columns += digits(chip.at) + 5 + width_of(&chip.name) + width_of(&state);
                format!("{}{} {}{state}", chip.at + 1, if rows[chip.at].asks { "!" } else { " " }, chip.name)
            })
            .collect();
        (words.join(" | "), columns)
    }

    #[test]
    fn a_narrow_strip_names_every_session_and_keeps_the_question_that_waits() {
        let rows = [
            row("java-sec-code", "51 findings", false),
            row("govwa", "ready", false),
            row("NodeGoat", "asks a question", true),
            row("miniserve", "3 findings", false),
        ];
        // The chip of the program takes the first ten columns of 80.
        let (line, columns) = strip(&rows, 0, 70);
        assert!(columns <= 70, "{line}");
        for part in ["1  java-sec", "2  govwa", "3! NodeGoat", "4  miniserve", "asks a"] {
            assert!(line.contains(part), "{part} in {line}");
        }
    }

    #[test]
    fn projects_that_do_not_fit_are_counted_and_the_current_one_is_shown() {
        let rows: Vec<Row> = (1..=12).map(|n| row(&format!("project-{n}"), "ready", n == 12)).collect();
        for width in [70, 110, 190] {
            for current in 0..rows.len() {
                let chips = strip_chips(&rows.iter().collect::<Vec<_>>(), current, width);
                assert!(chips.iter().any(|c| c.at == current), "{current} at {width}");
                assert!(chips.windows(2).all(|w| w[1].at == w[0].at + 1));
                let marks = usize::from(chips[0].at > 0) + usize::from(chips.last().unwrap().at < 11);
                let (line, columns) = strip(&rows, current, width);
                assert!(columns + marks * (MORE + 1) <= width, "{columns} of {width}: {line}");
            }
        }
        let theme = Theme::dark();
        let hidden = more(&rows.iter().collect::<Vec<_>>(), 6..12, false, &theme);
        assert_eq!((hidden.content.trim(), hidden.style.fg), ("6!\u{203a}", Some(theme.critical)));
        assert_eq!(width_of(&hidden.content), MORE);
    }

    #[test]
    fn names_of_wide_characters_are_counted_by_their_columns() {
        let rows: Vec<Row> =
            (0..4).map(|_| row("\u{6f22}\u{5b57}\u{6f22}\u{5b57}\u{6f22}\u{5b57}\u{6f22}\u{5b57}", "3 findings", false)).collect();
        for width in [70, 110] {
            let (line, columns) = strip(&rows, 1, width);
            assert!(columns <= width, "{columns} of {width}: {line}");
        }
    }

    fn record() -> Record {
        let stage = |name: &str, ended, tokens| crate::hub::workflow::Stage {
            name: name.into(),
            ended,
            skipped: false,
            findings: Some(3),
            tokens: Some(tokens),
            seconds: Some(12.5),
        };
        Record {
            stages: vec![stage("plan", true, 900), stage("\u{6f22}\u{5b57}", false, 0)],
            weighted_tokens: 12_400,
            findings: 6,
            error: Some("the model did not answer and this reason is long enough to need a second line".into()),
            ..Record::default()
        }
    }

    fn runs<'a>(record: &'a Record, folder: &'a Path) -> Vec<Run<'a>> {
        let one = |number: Option<u32>, project: &str, status| Run {
            number,
            kind: "scan",
            project: project.into(),
            status,
            about: if number == Some(1) { "command injection".into() } else { String::new() },
            seconds: 62,
            record,
            folder,
            now: String::new(),
        };
        vec![
            one(Some(1), "shop", "done"),
            one(Some(12), "\u{6f22}\u{5b57}\u{5e97}", "failed"),
            one(None, "27 Dec 14:02", "partial"),
        ]
    }

    fn drawn(width: u16, height: u16, draw: impl FnOnce(&mut Frame)) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(draw).unwrap();
        terminal.backend().buffer().clone()
    }

    fn lines_of(buffer: &Buffer) -> Vec<String> {
        buffer
            .content()
            .chunks(buffer.area.width as usize)
            .map(|row| {
                let mut skip = 0;
                row.iter()
                    .filter(|cell| {
                        let shown = skip == 0;
                        skip = if shown { width_of(cell.symbol()).saturating_sub(1) } else { skip - 1 };
                        shown
                    })
                    .map(|cell| cell.symbol())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn the_columns_of_the_workflows_stay_straight_and_the_chosen_row_is_filled() {
        let (record, folder) = (record(), Path::new("/p/shop/.chen/runs/1"));
        let theme = Theme::dark();
        for width in [66_u16, 76, 118] {
            let buffer = drawn(width, 8, |f| run_list(f, &theme, f.area(), &runs(&record, folder), 1, 0));
            let lines = lines_of(&buffer);
            // The numbers end where their headings do.
            let end = |line: &str, what: &str| line.find(what).map(|at| width_of(&line[..at]) + what.len());
            for (heading, value) in [("time", "1m02s"), ("found", "6"), ("tokens", "12.4k")] {
                let column = end(&lines[0], heading).unwrap();
                for line in lines[1..].iter().filter(|l| l.contains("scan")) {
                    let cell: String = line.chars().rev().collect();
                    assert!(cell.len() >= value.len());
                    let found = column - value.len();
                    let at: String = line.chars().scan(0, |w, c| {
                        let start = *w;
                        *w += width_of(&c.to_string());
                        Some((start, c))
                    })
                    .filter(|(start, _)| *start >= found && *start < column)
                    .map(|(_, c)| c)
                    .collect();
                    assert_eq!(at, value, "{width}: {heading} in {line}");
                }
            }
            assert!(lines.iter().any(|l| l.contains("Earlier runs")));
            // What a run was asked is said where there is room beside the numbers.
            assert_eq!(lines.iter().any(|l| l.contains("command inj")), width > 100, "{lines:?}");
            assert!(lines[2].starts_with('\u{258c}'), "{}", lines[2]);
            // The second column of a wide character is not drawn.
            let filled = (0..width).filter(|&x| x == 0 || width_of(buffer[(x - 1, 2)].symbol()) < 2);
            assert!(filled.into_iter().all(|x| buffer[(x, 2)].bg == theme.selection));
        }
    }

    #[test]
    fn the_details_keep_the_folder_in_their_last_line_and_the_whole_reason() {
        let (record, folder) = (record(), Path::new("/p/shop/.chen/runs/1"));
        let lines = details(&Theme::dark(), &runs(&record, folder)[0], 40, 14);
        assert!(lines.len() <= 14);
        let text: Vec<String> = lines.iter().map(ToString::to_string).collect();
        assert_eq!(text.last().unwrap(), "in /p/shop/.chen/runs/1");
        // A short panel keeps the folder too.
        let short = details(&Theme::dark(), &runs(&record, folder)[0], 40, 4);
        assert_eq!((short.len(), short[3].to_string().as_str()), (4, "in /p/shop/.chen/runs/1"));
        assert!(text.iter().all(|l| width_of(l) <= 40), "{text:?}");
        assert!(text.join(" ").contains("to need a second line"), "{text:?}");
        assert!(text.iter().any(|l| l.starts_with("plan") && l.ends_with("12.5s     900     3")), "{text:?}");
    }

    #[test]
    fn the_log_beside_the_list_is_the_end_of_a_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join(crate::hub::workflow::LOG);
        std::fs::write(&log, format!("{}last\n\u{1b}[31mred\n", "line\n".repeat(5000))).unwrap();
        let tail = log_tail(dir.path(), 2);
        assert_eq!(tail[0], "last");
        assert!(!tail[1].contains('\u{1b}'), "{tail:?}");
        assert!(log_tail(&dir.path().join("none"), 2).is_empty());
    }

    #[test]
    fn a_box_lists_its_keys_over_more_lines_where_they_do_not_fit_and_dims_the_rest() {
        let theme = Theme::dark();
        let keys = [("Enter", "open the chosen one"), ("\u{2191}\u{2193}", "recent projects"), ("Esc", "cancel")];
        let buffer = drawn(44, 12, |f| {
            f.render_widget(Paragraph::new("behind"), f.area());
            dialog(f, &theme, "Title", vec![Line::raw("body")], &keys, 44);
        });
        let screen = lines_of(&buffer).join("\n");
        for (_, what) in keys {
            assert!(screen.contains(what), "{what} in {screen}");
        }
        assert!(screen.contains('\u{256d}'));
        assert!(buffer[(0, 0)].modifier.contains(Modifier::DIM));
    }

    #[test]
    fn the_boxes_and_the_list_of_runs_have_no_color_without_colors() {
        let theme = Theme::no_color();
        let (record, folder) = (record(), Path::new("/p/shop"));
        let recent = [std::path::PathBuf::from("/p/worker")];
        for (width, height) in [(80, 24), (120, 40), (200, 60)] {
            let buffers = [
                drawn(width, height, |f| leader(f, &theme)),
                drawn(width, height, |f| open(f, &theme, "/p/worker", &recent)),
                drawn(width, height, |f| run_list(f, &theme, f.area(), &runs(&record, folder), 0, 0)),
                drawn(width, height, |f| reader(f, &theme, "log", &["+a".into(), "-b".into()], 0)),
            ];
            for buffer in buffers {
                assert!(buffer.content().iter().all(|c| (c.fg, c.bg) == (Color::Reset, Color::Reset)));
            }
        }
    }

    #[test]
    fn every_key_after_ctrl_t_is_shown_on_a_short_screen() {
        for (width, height) in [(80, 14), (80, 24), (200, 60)] {
            let screen = lines_of(&drawn(width, height, |f| leader(f, &Theme::dark()))).join("\n");
            for (key, _) in LEADER {
                assert!(screen.contains(&format!(" {key} ")), "{key} at {width}x{height}: {screen}");
            }
        }
    }
}
