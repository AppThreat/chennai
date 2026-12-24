//! What each key does. One table is behind the key handler, the key overview and the actions of
//! the palette, so that they cannot say different things.

use crate::app::{App, FlowPane, Panel, Screen};
use crate::findings::Pane;
use crate::palette::Palette;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use std::path::Path;

/// The rows that a page key moves by.
const PAGE: usize = 10;

/// Where a key has its meaning. Several can hold at once, and the first with the key decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    Anywhere,
    Findings,
    /// The path or the code of the findings view.
    InsideFinding,
    /// Over the message of something that failed.
    Failure,
    /// The list of data flows.
    Flows,
    /// The steps of the chosen flow.
    FlowSteps,
    /// While the reason for dismissing a finding is typed.
    Reason,
    Panels,
    Table,
    Filter,
    Detail,
    InsideDetail,
    Agent,
    Repl,
    EmptyRepl,
    Completion,
    Palette,
    Help,
}

impl Context {
    /// In the order of the key overview.
    pub const ALL: [Context; 18] = [
        Context::Anywhere,
        Context::Panels,
        Context::Findings,
        Context::InsideFinding,
        Context::Reason,
        Context::Failure,
        Context::Flows,
        Context::FlowSteps,
        Context::Table,
        Context::Filter,
        Context::Detail,
        Context::InsideDetail,
        Context::Agent,
        Context::Repl,
        Context::EmptyRepl,
        Context::Completion,
        Context::Palette,
        Context::Help,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Context::Anywhere => "Anywhere",
            Context::Panels => "In the panels, outside the REPL",
            Context::Findings => "Findings",
            Context::InsideFinding => "Findings, below the list",
            Context::Flows => "Data flows",
            Context::FlowSteps => "Data flows, in the steps of a flow",
            Context::Failure => "Over the message of something that failed",
            Context::Reason => "While the reason for dismissing a finding is typed",
            Context::Table => "Tables",
            Context::Filter => "While a table filter is typed",
            Context::Detail => "Next to an open detail pane",
            Context::InsideDetail => "In the detail pane",
            Context::Agent => "Answer of the agent",
            Context::Repl => "REPL",
            Context::EmptyRepl => "REPL, while nothing is typed",
            Context::Completion => "While completions are shown",
            Context::Palette => "Palette",
            Context::Help => "This overview",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Palette,
    Save,
    Help,
    Quit,
    Leave,
    Cancel,
    NextPanel,
    PreviousPanel,
    HistoryBack,
    HistoryForward,
    Up,
    Down,
    PageUp,
    PageDown,
    Top,
    Bottom,
    Enter,
    Findings,
    NextView,
    PreviousView,
    DataFlows,
    Reachable,
    SubFlows,
    Mitigated,
    Into,
    Back,
    NextStep,
    PreviousStep,
    Explain,
    Accept,
    Dismiss,
    Postpone,
    Reopen,
    Filter,
    Sort,
    Erase,
    Thinking,
    ClearAnswer,
    Complete,
    EraseNext,
    CursorLeft,
    CursorRight,
    LineStart,
    LineEnd,
}

/// A key, and whether Ctrl is held with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key(pub KeyCode, pub bool);

const fn on(c: char) -> Key {
    Key(KeyCode::Char(c), false)
}

const fn ctrl(c: char) -> Key {
    Key(KeyCode::Char(c), true)
}

const UP: Key = Key(KeyCode::Up, false);
const DOWN: Key = Key(KeyCode::Down, false);
const LEFT: Key = Key(KeyCode::Left, false);
const RIGHT: Key = Key(KeyCode::Right, false);
const PAGE_UP: Key = Key(KeyCode::PageUp, false);
const PAGE_DOWN: Key = Key(KeyCode::PageDown, false);
const HOME: Key = Key(KeyCode::Home, false);
const END: Key = Key(KeyCode::End, false);
const ENTER: Key = Key(KeyCode::Enter, false);
const ESC: Key = Key(KeyCode::Esc, false);
const TAB: Key = Key(KeyCode::Tab, false);
const BACK_TAB: Key = Key(KeyCode::BackTab, false);
const BACKSPACE: Key = Key(KeyCode::Backspace, false);
const DELETE: Key = Key(KeyCode::Delete, false);
/// Some terminals send this for Ctrl+Space.
const NULL: Key = Key(KeyCode::Null, false);

impl Key {
    fn is(self, event: &KeyEvent) -> bool {
        self.0 == event.code && (!self.1 || event.modifiers.contains(KeyModifiers::CONTROL))
    }

    /// How the key is written in the overview.
    pub fn name(self) -> String {
        let name = match self.0 {
            KeyCode::Char(' ') => "Space".into(),
            KeyCode::Char(c) if self.1 => c.to_uppercase().to_string(),
            KeyCode::Char(c) => c.to_string(),
            KeyCode::Up => "↑".into(),
            KeyCode::Down => "↓".into(),
            KeyCode::Left => "←".into(),
            KeyCode::Right => "→".into(),
            KeyCode::PageUp => "PgUp".into(),
            KeyCode::PageDown => "PgDn".into(),
            KeyCode::BackTab => "Shift+Tab".into(),
            other => format!("{other:?}"),
        };
        if self.1 { format!("Ctrl+{name}") } else { name }
    }
}

pub struct Binding {
    pub context: Context,
    pub keys: &'static [Key],
    pub action: Action,
    /// What it does, in plain words.
    pub what: &'static str,
    /// Whether the palette offers it. Moving and typing are left out there.
    pub in_palette: bool,
}

impl Binding {
    /// The keys as the overview shows them. Capital letters that do the same are left out.
    pub fn shown(&self) -> String {
        match self.action {
            Action::Sort => return "1 to 9".into(),
            // The keys with Alt work also where text is typed.
            Action::HistoryBack => return "[ Alt+←".into(),
            Action::HistoryForward => return "] Alt+→".into(),
            _ => {}
        }
        let same = |key: &Key| match key {
            Key(KeyCode::Null, _) | Key(KeyCode::Char('@'), true) => true,
            Key(KeyCode::Char(c), false) if c.is_uppercase() => self.keys.contains(&on(c.to_ascii_lowercase())),
            _ => false,
        };
        self.keys.iter().filter(|k| !same(k)).map(|k| k.name()).collect::<Vec<_>>().join(" ")
    }
}

const fn bind(context: Context, keys: &'static [Key], action: Action, what: &'static str) -> Binding {
    Binding { context, keys, action, what, in_palette: false }
}

/// A binding that the palette offers too.
const fn offer(context: Context, keys: &'static [Key], action: Action, what: &'static str) -> Binding {
    Binding { context, keys, action, what, in_palette: true }
}

pub const BINDINGS: &[Binding] = &[
    bind(Context::Anywhere, &[ctrl('p')], Action::Palette, "Search all views, commands and tools"),
    offer(Context::Anywhere, &[ctrl('s')], Action::Save, "Save what is shown as a Markdown report"),
    // Panels
    offer(Context::Panels, &[on('?')], Action::Help, "Show this overview of the keys"),
    offer(Context::Panels, &[on('f'), on('F')], Action::Findings, "Show the findings of the rules"),
    offer(Context::Panels, &[on('v')], Action::NextView, "Go to the next view: summary, data flows, calls, endpoints, packages and so on"),
    offer(Context::Panels, &[on('V')], Action::PreviousView, "Go to the previous view"),
    bind(Context::Panels, &[on('d'), on('D')], Action::DataFlows, "Show the data flows"),
    offer(Context::Panels, &[on('r'), on('R')], Action::Reachable, "Show the data flows that have to do with a package"),
    offer(Context::Panels, &[on('s')], Action::SubFlows, "Show or hide flows that are part of a longer one"),
    offer(Context::Panels, &[on('m')], Action::Mitigated, "Show or hide flows with a check on the way"),
    bind(Context::Panels, &[TAB], Action::NextPanel, "Go to the next panel"),
    bind(Context::Panels, &[BACK_TAB], Action::PreviousPanel, "Go to the previous panel"),
    bind(Context::Panels, &[UP, on('k')], Action::Up, "Move up"),
    bind(Context::Panels, &[DOWN, on('j')], Action::Down, "Move down"),
    bind(Context::Panels, &[PAGE_UP, on('b')], Action::PageUp, "Move up by a page"),
    bind(Context::Panels, &[PAGE_DOWN, on(' ')], Action::PageDown, "Move down by a page"),
    bind(Context::Panels, &[HOME, on('g')], Action::Top, "Go to the first row"),
    bind(Context::Panels, &[END, on('G')], Action::Bottom, "Go to the last row"),
    bind(Context::Panels, &[ENTER], Action::Enter, "Open the row, or run it when it is a question"),
    offer(Context::Panels, &[on('c'), on('C')], Action::Cancel, "Stop a request that is still running"),
    offer(Context::Panels, &[on('q'), on('Q')], Action::Quit, "Leave chennai"),
    bind(Context::Panels, &[ESC], Action::Leave, "Stop what is running, or leave chennai when nothing is"),
    // Findings
    bind(Context::Findings, &[ENTER, RIGHT, on('l')], Action::Into, "Go into the path of the finding, then into the code"),
    bind(Context::Findings, &[on('n')], Action::NextStep, "Show the code of the next step of the path"),
    bind(Context::Findings, &[on('p')], Action::PreviousStep, "Show the code of the previous step of the path"),
    offer(Context::Findings, &[on('e')], Action::Explain, "Tell the finding in words, with the usual fix, or go back to the path"),
    offer(Context::Findings, &[on('a')], Action::Accept, "Accept the finding: it is real and stays in the list"),
    offer(Context::Findings, &[on('x')], Action::Dismiss, "Dismiss the finding, for a reason that is asked for"),
    offer(Context::Findings, &[on('z')], Action::Postpone, "Postpone the finding for 30 days"),
    offer(Context::Findings, &[on('u')], Action::Reopen, "Take the decision about the finding back"),
    bind(Context::Reason, &[ENTER], Action::Enter, "Dismiss the finding for this reason"),
    bind(Context::Reason, &[ESC], Action::Leave, "Do not dismiss the finding"),
    bind(Context::Reason, &[BACKSPACE], Action::Erase, "Delete the last character"),
    bind(Context::InsideFinding, &[LEFT, on('h'), ESC], Action::Back, "Go back towards the list of findings"),
    // Failures
    bind(Context::Failure, &[UP, on('k')], Action::Up, "Scroll up"),
    bind(Context::Failure, &[DOWN, on('j')], Action::Down, "Scroll down"),
    bind(Context::Failure, &[PAGE_UP, on('b')], Action::PageUp, "Scroll up by a page"),
    bind(Context::Failure, &[PAGE_DOWN, on(' ')], Action::PageDown, "Scroll down by a page"),
    bind(Context::Failure, &[ESC], Action::Leave, "Close the message"),
    // The views that were shown
    offer(Context::Panels, &[on('[')], Action::HistoryBack, "Go back to the view before, as it was left"),
    offer(Context::Panels, &[on(']')], Action::HistoryForward, "Go forward again"),
    // Data flows
    bind(Context::Flows, &[ENTER, RIGHT, on('l')], Action::Into, "Go into the steps of the flow"),
    bind(Context::FlowSteps, &[UP, on('k')], Action::Up, "Choose the step before"),
    bind(Context::FlowSteps, &[DOWN, on('j')], Action::Down, "Choose the next step"),
    bind(Context::FlowSteps, &[PAGE_UP, on('b')], Action::PageUp, "Move up by a page"),
    bind(Context::FlowSteps, &[PAGE_DOWN, on(' ')], Action::PageDown, "Move down by a page"),
    bind(Context::FlowSteps, &[HOME, on('g')], Action::Top, "Go to the first step"),
    bind(Context::FlowSteps, &[END, on('G')], Action::Bottom, "Go to the last step"),
    bind(Context::FlowSteps, &[ENTER], Action::Enter, "Open or close the steps of one line"),
    bind(Context::FlowSteps, &[LEFT, on('h'), ESC], Action::Back, "Go back to the list of flows"),
    // Tables
    bind(Context::Table, &[on('/')], Action::Filter, "Filter the rows by a text"),
    bind(
        Context::Table,
        &[on('1'), on('2'), on('3'), on('4'), on('5'), on('6'), on('7'), on('8'), on('9')],
        Action::Sort,
        "Sort by that column, and once more to turn the order round",
    ),
    bind(Context::Filter, &[ENTER], Action::Enter, "Keep the filter and go back to the rows"),
    bind(Context::Filter, &[ESC], Action::Leave, "Remove the filter"),
    bind(Context::Filter, &[BACKSPACE], Action::Erase, "Delete the last character"),
    // Details
    bind(Context::Detail, &[RIGHT, on('l')], Action::Into, "Go into the detail pane"),
    bind(Context::Detail, &[ESC], Action::Leave, "Close the detail pane"),
    bind(Context::InsideDetail, &[UP, on('k')], Action::Up, "Scroll up"),
    bind(Context::InsideDetail, &[DOWN, on('j')], Action::Down, "Scroll down"),
    bind(Context::InsideDetail, &[LEFT, on('h')], Action::Back, "Go back to the table"),
    bind(Context::InsideDetail, &[ESC], Action::Leave, "Close the detail pane"),
    bind(Context::InsideDetail, &[TAB], Action::NextPanel, "Go to the next panel"),
    bind(Context::InsideDetail, &[BACK_TAB], Action::PreviousPanel, "Go to the previous panel"),
    bind(Context::InsideDetail, &[on('?')], Action::Help, "Show this overview of the keys"),
    // Agent
    bind(Context::Agent, &[on('c'), on('C')], Action::Cancel, "Stop the agent"),
    bind(Context::Agent, &[on('t'), on('T')], Action::Thinking, "Show the thinking in full or shortened"),
    bind(Context::Agent, &[on('e'), on('E')], Action::ClearAnswer, "Remove the answer and show what was there before"),
    bind(Context::Agent, &[UP, on('k')], Action::Up, "Scroll up"),
    bind(Context::Agent, &[DOWN, on('j')], Action::Down, "Scroll down"),
    bind(Context::Agent, &[PAGE_UP, on('b')], Action::PageUp, "Scroll up by a page"),
    bind(Context::Agent, &[PAGE_DOWN, on(' ')], Action::PageDown, "Scroll down by a page"),
    bind(Context::Agent, &[HOME, on('g')], Action::Top, "Go to the beginning"),
    bind(Context::Agent, &[END, on('G')], Action::Bottom, "Go to the end and follow new text"),
    bind(Context::Agent, &[ESC], Action::Leave, "Stop the agent, or remove its answer when it is done"),
    // REPL
    bind(Context::Repl, &[ENTER], Action::Enter, "Run the command, or ask the question"),
    bind(Context::Repl, &[ctrl(' '), ctrl('@'), NULL], Action::Complete, "Complete what is typed"),
    bind(Context::Repl, &[UP], Action::Up, "Get the previous command back"),
    bind(Context::Repl, &[DOWN], Action::Down, "Get the next command back"),
    bind(Context::Repl, &[LEFT], Action::CursorLeft, "Move the cursor left"),
    bind(Context::Repl, &[RIGHT], Action::CursorRight, "Move the cursor right"),
    bind(Context::Repl, &[HOME], Action::LineStart, "Move the cursor to the beginning"),
    bind(Context::Repl, &[END], Action::LineEnd, "Move the cursor to the end"),
    bind(Context::Repl, &[BACKSPACE], Action::Erase, "Delete the character before the cursor"),
    bind(Context::Repl, &[DELETE], Action::EraseNext, "Delete the character after the cursor"),
    bind(Context::Repl, &[TAB], Action::NextPanel, "Go to the next panel"),
    bind(Context::Repl, &[BACK_TAB], Action::PreviousPanel, "Go to the previous panel"),
    bind(Context::Repl, &[ESC], Action::Quit, "Leave chennai"),
    bind(Context::EmptyRepl, &[on('?')], Action::Help, "Show this overview of the keys. After other text it is a question mark"),
    bind(Context::Completion, &[UP], Action::Up, "Choose the previous one"),
    bind(Context::Completion, &[DOWN], Action::Down, "Choose the next one"),
    bind(Context::Completion, &[TAB, ENTER], Action::Enter, "Take the chosen one"),
    bind(Context::Completion, &[ESC], Action::Leave, "Close the list"),
    // Overlays
    bind(Context::Palette, &[UP], Action::Up, "Choose the previous entry"),
    bind(Context::Palette, &[DOWN], Action::Down, "Choose the next entry"),
    bind(Context::Palette, &[PAGE_UP], Action::PageUp, "Move up by a page"),
    bind(Context::Palette, &[PAGE_DOWN], Action::PageDown, "Move down by a page"),
    bind(Context::Palette, &[ENTER], Action::Enter, "Run the entry"),
    bind(Context::Palette, &[BACKSPACE], Action::Erase, "Delete the last character"),
    bind(Context::Palette, &[ESC, ctrl('p')], Action::Leave, "Close the palette"),
    bind(Context::Help, &[UP, on('k')], Action::Up, "Scroll up"),
    bind(Context::Help, &[DOWN, on('j')], Action::Down, "Scroll down"),
    bind(Context::Help, &[PAGE_UP, on('b')], Action::PageUp, "Scroll up by a page"),
    bind(Context::Help, &[PAGE_DOWN, on(' ')], Action::PageDown, "Scroll down by a page"),
    bind(Context::Help, &[HOME, on('g')], Action::Top, "Go to the beginning"),
    bind(Context::Help, &[END, on('G')], Action::Bottom, "Go to the end"),
    bind(Context::Help, &[ESC, on('?'), on('q'), ENTER], Action::Leave, "Close the overview"),
];

/// The contexts that hold now, the narrowest first.
pub fn contexts(app: &App) -> Vec<Context> {
    if app.help.is_some() {
        return vec![Context::Help];
    }
    if app.palette.is_some() {
        return vec![Context::Palette];
    }
    let mut now = vec![Context::Anywhere];
    if app.focus == Panel::Repl {
        if app.repl.is_completing() {
            now.push(Context::Completion);
        }
        if app.repl.text().is_empty() {
            now.push(Context::EmptyRepl);
        }
        now.push(Context::Repl);
        return now;
    }
    if app.focus == Panel::Output {
        match app.screen() {
            Screen::Failure => now.push(Context::Failure),
            Screen::Findings => {
                if app.findings.asking.is_some() {
                    now.push(Context::Reason);
                    return now;
                }
                if app.findings.pane != Pane::List {
                    now.push(Context::InsideFinding);
                }
                now.push(Context::Findings);
            }
            Screen::Agent => now.push(Context::Agent),
            Screen::Flows => now.push(match app.flow_pane {
                FlowPane::List => Context::Flows,
                FlowPane::Steps => Context::FlowSteps,
            }),
            Screen::Table => {
                if app.table_filter_edit {
                    now.push(Context::Filter);
                    return now;
                }
                now.push(Context::Table);
                if app.detail.is_some() {
                    if app.detail_focused {
                        now.push(Context::InsideDetail);
                        return now;
                    }
                    now.push(Context::Detail);
                }
            }
            Screen::Start => {}
        }
    }
    now.push(Context::Panels);
    now
}

/// Where the keys go now and the three keys that are used most there, with what they do in a
/// word, for the status line.
pub fn hints(app: &App) -> (&'static str, Vec<(String, &'static str)>) {
    use Action::*;
    let context = contexts(app).into_iter().rev().find(|c| !matches!(c, Context::Panels | Context::Anywhere));
    let context = match (context, app.focus) {
        // The empty REPL is the REPL too.
        (Some(Context::EmptyRepl), _) => Context::Repl,
        (Some(context), _) => context,
        (None, _) => Context::Panels,
    };
    let (place, keys): (&str, [(Context, Action, &str); 3]) = match context {
        Context::Panels | Context::Anywhere => {
            let place = if app.focus == Panel::Summary { "Summary" } else { "Output" };
            let what = [(Enter, "open"), (NextPanel, "next panel"), (NextView, "next view")];
            (place, what.map(|(a, w)| (Context::Panels, a, w)))
        }
        Context::Findings => (
            "Findings",
            [(context, Into, "path"), (context, Explain, "explain"), (context, Dismiss, "dismiss")],
        ),
        Context::InsideFinding => (
            "Finding",
            [(context, Back, "back"), (Context::Findings, NextStep, "next step"), (Context::Findings, Explain, "explain")],
        ),
        Context::Reason => ("Reason", [(context, Enter, "dismiss"), (context, Leave, "cancel"), (context, Erase, "delete")]),
        Context::Failure => ("Message", [(context, Down, "scroll"), (context, Leave, "close"), (Context::Panels, NextPanel, "next panel")]),
        Context::Flows => (
            "Flows",
            [(context, Into, "steps"), (Context::Panels, SubFlows, "sub-flows"), (Context::Panels, HistoryBack, "back")],
        ),
        Context::FlowSteps => ("Steps", [(context, Down, "next"), (context, Enter, "open line"), (context, Back, "flows")]),
        Context::Table => ("Table", [(Context::Panels, Enter, "details"), (context, Filter, "filter"), (context, Sort, "sort")]),
        Context::Filter => ("Filter", [(context, Enter, "keep"), (context, Leave, "remove"), (context, Erase, "delete")]),
        Context::Detail => ("Table", [(context, Into, "details"), (context, Leave, "close"), (Context::Table, Filter, "filter")]),
        Context::InsideDetail => ("Details", [(context, Down, "scroll"), (context, Back, "table"), (context, Leave, "close")]),
        Context::Agent => ("Answer", [(context, Down, "scroll"), (context, Thinking, "thinking"), (context, Leave, "stop or close")]),
        Context::Repl | Context::EmptyRepl => {
            ("REPL", [(Context::Repl, Enter, "run"), (Context::Repl, Complete, "complete"), (Context::Repl, NextPanel, "next panel")])
        }
        Context::Completion => ("Completions", [(context, Enter, "take"), (context, Down, "next"), (context, Leave, "close")]),
        Context::Palette => ("Palette", [(context, Enter, "run"), (context, Down, "next"), (context, Leave, "close")]),
        Context::Help => ("Keys", [(context, Down, "scroll"), (context, PageDown, "page"), (context, Leave, "close")]),
    };
    let keys = keys
        .into_iter()
        .filter_map(|(context, action, what)| {
            let binding = BINDINGS.iter().find(|b| b.context == context && b.action == action)?;
            let key = match action {
                Sort => binding.shown(),
                HistoryBack => "[".into(),
                _ => binding.keys.first()?.name(),
            };
            Some((key, what))
        })
        .collect();
    (place, keys)
}

/// What a key means now.
fn find(app: &App, key: &KeyEvent) -> Option<(Context, Action)> {
    // Alt with an arrow goes through the views wherever the keys go, except over an overlay.
    if key.modifiers.contains(KeyModifiers::ALT) && app.help.is_none() && app.palette.is_none() {
        let through = match key.code {
            KeyCode::Left => Some(Action::HistoryBack),
            KeyCode::Right => Some(Action::HistoryForward),
            _ => None,
        };
        if let Some(action) = through {
            return Some((Context::Anywhere, action));
        }
    }
    contexts(app).into_iter().find_map(|context| {
        let mut known = BINDINGS.iter().filter(|b| b.context == context);
        known.find(|b| b.keys.iter().any(|k| k.is(key))).map(|b| (context, b.action))
    })
}

pub fn handle_key(app: &mut App, key: KeyEvent, reports_dir: &Path) {
    app.touched = true;
    app.record_place();
    if let Some((context, action)) = find(app, &key) {
        apply(app, context, action, key.code, reports_dir);
        app.follow_flow();
        app.record_place();
        return;
    }
    // What is no command is text where text can be typed.
    let KeyCode::Char(c) = key.code else { return };
    match contexts(app).last() {
        Some(Context::Palette) => {
            if let Some(palette) = &mut app.palette {
                palette.type_char(c);
            }
        }
        Some(Context::Filter) => app.table_filter_input(c),
        Some(Context::Reason) => app.type_reason(c),
        Some(Context::Repl) => {
            app.repl.close_completion();
            app.repl.insert(c);
        }
        _ => {}
    }
}

/// Do what a key stands for, or what was chosen in the palette.
pub fn apply(app: &mut App, context: Context, action: Action, code: KeyCode, reports_dir: &Path) {
    // Every other key in the REPL closes the completions, as text does.
    if context == Context::Repl && action != Action::Complete {
        app.repl.close_completion();
    }
    if context != Context::Reason {
        app.findings.asking = None;
    }
    match (context, action) {
        (_, Action::Palette) => app.palette = Some(Palette::new(app)),
        (_, Action::Save) => app.save_report(reports_dir),
        (_, Action::Help) => app.help = Some(0),
        (_, Action::Quit) => app.should_quit = true,
        (_, Action::NextPanel) => app.focus = app.focus.next(app.non_atom),
        (_, Action::PreviousPanel) => app.focus = app.focus.prev(app.non_atom),
        (_, Action::Findings) => {
            app.failure = None;
            app.show_findings();
        }
        (_, Action::HistoryBack) => app.go_through_history(true),
        (_, Action::HistoryForward) => app.go_through_history(false),

        (Context::Flows, Action::Into) => app.focus_flow_pane(FlowPane::Steps),
        (Context::FlowSteps, Action::Back) => app.focus_flow_pane(FlowPane::List),
        (Context::FlowSteps, Action::Enter) => app.toggle_step_group(),
        (Context::FlowSteps, Action::Up) => app.move_flow_row(-1),
        (Context::FlowSteps, Action::Down) => app.move_flow_row(1),
        (Context::FlowSteps, Action::PageUp) => app.move_flow_row(-(PAGE as isize)),
        (Context::FlowSteps, Action::PageDown) => app.move_flow_row(PAGE as isize),
        (Context::FlowSteps, Action::Top) => app.move_flow_row(isize::MIN),
        (Context::FlowSteps, Action::Bottom) => app.move_flow_row(isize::MAX),
        (Context::Failure, Action::Up) => app.scroll_failure(-1),
        (Context::Failure, Action::Down) => app.scroll_failure(1),
        (Context::Failure, Action::PageUp) => app.scroll_failure(-(PAGE as isize)),
        (Context::Failure, Action::PageDown) => app.scroll_failure(PAGE as isize),
        (Context::Failure, Action::Leave) => app.failure = None,
        (_, Action::NextView) => app.cycle_view(true),
        (_, Action::PreviousView) => app.cycle_view(false),
        (_, Action::DataFlows) => app.run_dataflows(),
        (_, Action::Reachable) => app.run_reachables(),
        (_, Action::SubFlows) => app.toggle_subflows(),
        (_, Action::Mitigated) => app.toggle_mitigated(),

        (Context::Help, _) => app.scroll_help(action),
        (Context::Palette, Action::Enter) => {
            if let Some(entry) = app.palette.take().and_then(Palette::chosen) {
                entry.run(app, reports_dir);
            }
        }
        (Context::Palette, Action::Leave) => app.palette = None,
        (Context::Palette, _) => {
            if let Some(palette) = &mut app.palette {
                palette.act(action, PAGE);
            }
        }

        (Context::Completion, Action::Up) => app.repl.completion_up(),
        (Context::Completion, Action::Down) => app.repl.completion_down(),
        (Context::Completion, Action::Enter) => app.repl.accept_completion(),
        (Context::Completion, _) => app.repl.close_completion(),
        (Context::Repl, Action::Enter) => app.on_enter(),
        (Context::Repl, Action::Complete) => app.request_completions(),
        (Context::Repl, Action::Up) => app.repl.recall_prev(),
        (Context::Repl, Action::Down) => app.repl.recall_next(),
        (_, Action::Complete) => {}
        (_, Action::CursorLeft) => app.repl.left(),
        (_, Action::CursorRight) => app.repl.right(),
        (_, Action::LineStart) => app.repl.home(),
        (_, Action::LineEnd) => app.repl.end(),
        (_, Action::EraseNext) => app.repl.delete(),
        (Context::Repl, Action::Erase) => app.repl.backspace(),

        (Context::Reason, Action::Enter) => app.dismiss_finding(),
        (Context::Reason, Action::Erase) => {
            if let Some(reason) = &mut app.findings.asking {
                reason.pop();
            }
        }
        (Context::Reason, _) => app.findings.asking = None,
        (_, Action::Explain) => app.explain_finding(),
        (_, Action::Accept) => app.accept_finding(),
        (_, Action::Dismiss) => app.ask_reason(),
        (_, Action::Postpone) => app.postpone_finding(),
        (_, Action::Reopen) => app.reopen_finding(),
        (Context::Filter, Action::Enter) => app.end_table_filter(),
        (Context::Filter, Action::Leave) => app.clear_table_filter(),
        (_, Action::Erase) => app.table_filter_backspace(),
        (_, Action::Filter) => app.start_table_filter(),
        (_, Action::Sort) => {
            if let KeyCode::Char(digit @ '1'..='9') = code {
                let column = digit as usize - '1' as usize;
                if column < app.table_columns() {
                    app.sort_by_column(column);
                }
            }
        }

        (Context::Detail, Action::Into) | (Context::InsideDetail, Action::Back) => app.toggle_detail_focus(),
        (Context::Detail | Context::InsideDetail, Action::Leave) => app.close_detail(),
        (Context::InsideDetail, Action::Up) => app.detail_scroll_up(),
        (Context::InsideDetail, Action::Down) => app.detail_scroll_down(),

        (_, Action::Into) => app.next_pane(),
        (_, Action::Back) => app.previous_pane(),
        (_, Action::NextStep) => app.move_step(true),
        (_, Action::PreviousStep) => app.move_step(false),

        (Context::Agent, Action::Up) => app.agent_scroll_up(),
        (Context::Agent, Action::Down) => app.agent_scroll_down(),
        (Context::Agent, Action::PageUp) => app.agent_page_up(),
        (Context::Agent, Action::PageDown) => app.agent_page_down(),
        (Context::Agent, Action::Top) => {
            app.agent_scroll = 0;
            app.agent_auto_scroll = false;
        }
        (Context::Agent, Action::Bottom) => app.agent_auto_scroll = true,
        (_, Action::Thinking) => {
            app.agent_thinking_expanded = !app.agent_thinking_expanded;
            let how = if app.agent_thinking_expanded { "expanded" } else { "collapsed" };
            app.status = format!("thinking: {how}");
        }
        (_, Action::ClearAnswer) => {
            clear_answer(app);
            app.status = "agent view cleared".into();
        }
        (_, Action::Cancel) => {
            stop(app);
        }
        (Context::Agent, Action::Leave) => {
            if !stop(app) {
                clear_answer(app);
            }
        }
        (_, Action::Leave) => {
            if !stop(app) {
                app.should_quit = true;
            }
        }

        (_, Action::Enter) => app.on_enter(),
        (_, Action::Up | Action::Down | Action::PageUp | Action::PageDown | Action::Top | Action::Bottom) => {
            navigate(app, action)
        }
    }
}

fn clear_answer(app: &mut App) {
    app.clear_transcript();
}

/// Stop the request or the agent that is running. Returns whether there was one.
fn stop(app: &mut App) -> bool {
    if app.flow_cancel.is_some() {
        app.cancel_flow();
        app.status = "cancelled".into();
    } else if app.agent_active {
        app.cancel_agent();
        app.status = "agent cancelled".into();
    } else {
        return false;
    }
    true
}

fn navigate(app: &mut App, action: Action) {
    if app.focus == Panel::Output && app.showing_findings() && app.findings.scrolls_text() {
        match action {
            Action::Up => app.scroll_code(-1),
            Action::Down => app.scroll_code(1),
            Action::PageUp => app.scroll_code(-(PAGE as isize)),
            Action::PageDown => app.scroll_code(PAGE as isize),
            _ => app.findings.code_offset = 0,
        }
        return;
    }
    let Some((list, len)) = app.focused_list() else { return };
    match action {
        Action::Up => list.up(),
        Action::Down => list.down(len),
        Action::PageUp => list.page_up(PAGE),
        Action::PageDown => list.page_down(PAGE, len),
        Action::Top => list.home(),
        _ => list.end(len),
    }
}

pub fn handle_mouse(app: &mut App, event: MouseEvent) {
    let down = match event.kind {
        MouseEventKind::ScrollDown => Some(true),
        MouseEventKind::ScrollUp => Some(false),
        MouseEventKind::Down(MouseButton::Left) => None,
        _ => return,
    };
    app.touched = true;
    app.record_place();
    if app.help.is_some() || app.palette.is_some() {
        // An overlay takes the wheel, and a click does not reach what is behind it.
        let action = match down {
            Some(true) => Action::Down,
            Some(false) => Action::Up,
            None => return,
        };
        match &mut app.palette {
            Some(palette) => palette.act(action, PAGE),
            None => app.scroll_help(action),
        }
        return;
    }
    match down {
        Some(down) => app.scroll_at(event.column, event.row, down),
        None => app.on_click(event.column, event.row),
    }
    app.follow_flow();
    app.record_place();
}

#[cfg(test)]
mod tests;
