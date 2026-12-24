//! What each key does. One table is behind the key handler, the key overview and the actions of
//! the palette, so that they cannot say different things.

use crate::app::{App, InitPhase, Panel};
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
    pub const ALL: [Context; 15] = [
        Context::Anywhere,
        Context::Panels,
        Context::Findings,
        Context::InsideFinding,
        Context::Reason,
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
            Context::Reason => "While the reason for dismissing a finding is typed",
            Context::Table => "Tables",
            Context::Filter => "While a filter is typed",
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
    /// Ctrl+C.
    Interrupt,
    Leave,
    Cancel,
    NextPanel,
    PreviousPanel,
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
    Undo,
    Filter,
    Group,
    Editor,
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
    /// A key with Ctrl or Alt held is another key, so it matches only where Ctrl is named.
    fn is(self, event: &KeyEvent) -> bool {
        let held = event.modifiers;
        self.0 == event.code
            && (self.0 == KeyCode::Null
                || self.1 == held.contains(KeyModifiers::CONTROL) && !held.contains(KeyModifiers::ALT))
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
        if self.action == Action::Sort {
            return "1 to 9".into();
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
    bind(Context::Anywhere, &[ctrl('c')], Action::Interrupt, "Stop what is running, else leave chennai as q does"),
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
    offer(Context::Panels, &[on('q'), on('Q')], Action::Quit, "Leave chennai. It asks once more while there is something to lose"),
    bind(Context::Panels, &[ESC], Action::Leave, "Stop what is running, or go one step back"),
    // Findings
    bind(Context::Findings, &[ENTER, RIGHT, on('l')], Action::Into, "Go into the path, then the code, which then scrolls to the right"),
    bind(Context::Findings, &[on('n')], Action::NextStep, "Show the code of the next step of the path"),
    bind(Context::Findings, &[on('p')], Action::PreviousStep, "Show the code of the previous step of the path"),
    offer(Context::Findings, &[on('e')], Action::Explain, "Tell the finding in words, with the usual fix, or go back to the path"),
    offer(Context::Findings, &[on('a')], Action::Accept, "Accept the finding: it is real and stays in the list"),
    offer(Context::Findings, &[on('x')], Action::Dismiss, "Dismiss the finding, for a reason that is asked for"),
    offer(Context::Findings, &[on('z')], Action::Postpone, "Postpone the finding for 30 days"),
    offer(Context::Findings, &[on('u')], Action::Undo, "Undo the last decision, or take back the one about the finding"),
    offer(Context::Findings, &[on('/')], Action::Filter, "Search the findings by words"),
    offer(Context::Findings, &[on('w')], Action::Group, "Group the findings by call, file, CWE or severity"),
    offer(Context::Findings, &[on('o')], Action::Editor, "Open the place in $VISUAL or $EDITOR"),
    bind(Context::Reason, &[ENTER], Action::Enter, "Dismiss the finding for this reason"),
    bind(Context::Reason, &[ESC], Action::Leave, "Do not dismiss the finding"),
    bind(Context::Reason, &[BACKSPACE], Action::Erase, "Delete the last character"),
    bind(Context::InsideFinding, &[LEFT, on('h'), ESC], Action::Back, "Scroll the code back to the left, then go towards the list"),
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
    bind(Context::Filter, &[UP], Action::Up, "Move up"),
    bind(Context::Filter, &[DOWN], Action::Down, "Move down"),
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
    bind(Context::Repl, &[ESC], Action::Leave, "Stop what is running, clear the line, or go back to the result"),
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
        if app.showing_findings() {
            if app.findings.asking.is_some() {
                now.push(Context::Reason);
                return now;
            }
            if app.findings.filtering {
                now.push(Context::Filter);
                return now;
            }
            if app.findings.pane != Pane::List {
                now.push(Context::InsideFinding);
            }
            now.push(Context::Findings);
        } else if app.agent_active
            || (!app.agent_transcript.is_empty() && app.output.is_none() && app.flows.is_none())
        {
            now.push(Context::Agent);
        } else {
            if app.output.is_some() {
                if app.table_filter_edit {
                    now.push(Context::Filter);
                    return now;
                }
                now.push(Context::Table);
            }
            if app.detail.is_some() {
                if app.detail_focused {
                    now.push(Context::InsideDetail);
                    return now;
                }
                now.push(Context::Detail);
            }
        }
    }
    now.push(Context::Panels);
    now
}

/// What a key means now.
fn find(app: &App, key: &KeyEvent) -> Option<(Context, Action)> {
    // Ctrl+C means the same everywhere, also where only a list takes keys.
    if BINDINGS.iter().any(|b| b.action == Action::Interrupt && b.keys.iter().any(|k| k.is(key))) {
        return Some((Context::Anywhere, Action::Interrupt));
    }
    contexts(app).into_iter().find_map(|context| {
        let mut known = BINDINGS.iter().filter(|b| b.context == context);
        known.find(|b| b.keys.iter().any(|k| k.is(key))).map(|b| (context, b.action))
    })
}

pub fn handle_key(app: &mut App, key: KeyEvent, reports_dir: &Path) {
    app.touched = true;
    match find(app, &key) {
        Some((context, action)) => apply(app, context, action, key.code, reports_dir),
        None => type_text(app, &key),
    }
    app.sync_findings();
}

/// What is no command is text where text can be typed.
fn type_text(app: &mut App, key: &KeyEvent) {
    app.quit_asked = false;
    let KeyCode::Char(c) = key.code else { return };
    // Ctrl or Alt alone make a command, both together are the AltGr of many keyboards.
    if key.modifiers.contains(KeyModifiers::CONTROL) != key.modifiers.contains(KeyModifiers::ALT) {
        return;
    }
    match contexts(app).last() {
        Some(Context::Palette) => {
            if let Some(palette) = &mut app.palette {
                palette.type_char(c);
            }
        }
        Some(Context::Filter) if app.showing_findings() => app.type_finding_filter(c),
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
    if !matches!(action, Action::Quit | Action::Interrupt) {
        app.quit_asked = false;
    }
    match (context, action) {
        (_, Action::Palette) => app.palette = Some(Palette::new(app)),
        (_, Action::Save) => app.save_report(reports_dir),
        (_, Action::Help) => app.help = Some(0),
        (_, Action::Quit) => quit(app, "q"),
        (_, Action::Interrupt) => {
            if !stop(app) {
                quit(app, "Ctrl+C");
            }
        }
        (_, Action::NextPanel) => app.focus = app.focus.next(app.non_atom),
        (_, Action::PreviousPanel) => app.focus = app.focus.prev(app.non_atom),
        (_, Action::Findings) => app.show_findings(),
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

        (Context::Filter, _) if app.showing_findings() => match action {
            Action::Enter => app.end_finding_filter(),
            Action::Leave => app.clear_finding_filter(),
            Action::Erase => app.erase_finding_filter(),
            _ => navigate(app, action),
        },
        (Context::Filter, Action::Up | Action::Down) => navigate(app, action),
        (Context::Findings, Action::Filter) => app.start_finding_filter(),
        (_, Action::Group) => app.cycle_grouping(),
        (_, Action::Editor) => app.open_in_editor(),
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
        (_, Action::Undo) => app.undo_decision(),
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
        (_, Action::Leave) => go_back(app),

        (_, Action::Enter) => app.on_enter(),
        (_, Action::Up | Action::Down | Action::PageUp | Action::PageDown | Action::Top | Action::Bottom) => {
            navigate(app, action)
        }
    }
}

/// Whether leaving now would give up an analysis or end work that is running.
fn has_work(app: &App) -> bool {
    app.engine.is_some()
        || app.backend.is_some()
        || !app.findings.all.is_empty()
        || app.pending.is_some()
        || app.agent_active
        || app.scan_is_running()
        || app.init_phase == InitPhase::Starting && !app.bg_progress.lock().unwrap().is_empty()
}

fn quit(app: &mut App, key: &str) {
    if app.quit_asked || !has_work(app) {
        app.should_quit = true;
    } else {
        app.quit_asked = true;
        app.status = format!("press {key} again to quit");
    }
}

/// Undo the last thing that narrowed or replaced what is shown. Nothing here leaves chennai.
fn go_back(app: &mut App) {
    if stop(app) {
        return;
    }
    let other_view = app.output.is_some() || app.flows.is_some() || !app.agent_transcript.is_empty();
    if app.focus == Panel::Repl {
        if app.repl.text().is_empty() {
            app.focus = Panel::Output;
        } else {
            app.repl.clear();
        }
    } else if app.showing_findings() && !app.findings.filter.is_empty() {
        app.clear_finding_filter();
    } else if app.output.is_some() && !app.table_filter.is_empty() {
        app.clear_table_filter();
    } else if !app.showing_findings() && other_view && app.findings.open {
        app.show_findings();
    } else {
        app.status = "q leaves chennai".into();
    }
}

fn clear_answer(app: &mut App) {
    app.agent_transcript.clear();
    app.agent_scroll = 0;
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
    app.quit_asked = false;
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
}

#[cfg(test)]
mod tests;
