//! What each key does. One table is behind the key handler, the key overview and the actions of
//! the palette, so that they cannot say different things.

use crate::app::{App, Asking, FlowPane, InitPhase, Panel, Screen};
use crate::findings::Pane;
use crate::fuzz::page::Act;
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
    /// The pane that explains a flow.
    FlowWords,
    /// While the reason for dismissing a finding is typed.
    Reason,
    /// The findings one at a time.
    Triage,
    /// What was done in a round of triage.
    TriageEnd,
    /// The page of the fixes of a finding.
    Fix,
    /// The comparison of two reports.
    Compare,
    /// The fuzz targets and runs.
    Fuzz,
    /// While it is asked whether code of the project may run.
    FuzzAsk,
    /// The review of a change.
    Review,
    /// While the words of a remark are typed.
    ReviewWords,
    /// While it is asked whether the remarks are to be posted.
    ReviewPost,
    Panels,
    /// The list of the components of the SBOM, over what every table has.
    Components,
    /// The tree of what depends on what.
    Tree,
    /// The details beside the tree.
    TreeDetail,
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
    pub const ALL: [Context; 31] = [
        Context::Anywhere,
        Context::Panels,
        Context::Findings,
        Context::InsideFinding,
        Context::Reason,
        Context::Triage,
        Context::TriageEnd,
        Context::Fix,
        Context::Compare,
        Context::Fuzz,
        Context::FuzzAsk,
        Context::Review,
        Context::ReviewWords,
        Context::ReviewPost,
        Context::Failure,
        Context::Flows,
        Context::FlowSteps,
        Context::FlowWords,
        Context::Table,
        Context::Components,
        Context::Tree,
        Context::TreeDetail,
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
            Context::FlowWords => "Data flows, in the explanation",
            Context::Failure => "Over the message of something that failed",
            Context::Reason => "While the reason for dismissing findings or flows is typed",
            Context::Triage => "Triage, one finding at a time",
            Context::TriageEnd => "At the end of a round of triage",
            Context::Fix => "Fixes of a finding",
            Context::Compare => "Comparing two runs",
            Context::Fuzz => "Fuzz targets and runs",
            Context::FuzzAsk => "Before code of the project runs",
            Context::Review => "Review of a change",
            Context::ReviewWords => "While the words of a remark are typed",
            Context::ReviewPost => "Before remarks are posted",
            Context::Table => "Tables",
            Context::Components => "The components of the SBOM",
            Context::Tree => "The tree of dependencies",
            Context::TreeDetail => "In the details beside the tree",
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
    AskModel,
    CameFrom,
    Accept,
    Dismiss,
    Tick,
    TickAll,
    Investigate,
    /// What a decision sets aside, listed or hidden.
    SetAside,
    Postpone,
    Undo,
    Filter,
    Group,
    Editor,
    Triage,
    Skip,
    Words,
    Fix,
    Copy,
    NextPatch,
    PreviousPatch,
    StartPatch,
    Choose,
    ScanAgain,
    Unchanged,
    Severity,
    /// Something to do with a fuzz target, a run or a result.
    Fuzz(crate::fuzz::page::Act),
    Add,
    Post,
    Sort,
    /// The list of components as a tree, or as a list again.
    AsTree,
    UnfoldAll,
    FoldAll,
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

/// A key, and whether Ctrl and whether Alt is held with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key(pub KeyCode, pub bool, pub bool);

const fn on(c: char) -> Key {
    Key(KeyCode::Char(c), false, false)
}

const fn ctrl(c: char) -> Key {
    Key(KeyCode::Char(c), true, false)
}

const UP: Key = Key(KeyCode::Up, false, false);
const DOWN: Key = Key(KeyCode::Down, false, false);
const LEFT: Key = Key(KeyCode::Left, false, false);
const RIGHT: Key = Key(KeyCode::Right, false, false);
const PAGE_UP: Key = Key(KeyCode::PageUp, false, false);
const PAGE_DOWN: Key = Key(KeyCode::PageDown, false, false);
const HOME: Key = Key(KeyCode::Home, false, false);
const END: Key = Key(KeyCode::End, false, false);
const ENTER: Key = Key(KeyCode::Enter, false, false);
const ESC: Key = Key(KeyCode::Esc, false, false);
const TAB: Key = Key(KeyCode::Tab, false, false);
const BACK_TAB: Key = Key(KeyCode::BackTab, false, false);
const BACKSPACE: Key = Key(KeyCode::Backspace, false, false);
const DELETE: Key = Key(KeyCode::Delete, false, false);
const ALT_LEFT: Key = Key(KeyCode::Left, false, true);
const ALT_RIGHT: Key = Key(KeyCode::Right, false, true);
/// Some terminals send this for Ctrl+Space.
const NULL: Key = Key(KeyCode::Null, false, false);

impl Key {
    /// A key with Ctrl or Alt held is another key, so it matches only where that is named.
    fn is(self, event: &KeyEvent) -> bool {
        let held = event.modifiers;
        self.0 == event.code
            && (self.0 == KeyCode::Null
                || self.1 == held.contains(KeyModifiers::CONTROL) && self.2 == held.contains(KeyModifiers::ALT))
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
        match (self.1, self.2) {
            (true, _) => format!("Ctrl+{name}"),
            (_, true) => format!("Alt+{name}"),
            _ => name,
        }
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
            Key(KeyCode::Null, ..) | Key(KeyCode::Char('@'), true, _) => true,
            Key(KeyCode::Char(c), false, false) if c.is_uppercase() => self.keys.contains(&on(c.to_ascii_lowercase())),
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
    offer(Context::Panels, &[on('S')], Action::ScanAgain, "Analyze the code again, such as after files were saved"),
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
    offer(Context::Findings, &[on('w')], Action::Group, "Group the findings by file, call, CWE or severity"),
    offer(Context::Findings, &[on('o')], Action::Editor, "Open the place in $VISUAL or $EDITOR"),
    offer(Context::Findings, &[on('T')], Action::Triage, "Triage: go through the undecided findings one at a time"),
    offer(Context::Findings, &[on('F')], Action::Fix, "Show the patches of chennai patch for the finding"),
    // Triage
    bind(Context::Triage, &[on('a')], Action::Accept, "Accept the finding and go to the next"),
    bind(Context::Triage, &[on('x')], Action::Dismiss, "Dismiss it for a reason that is asked for"),
    bind(Context::Triage, &[on('z')], Action::Postpone, "Postpone it for 30 days"),
    bind(Context::Triage, &[on('s')], Action::Skip, "Leave it undecided and go to the next"),
    bind(Context::Triage, &[on('u')], Action::Undo, "Take back the last step and go to its finding"),
    bind(Context::Triage, &[on('n')], Action::NextStep, "Show the code of the next step of the path"),
    bind(Context::Triage, &[on('p')], Action::PreviousStep, "Show the code of the previous step"),
    bind(Context::Triage, &[on('e')], Action::Words, "Give the words the room of the path and the code, or take it back"),
    bind(Context::Triage, &[UP, on('k')], Action::Up, "Scroll the words up"),
    bind(Context::Triage, &[DOWN, on('j')], Action::Down, "Scroll the words down"),
    bind(Context::Triage, &[PAGE_UP, on('b')], Action::PageUp, "Scroll the words up by a page"),
    bind(Context::Triage, &[PAGE_DOWN, on(' ')], Action::PageDown, "Scroll the words down by a page"),
    bind(Context::Triage, &[on('o')], Action::Editor, "Open the place in $VISUAL or $EDITOR"),
    bind(Context::Triage, &[on('F')], Action::Fix, "Show the patches for the finding"),
    bind(Context::Triage, &[on('?')], Action::Help, "Show this overview of the keys"),
    bind(Context::Triage, &[ESC, on('q')], Action::Leave, "Leave, after what was done in the round"),
    bind(Context::TriageEnd, &[ENTER, ESC, on('q')], Action::Leave, "Go back to the list"),
    bind(Context::TriageEnd, &[on('u')], Action::Undo, "Take back the last step and go to its finding"),
    bind(Context::TriageEnd, &[on('?')], Action::Help, "Show this overview of the keys"),
    // Fixes
    bind(Context::Fix, &[on(']'), TAB], Action::NextPatch, "Show the next patch"),
    bind(Context::Fix, &[on('['), BACK_TAB], Action::PreviousPatch, "Show the previous patch"),
    bind(Context::Fix, &[UP, on('k')], Action::Up, "Scroll up"),
    bind(Context::Fix, &[DOWN, on('j')], Action::Down, "Scroll down"),
    bind(Context::Fix, &[PAGE_UP, on('b')], Action::PageUp, "Scroll up by a page"),
    bind(Context::Fix, &[PAGE_DOWN, on(' ')], Action::PageDown, "Scroll down by a page"),
    bind(Context::Fix, &[HOME, on('g')], Action::Top, "Go to the beginning"),
    bind(Context::Fix, &[END, on('G')], Action::Bottom, "Go to the end"),
    bind(Context::Fix, &[RIGHT, on('l')], Action::Into, "Scroll the code to the right"),
    bind(Context::Fix, &[LEFT, on('h')], Action::Back, "Scroll the code back"),
    bind(Context::Fix, &[on('y')], Action::Copy, "Copy the git apply command"),
    bind(Context::Fix, &[on('o')], Action::Editor, "Open the patch file in $VISUAL or $EDITOR"),
    bind(Context::Fix, &[on('r')], Action::StartPatch, "Start a patch run for the finding"),
    bind(Context::Fix, &[on('?')], Action::Help, "Show this overview of the keys"),
    bind(Context::Fix, &[ESC, on('q')], Action::Leave, "Close the page"),
    // Comparing runs
    bind(Context::Compare, &[UP, on('k')], Action::Up, "Choose the finding before"),
    bind(Context::Compare, &[DOWN, on('j')], Action::Down, "Choose the next finding"),
    bind(Context::Compare, &[PAGE_UP, on('b')], Action::PageUp, "Move up by a page"),
    bind(Context::Compare, &[PAGE_DOWN, on(' ')], Action::PageDown, "Move down by a page"),
    bind(Context::Compare, &[HOME, on('g')], Action::Top, "Go to the beginning"),
    bind(Context::Compare, &[END, on('G')], Action::Bottom, "Go to the end"),
    bind(Context::Compare, &[ENTER], Action::Enter, "Open the finding, or show what is unchanged"),
    bind(Context::Compare, &[on('u')], Action::Unchanged, "Show or hide what is unchanged"),
    bind(
        Context::Compare,
        &[on('1'), on('2'), on('3'), on('4'), on('5')],
        Action::Severity,
        "List only critical, high, medium, low or info findings, and once more for all",
    ),
    bind(Context::Compare, &[on('d')], Action::Choose, "Choose what to compare with"),
    bind(Context::Compare, &[on('o')], Action::Editor, "Open the place in $VISUAL or $EDITOR"),
    bind(Context::Compare, &[on('?')], Action::Help, "Show this overview of the keys"),
    bind(Context::Compare, &[ESC, on('q')], Action::Leave, "Close the comparison"),
    // Fuzz targets and runs
    bind(Context::Fuzz, &[UP, on('k')], Action::Up, "Choose the line before"),
    bind(Context::Fuzz, &[DOWN, on('j')], Action::Down, "Choose the next line"),
    bind(Context::Fuzz, &[HOME, on('g')], Action::Top, "Go to the first line"),
    bind(Context::Fuzz, &[END, on('G')], Action::Bottom, "Go to the last line"),
    bind(Context::Fuzz, &[PAGE_UP, on('b')], Action::PageUp, "Move up in the details"),
    bind(Context::Fuzz, &[PAGE_DOWN, on(' ')], Action::PageDown, "Move down in the details"),
    bind(Context::Fuzz, &[ENTER], Action::Enter, "Do the first of the actions that are shown"),
    bind(Context::Fuzz, &[on('r')], Action::Fuzz(Act::Run), "Run the target, after a question"),
    bind(Context::Fuzz, &[on('w')], Action::Fuzz(Act::Write), "Have a model write a harness, which runs nothing"),
    bind(Context::Fuzz, &[on('t')], Action::Fuzz(Act::Template), "Write a harness from a template, without a model"),
    bind(Context::Fuzz, &[on('p')], Action::Fuzz(Act::Pause), "Pause the run"),
    bind(Context::Fuzz, &[on('s')], Action::Fuzz(Act::Stop), "Stop the run and judge what it found"),
    bind(Context::Fuzz, &[on('c')], Action::Fuzz(Act::Resume), "Go on with a paused run, after a question"),
    bind(Context::Fuzz, &[on('a')], Action::Fuzz(Act::Repeat), "Try the input of a result again, after a question"),
    bind(Context::Fuzz, &[on('m')], Action::Fuzz(Act::Minimize), "Make the input of a result smaller, after a question"),
    bind(Context::Fuzz, &[on('v')], Action::Fuzz(Act::Review), "Have a model try to disprove a result"),
    bind(Context::Fuzz, &[on('h')], Action::Fuzz(Act::Hunt), "Have recon and hunters look for what to fuzz, which runs nothing"),
    bind(Context::Fuzz, &[on('o')], Action::Editor, "Open the place in $VISUAL or $EDITOR"),
    bind(Context::Fuzz, &[on('?')], Action::Help, "Show this overview of the keys"),
    bind(Context::Fuzz, &[ESC, on('q')], Action::Leave, "Close the page; runs go on"),
    bind(Context::FuzzAsk, &[ENTER, on('y')], Action::Enter, "Run it"),
    bind(Context::FuzzAsk, &[on('o')], Action::Editor, "Open the first new file of the harness in $VISUAL or $EDITOR"),
    bind(Context::FuzzAsk, &[ESC, on('n')], Action::Leave, "Do not run it"),
    // Reviews
    bind(Context::Review, &[UP, on('k')], Action::Up, "Go to the row before, or scroll a long remark"),
    bind(Context::Review, &[DOWN, on('j')], Action::Down, "Go to the next row, or scroll a long remark"),
    bind(Context::Review, &[PAGE_UP, on('b')], Action::PageUp, "Move up by a page"),
    bind(Context::Review, &[PAGE_DOWN], Action::PageDown, "Move down by a page"),
    bind(Context::Review, &[HOME, on('g')], Action::Top, "Go to the beginning"),
    bind(Context::Review, &[END, on('G')], Action::Bottom, "Go to the end"),
    bind(Context::Review, &[on('n')], Action::NextStep, "Go to the next remark"),
    bind(Context::Review, &[on('p')], Action::PreviousStep, "Go to the remark before"),
    bind(Context::Review, &[ENTER], Action::Enter, "Fold or unfold the file"),
    bind(Context::Review, &[on(' ')], Action::Choose, "Choose the remark for posting, or leave it out"),
    bind(Context::Review, &[on('e')], Action::Words, "Change the words of the remark. Without words, one of yours is removed"),
    bind(Context::Review, &[on('c')], Action::Add, "Add a remark on the line"),
    bind(Context::Review, &[on('P')], Action::Post, "Post the chosen remarks on GitHub, after a question"),
    bind(Context::Review, &[on('o')], Action::Editor, "Open the place in $VISUAL or $EDITOR"),
    bind(Context::Review, &[on('?')], Action::Help, "Show this overview of the keys"),
    bind(Context::Review, &[ESC, on('q')], Action::Leave, "Close the review"),
    bind(Context::ReviewWords, &[ENTER], Action::Enter, "Keep the words"),
    bind(Context::ReviewWords, &[ESC], Action::Leave, "Drop what was typed"),
    bind(Context::ReviewWords, &[LEFT], Action::CursorLeft, "Move the cursor left"),
    bind(Context::ReviewWords, &[RIGHT], Action::CursorRight, "Move the cursor right"),
    bind(Context::ReviewWords, &[HOME], Action::LineStart, "Move the cursor to the beginning"),
    bind(Context::ReviewWords, &[END], Action::LineEnd, "Move the cursor to the end"),
    bind(Context::ReviewWords, &[BACKSPACE], Action::Erase, "Delete the character before the cursor"),
    bind(Context::ReviewWords, &[DELETE], Action::EraseNext, "Delete the character after the cursor"),
    bind(Context::ReviewPost, &[on('y')], Action::Enter, "Post them"),
    bind(Context::ReviewPost, &[on('n'), ESC], Action::Leave, "Do not post them"),
    bind(Context::Reason, &[ENTER], Action::Enter, "Dismiss for this reason"),
    bind(Context::Reason, &[ESC], Action::Leave, "Do not dismiss"),
    bind(Context::Reason, &[BACKSPACE], Action::Erase, "Delete the last character"),
    bind(Context::InsideFinding, &[LEFT, on('h'), ESC], Action::Back, "Scroll the code back to the left, then go towards the list"),
    // Failures
    bind(Context::Failure, &[UP, on('k')], Action::Up, "Scroll up"),
    bind(Context::Failure, &[DOWN, on('j')], Action::Down, "Scroll down"),
    bind(Context::Failure, &[PAGE_UP, on('b')], Action::PageUp, "Scroll up by a page"),
    bind(Context::Failure, &[PAGE_DOWN, on(' ')], Action::PageDown, "Scroll down by a page"),
    bind(Context::Failure, &[ESC], Action::Leave, "Close the message"),
    // The views that were shown
    bind(Context::Anywhere, &[ALT_LEFT], Action::HistoryBack, "Go back to the view before, also while typing"),
    bind(Context::Anywhere, &[ALT_RIGHT], Action::HistoryForward, "Go forward again, also while typing"),
    offer(Context::Panels, &[on('[')], Action::HistoryBack, "Go back to the view before, as it was left"),
    offer(Context::Panels, &[on(']')], Action::HistoryForward, "Go forward again"),
    // Data flows
    bind(Context::Flows, &[ENTER, RIGHT, on('l')], Action::Into, "Go into the steps of the flow"),
    offer(Context::Flows, &[on(' ')], Action::Tick, "Tick the flow, or take its tick away, and go to the next one"),
    offer(Context::Flows, &[on('A')], Action::TickAll, "Tick all the flows that are listed, or none"),
    offer(Context::Flows, &[on('x')], Action::Dismiss, "Dismiss the ticked flows, or the chosen one, for a reason that is asked for"),
    offer(Context::Flows, &[on('u')], Action::Undo, "Open flows that are set aside again, else undo the last decision about flows"),
    offer(Context::Flows, &[on('i')], Action::Investigate, "Have the agent investigate the ticked flows, or the chosen one, as one task"),
    offer(Context::Flows, &[on('H')], Action::SetAside, "List the flows that are set aside too, or hide them"),
    bind(Context::FlowSteps, &[on('x')], Action::Dismiss, "Dismiss the ticked flows, or this one, for a reason that is asked for"),
    bind(Context::FlowSteps, &[on('u')], Action::Undo, "Open a flow that is set aside again, else undo the last decision about flows"),
    bind(Context::FlowSteps, &[on('i')], Action::Investigate, "Have the agent investigate the ticked flows, or this one, as one task"),
    bind(Context::FlowSteps, &[UP, on('k')], Action::Up, "Choose the step before"),
    bind(Context::FlowSteps, &[DOWN, on('j')], Action::Down, "Choose the next step"),
    bind(Context::FlowSteps, &[PAGE_UP, on('b')], Action::PageUp, "Move up by a page"),
    bind(Context::FlowSteps, &[PAGE_DOWN, on(' ')], Action::PageDown, "Move down by a page"),
    bind(Context::FlowSteps, &[HOME, on('g')], Action::Top, "Go to the first step"),
    bind(Context::FlowSteps, &[END, on('G')], Action::Bottom, "Go to the last step"),
    bind(Context::FlowSteps, &[ENTER], Action::Enter, "Open or close the steps of one line"),
    bind(Context::FlowSteps, &[LEFT, on('h'), ESC], Action::Back, "Go back to the list of flows"),
    bind(Context::Flows, &[on('e')], Action::Explain, "Explain the flow and list related ones, or close the explanation"),
    bind(Context::FlowSteps, &[on('e')], Action::Explain, "Explain the flow and list related ones, or close the explanation"),
    bind(Context::FlowWords, &[UP, on('k')], Action::Up, "Scroll up"),
    bind(Context::FlowWords, &[DOWN, on('j')], Action::Down, "Scroll down"),
    bind(Context::FlowWords, &[PAGE_UP, on('b')], Action::PageUp, "Scroll up by a page"),
    bind(Context::FlowWords, &[PAGE_DOWN, on(' ')], Action::PageDown, "Scroll down by a page"),
    bind(Context::FlowWords, &[HOME, on('g')], Action::Top, "Go to the beginning"),
    bind(Context::FlowWords, &[END, on('G')], Action::Bottom, "Go to the end"),
    bind(Context::FlowWords, &[on('r')], Action::AskModel, "Ask the model to explain the flow, or to do it again"),
    bind(Context::FlowWords, &[on('n')], Action::NextStep, "Choose the next related flow"),
    bind(Context::FlowWords, &[on('p')], Action::PreviousStep, "Choose the related flow before"),
    bind(Context::FlowWords, &[ENTER], Action::Enter, "Go to the chosen related flow"),
    bind(Context::FlowWords, &[BACKSPACE], Action::CameFrom, "Go back to the flow that you came from"),
    bind(Context::FlowWords, &[LEFT, on('h'), ESC], Action::Back, "Go back to the flows. The explanation stays open"),
    bind(Context::FlowWords, &[on('e')], Action::Explain, "Close the explanation"),
    // Tables
    bind(Context::Table, &[on('/')], Action::Filter, "Filter the rows by a text"),
    bind(
        Context::Table,
        &[on('1'), on('2'), on('3'), on('4'), on('5'), on('6'), on('7'), on('8'), on('9')],
        Action::Sort,
        "Sort by that column, and once more to turn the order round",
    ),
    // Dependencies
    bind(Context::Components, &[on('t')], Action::AsTree, "Show what depends on what, as a tree"),
    bind(Context::Tree, &[on('t')], Action::AsTree, "Show the list of components again"),
    bind(Context::Tree, &[ENTER], Action::Enter, "Unfold or fold the component, or go to where it is unfolded"),
    bind(Context::Tree, &[RIGHT, on('l')], Action::Into, "Unfold it, then go into it, and into the details at the end"),
    bind(Context::Tree, &[LEFT, on('h')], Action::Back, "Fold it, then go to the component above it"),
    bind(Context::Tree, &[on('+')], Action::UnfoldAll, "Unfold everything, up to 5000 rows"),
    bind(Context::Tree, &[on('-')], Action::FoldAll, "Fold everything"),
    bind(Context::Tree, &[on('/')], Action::Filter, "Search, which leaves what is found and the ways to it"),
    bind(Context::Tree, &[on('i')], Action::Words, "Go into the details, which say what brings the component in"),
    bind(Context::TreeDetail, &[UP, on('k')], Action::Up, "Scroll up"),
    bind(Context::TreeDetail, &[DOWN, on('j')], Action::Down, "Scroll down"),
    bind(Context::TreeDetail, &[PAGE_UP, on('b')], Action::PageUp, "Scroll up by a page"),
    bind(Context::TreeDetail, &[PAGE_DOWN, on(' ')], Action::PageDown, "Scroll down by a page"),
    bind(Context::TreeDetail, &[HOME, on('g')], Action::Top, "Go to the beginning"),
    bind(Context::TreeDetail, &[END, on('G')], Action::Bottom, "Go to the end"),
    bind(Context::TreeDetail, &[LEFT, on('h'), ESC, on('i')], Action::Back, "Go back to the tree"),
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
    if app.fix.is_some() {
        return vec![Context::Anywhere, Context::Fix];
    }
    if app.compare.is_some() {
        return vec![Context::Anywhere, Context::Compare];
    }
    if let Some(open) = &app.fuzz {
        return vec![Context::Anywhere, if open.asking.is_some() { Context::FuzzAsk } else { Context::Fuzz }];
    }
    if let Some(open) = &app.review {
        let page = match open.asking {
            Some(Asking::Words { .. }) => Context::ReviewWords,
            Some(Asking::Post) => Context::ReviewPost,
            None => Context::Review,
        };
        return vec![Context::Anywhere, page];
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
                if let Some(round) = &app.round {
                    now.push(if round.at_end() { Context::TriageEnd } else { Context::Triage });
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
            }
            Screen::Agent => now.push(Context::Agent),
            Screen::Flows if app.flow_work.asking.is_some() => {
                now.push(Context::Reason);
                return now;
            }
            Screen::Flows if app.in_flow_words() => now.push(Context::FlowWords),
            Screen::Flows => now.push(match app.flow_pane {
                FlowPane::List => Context::Flows,
                FlowPane::Steps => Context::FlowSteps,
            }),
            Screen::Table => {
                if app.table_filter_edit {
                    now.push(Context::Filter);
                    return now;
                }
                if app.lists_components() {
                    now.push(Context::Components);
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
            Screen::Tree => {
                if app.searches_tree() {
                    now.push(Context::Filter);
                    return now;
                }
                let inside = app.tree_page().is_some_and(|p| p.in_detail);
                now.push(if inside { Context::TreeDetail } else { Context::Tree });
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
        Context::Findings if app.findings.all.is_empty() => {
            let what = [(Context::Panels, Down, "scroll"), (Context::Panels, NextView, "next view"), (Context::Panels, NextPanel, "next panel")];
            ("Findings", what)
        }
        Context::Findings => (
            "Findings",
            [(context, Into, "path"), (context, Explain, "explain"), (context, Filter, "search")],
        ),
        Context::InsideFinding => (
            "Finding",
            [(context, Back, "back"), (Context::Findings, NextStep, "next step"), (Context::Findings, Explain, "explain")],
        ),
        Context::Reason => ("Reason", [(context, Enter, "dismiss"), (context, Leave, "cancel"), (context, Erase, "delete")]),
        Context::Triage => ("Triage", [(context, Accept, "accept"), (context, Skip, "skip"), (context, Leave, "leave")]),
        Context::TriageEnd => ("Triage", [(context, Leave, "back to the list"), (context, Undo, "undo"), (context, Help, "keys")]),
        Context::Fix => ("Fix", [(context, Copy, "copy command"), (context, NextPatch, "next patch"), (context, Leave, "close")]),
        Context::Compare => ("Compare", [(context, Enter, "open"), (context, Choose, "other run"), (context, Leave, "close")]),
        Context::Fuzz => ("Fuzz", [(context, Enter, "first action"), (context, PageDown, "details"), (context, Leave, "close")]),
        Context::FuzzAsk => ("Question", [(context, Enter, "run it"), (context, Leave, "do not"), (context, Editor, "open")]),
        Context::Review => ("Review", [(context, NextStep, "next remark"), (context, Choose, "choose"), (context, Leave, "close")]),
        Context::ReviewWords => ("Remark", [(context, Enter, "keep"), (context, Leave, "drop"), (context, Erase, "delete")]),
        Context::ReviewPost => ("Post", [(context, Enter, "post"), (context, Leave, "do not"), (Context::Anywhere, Interrupt, "leave")]),
        Context::Failure => ("Message", [(context, Down, "scroll"), (context, Leave, "close"), (Context::Panels, NextPanel, "next panel")]),
        Context::Flows if !app.flow_work.work.ticked.is_empty() => {
            ("Flows", [(context, Investigate, "investigate"), (context, Dismiss, "dismiss"), (Context::Panels, Leave, "clear")])
        }
        Context::Flows => (
            "Flows",
            [(context, Into, "steps"), (context, Explain, "explain"), (Context::Panels, SubFlows, "sub-flows")],
        ),
        Context::FlowSteps => ("Steps", [(context, Down, "next"), (context, Enter, "open line"), (context, Back, "flows")]),
        Context::FlowWords => ("Explanation", [(context, AskModel, "ask the model"), (context, NextStep, "related"), (context, Back, "flows")]),
        Context::Table => ("Table", [(Context::Panels, Enter, "details"), (context, Filter, "filter"), (context, Sort, "sort")]),
        Context::Components => ("Components", [(context, AsTree, "tree"), (Context::Table, Filter, "filter"), (Context::Table, Sort, "sort")]),
        Context::Tree => ("Tree", [(context, Enter, "unfold"), (context, Filter, "search"), (context, AsTree, "list")]),
        Context::TreeDetail => ("Component", [(context, Down, "scroll"), (context, Back, "tree"), (Context::Panels, NextPanel, "next panel")]),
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
            let key = if action == Sort { binding.shown() } else { binding.keys.first()?.name() };
            Some((key, what))
        })
        .collect();
    (place, keys)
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
    app.in_project(|app| key_here(app, key, reports_dir));
}

fn key_here(app: &mut App, key: KeyEvent, reports_dir: &Path) {
    app.touched = true;
    app.record_place();
    match find(app, &key) {
        Some((context, action)) => {
            apply(app, context, action, key.code, reports_dir);
            app.follow_flow();
        }
        None => type_text(app, &key),
    }
    app.sync_findings();
    app.record_place();
}

/// A text that was pasted. Returns whether it is dealt with. Elsewhere it is to be typed.
pub fn handle_paste(app: &mut App, text: &str) -> bool {
    app.touched = true;
    app.type_in_review(text)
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
        Some(Context::Filter) if app.searches_tree() => app.type_tree_search(c),
        Some(Context::Filter) => app.table_filter_input(c),
        Some(Context::Reason) if app.flow_work.asking.is_some() => app.type_flow_reason(c),
        Some(Context::Reason) => app.type_reason(c),
        Some(Context::ReviewWords) => drop(app.type_in_review(c.encode_utf8(&mut [0; 4]))),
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
        app.flow_work.asking = None;
    }
    if !matches!(action, Action::Quit | Action::Interrupt) {
        app.quit_asked = false;
    }
    match (context, action) {
        (Context::Fix, Action::Leave) => app.close_fix(),
        (Context::Fix, Action::Copy) => app.copy_fix(),
        (Context::Fix, Action::Editor) => app.edit_fix(),
        (Context::Fix, Action::StartPatch) => app.start_fix(),
        (_, Action::HistoryBack | Action::HistoryForward) if app.compare.is_some() => app.compare = None,
        (Context::Compare, action) if action != Action::Help => {
            let severity = match code {
                KeyCode::Char(digit @ '1'..='5') => Some(digit as usize - '1' as usize),
                _ => None,
            };
            app.compare_key(action, severity);
        }
        (_, Action::HistoryBack | Action::HistoryForward) if app.fuzz.is_some() => app.fuzz = None,
        (Context::Fuzz | Context::FuzzAsk, action) if action != Action::Help => app.fuzz_key(action),
        // These keys move by words in other places where text is typed, so they lose none here.
        (_, Action::HistoryBack | Action::HistoryForward) if app.review.is_some() => {
            app.review = app.review.take().filter(|open| open.asking.is_some());
        }
        (Context::Review | Context::ReviewWords | Context::ReviewPost, action) if action != Action::Help => {
            app.review_key(action);
        }
        // What leads to another view closes the page first.
        (_, Action::HistoryBack | Action::HistoryForward) if app.fix.is_some() => app.close_fix(),
        (Context::Fix, action) if action != Action::Help => app.fix_move(action),
        (Context::Triage, Action::Accept) => app.triage_accept(),
        (Context::Triage, Action::Postpone) => app.triage_postpone(),
        (Context::Triage, Action::Skip) => app.triage_skip(),
        (Context::Triage | Context::TriageEnd, Action::Undo) => app.triage_undo(),
        (Context::Triage | Context::TriageEnd, Action::Leave) => app.triage_leave(),
        (Context::Triage, Action::Words) => app.toggle_triage_words(),
        (Context::Triage, Action::Up) => app.scroll_triage(-1),
        (Context::Triage, Action::Down) => app.scroll_triage(1),
        (Context::Triage, Action::PageUp) => app.scroll_triage(-(PAGE as isize)),
        (Context::Triage, Action::PageDown) => app.scroll_triage(PAGE as isize),
        (_, Action::AsTree) => app.switch_components(),
        (Context::Tree | Context::TreeDetail, _) => app.tree_key(action),
        (Context::Filter, _) if app.searches_tree() => app.tree_key(action),
        // Bound only where the arms above take them.
        (_, Action::UnfoldAll | Action::FoldAll) => {}
        (_, Action::ScanAgain) => app.scan_again(),
        (_, Action::Triage) => app.start_triage(),
        (_, Action::Fix) => app.open_fix(reports_dir),
        // Bound only where the arms above take them.
        (_, Action::Skip | Action::Words | Action::Copy | Action::StartPatch) => {}
        (_, Action::NextPatch | Action::PreviousPatch) => {}
        (_, Action::Choose | Action::Unchanged | Action::Severity | Action::Fuzz(_) | Action::Add | Action::Post) => {}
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
        (_, Action::Findings) => {
            app.failure = None;
            app.show_findings();
        }
        (_, Action::HistoryBack) => app.go_through_history(true),
        (_, Action::HistoryForward) => app.go_through_history(false),

        (Context::Flows, Action::Into) => app.focus_flow_pane(FlowPane::Steps),
        (Context::FlowSteps, Action::Back) => app.focus_flow_pane(FlowPane::List),
        (Context::Flows | Context::FlowSteps | Context::FlowWords, Action::Explain) => app.toggle_flow_words(),
        (Context::FlowWords, Action::Back) => app.flow_words.focused = false,
        (_, Action::AskModel) => app.ask_flow_words(),
        (_, Action::CameFrom) => app.leave_related(),
        (Context::FlowWords, Action::Enter) => app.go_to_related(),
        (Context::FlowWords, Action::NextStep) => app.choose_related(true),
        (Context::FlowWords, Action::PreviousStep) => app.choose_related(false),
        (Context::FlowWords, Action::Up) => app.scroll_flow_words(-1),
        (Context::FlowWords, Action::Down) => app.scroll_flow_words(1),
        (Context::FlowWords, Action::PageUp) => app.scroll_flow_words(-(PAGE as isize)),
        (Context::FlowWords, Action::PageDown) => app.scroll_flow_words(PAGE as isize),
        (Context::FlowWords, Action::Top) => app.scroll_flow_words(isize::MIN),
        (Context::FlowWords, Action::Bottom) => app.scroll_flow_words(isize::MAX),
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
                app.close_fix();
                (app.compare, app.review, app.fuzz) = (None, None, None);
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
        (Context::Reason, Action::Enter) if app.flow_work.asking.is_some() => app.dismiss_asked_flows(),
        (Context::Reason, action) if app.flow_work.asking.is_some() => match (action, &mut app.flow_work.asking) {
            (Action::Erase, Some(asked)) => drop(asked.reason.pop()),
            _ => app.flow_work.asking = None,
        },
        (Context::Flows, Action::Tick) => app.tick_flow(),
        (Context::Flows, Action::TickAll) => app.tick_all_flows(),
        (Context::Flows, Action::SetAside) => app.toggle_aside_flows(),
        (Context::Flows | Context::FlowSteps, Action::Dismiss) => app.ask_flow_reason(),
        (Context::Flows | Context::FlowSteps, Action::Undo) => app.restore_chosen_flows(),
        (Context::Flows | Context::FlowSteps, Action::Investigate) => app.investigate_chosen_flows(),
        // Bound only where the arms above take them.
        (_, Action::Tick | Action::TickAll | Action::SetAside | Action::Investigate) => {}
        (Context::Reason, Action::Enter) if app.round.is_some() => app.triage_dismiss(),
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
            app.chat.scroll = 0;
            app.chat.lines.moved = 0;
            app.chat.auto_scroll = false;
        }
        (Context::Agent, Action::Bottom) => app.chat.auto_scroll = true,
        (_, Action::Thinking) => {
            app.chat.thinking_expanded = !app.chat.thinking_expanded;
            let how = if app.chat.thinking_expanded { "expanded" } else { "collapsed" };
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
        || app.posting.is_some()
        || app.chat.active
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
    let other_view = app.output.is_some() || app.flows.is_some() || !app.chat.transcript.is_empty();
    if app.focus == Panel::Repl {
        if app.repl.text().is_empty() {
            app.focus = Panel::Output;
        } else {
            app.repl.clear();
        }
    } else if app.screen() == Screen::Flows && !app.flow_work.work.ticked.is_empty() {
        app.flow_work.work.ticked.clear();
    } else if app.showing_findings() && !app.findings.filter.is_empty() {
        app.clear_finding_filter();
    } else if app.tree_is_searched() {
        app.tree_key(Action::Leave);
    } else if app.tree_page().is_none() && app.output.is_some() && !app.table_filter.is_empty() {
        app.clear_table_filter();
    } else if !app.showing_findings() && other_view && app.findings.open {
        app.show_findings();
    } else {
        app.status = "q leaves chennai".into();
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
    } else if app.chat.active {
        app.cancel_agent();
        app.status = "agent cancelled".into();
    } else if app.explanations.stop() {
        app.status = "the explanation is cancelled".into();
    } else {
        return false;
    }
    true
}

fn navigate(app: &mut App, action: Action) {
    if app.focus == Panel::Output && app.screen() == Screen::Tree {
        app.tree_key(action);
        return;
    }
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
    app.in_project(|app| mouse_here(app, event));
}

fn mouse_here(app: &mut App, event: MouseEvent) {
    let down = match event.kind {
        MouseEventKind::ScrollDown => Some(true),
        MouseEventKind::ScrollUp => Some(false),
        MouseEventKind::Down(MouseButton::Left) => None,
        _ => return,
    };
    app.touched = true;
    app.quit_asked = false;
    app.record_place();
    if app.fix.is_some() && app.help.is_none() && app.palette.is_none() {
        match down {
            Some(down) => (0..3).for_each(|_| app.fix_move(if down { Action::Down } else { Action::Up })),
            None => app.click_fix(event.column, event.row),
        }
        return;
    }
    if app.compare.is_some() && app.help.is_none() && app.palette.is_none() {
        match down {
            Some(down) => (0..3).for_each(|_| app.compare_key(if down { Action::Down } else { Action::Up }, None)),
            None => app.click_compare(event.column, event.row),
        }
        return;
    }
    if app.fuzz.is_some() && app.help.is_none() && app.palette.is_none() {
        match down {
            Some(down) => app.fuzz_key(if down { Action::Down } else { Action::Up }),
            None => app.click_fuzz(event.column, event.row),
        }
        return;
    }
    if app.review.is_some() && app.help.is_none() && app.palette.is_none() {
        match down {
            Some(down) => (0..3).for_each(|_| app.review_key(if down { Action::Down } else { Action::Up })),
            None => app.click_review(event.row),
        }
        return;
    }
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
    if app.screen() == Screen::Flows && app.flow_work.asking.is_some() {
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
