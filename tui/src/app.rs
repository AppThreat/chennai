//! Central TUI state: three focusable panels — Summary, REPL, Output.
//! What belongs to one conversation with the agent is a [`Chat`]; the agent loop of each runs on a
//! background thread and communicates back via an `mpsc` channel.
//!
//! [`crate::driver::Driver`] takes what comes back over the channels.

use crate::agent::provider::AgentEvent;
use crate::bom::BomStore;
use crate::commands;
use crate::engine::{Engine, EngineError};
use crate::findings::Findings;
use crate::model::{Flow, FlowSet, NodeDetail, ResultTable, StarterQuestion, Summary};
use crate::repl::Repl;
use crate::shared::backend::{BACKEND_NAMES, Backend};
use crate::shared::context::ProjectContext;
use crate::palette::Palette;
use crate::views::{self, Shown, View};
use crate::wake::Waker;

use serde_json::Value;

use ratatui::layout::Rect;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Instant;

mod agent;
mod fuzz;
#[cfg(test)]
pub(crate) use fuzz::tests as fuzz_tests;
pub use fuzz::FuzzPage;
mod chat;
pub(crate) mod components;
mod analysis;
pub use analysis::Checking;
mod command_line;
mod completion;
mod failure;
mod explain;
mod flows;
mod flow_set;
mod conversation;
mod depscan;
pub use depscan::{Depscan, TASK as DEPSCAN};
pub(crate) use conversation::FOLDER as CONVERSATIONS;
pub use conversation::{Opened, Saved, read_conversation, saved_conversations};
mod history;
mod input;
mod report;
pub(crate) mod review;
mod requests;
mod saves;
pub use saves::Rescan;
mod screen;
mod source;
mod starters;
mod table;
mod turns;
mod waiting;

use requests::ask;
use waiting::Waiting;

pub use completion::{Completing, Question, completion_words};
pub use failure::Failure;
pub use flow_set::FlowWork;
pub use explain::{FlowWords, Words};
pub use flows::{FlowPane, StepRow, step_rows_of};
pub use history::History;
pub use command_line::looks_like_dsl_or_command;
pub use chat::{Chat, ChatId, Progress as ChatProgress};
pub use turns::{CONVERSATIONS_AT_ONCE, Places};
pub use review::{About, Asking, Posting, ReviewPage, typed};
pub use screen::Screen;
pub use components::{Components, TreePage};
pub use source::SourceText;
pub use command_line::{help_text, map_atom_to_backend_tool, parse_flow_command};
pub(crate) use command_line::parse_tool_args;
pub(crate) use report::{findings_markdown, flows_markdown, table_markdown, transcript_markdown};
#[cfg(test)]
pub use command_line::map_atom_to_rusi_tool;

/// Status of a background startup task displayed in the status bar.
#[derive(Debug, Clone, PartialEq)]
pub enum BgStatus {
    Running,
    Done,
    Failed(String),
}

/// A single background task tracked in the status bar.
#[derive(Debug, Clone)]
pub struct BgTaskInfo {
    pub name: String,
    pub status: BgStatus,
}

/// Initialisation phase of the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitPhase {
    /// Background tasks are still running (or not yet started).
    Starting,
    /// All startup tasks completed and the TUI is fully interactive.
    Ready,
}

/// Map a raw tool name to a user-facing label shown in the transcript and footer.
/// Non-custom shell tools (ripgrep, read_file, git_*) are collapsed to `"reading code"`.
/// Custom analysis tools (atom_*, bom_*, rusi_*, golem_*, kosi_*, dosai_*, blint_*) keep their name.
pub fn tool_label(name: &str) -> &str {
    match name {
        "ripgrep" | "read_file" | "git_diff" | "git_log" | "git_show" => "reading code",
        _ => name,
    }
}

/// A single entry in the agent transcript, built from streamed [`AgentEvent`]s for rendering.
#[derive(Debug, Clone)]
pub enum AgentEntry {
    /// The user's submitted query, shown at the top of the transcript.
    UserQuery(String),
    Thinking(String),
    Text(String),
    ToolCall { _id: String, name: String, input: serde_json::Value, result: Option<String>, is_error: bool },
    Error(String),
    Usage { input_tokens: u32, output_tokens: u32 },
    StopReason(String),
    Done,
}

/// What a request on a background thread came to.
pub enum Outcome {
    Flows(FlowSet),
    /// A table, and the kind of its rows when the engine has details about them.
    Table(ResultTable, Option<String>),
    Detail(NodeDetail),
    /// The answer of a tool: its name, the text, and whether it is an error.
    Text(String, String, bool),
    /// There is nothing to show: the title of the view, and why.
    Nothing(String, String),
    Error(String),
}

/// A request that a background thread works on.
pub struct Pending {
    /// Index of the REPL scrollback entry to update once the result arrives.
    pub entry_idx: Option<usize>,
    /// Whether the Output panel gets the focus with the result.
    pub focus: bool,
}

/// The three stacked panels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    Summary,
    Repl,
    Output,
}

impl Panel {
    pub fn next(self, non_atom: bool) -> Panel {
        if non_atom {
            return match self {
                Panel::Repl => Panel::Output,
                _ => Panel::Repl,
            };
        }
        match self {
            Panel::Summary => Panel::Output,
            Panel::Output => Panel::Repl,
            Panel::Repl => Panel::Summary,
        }
    }

    pub fn prev(self, non_atom: bool) -> Panel {
        if non_atom {
            return match self {
                Panel::Output => Panel::Repl,
                _ => Panel::Output,
            };
        }
        match self {
            Panel::Summary => Panel::Repl,
            Panel::Repl => Panel::Output,
            Panel::Output => Panel::Summary,
        }
    }
}

/// Per-panel selection + scroll bookkeeping (used by the Summary and Output tables).
#[derive(Clone, Default)]
pub struct ListState {
    pub selected: usize,
    pub scroll: usize,
    pub visible: usize,
}

impl ListState {
    pub fn up(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
        }
        self.follow();
    }

    pub fn down(&mut self, len: usize) {
        if len > 0 && self.selected + 1 < len {
            self.selected += 1;
        }
        self.follow();
    }

    pub fn page_up(&mut self, page: usize) {
        self.selected = self.selected.saturating_sub(page);
        self.follow();
    }

    pub fn page_down(&mut self, page: usize, len: usize) {
        if len > 0 {
            self.selected = (self.selected + page).min(len - 1);
        }
        self.follow();
    }

    pub fn home(&mut self) {
        self.selected = 0;
        self.follow();
    }

    pub fn end(&mut self, len: usize) {
        if len > 0 {
            self.selected = len - 1;
        }
        self.follow();
    }

    pub fn select(&mut self, idx: usize, len: usize) {
        if len > 0 {
            self.selected = idx.min(len - 1);
            self.follow();
        }
    }

    /// Keep `selected` within the visible window by adjusting `scroll`.
    fn follow(&mut self) {
        let v = self.visible.max(1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + v {
            self.scroll = self.selected + 1 - v;
        }
    }
}

/// Time window within which two clicks on the same row count as a double-click.
const DOUBLE_CLICK_MS: u128 = 400;

pub struct App {
    /// Shared engine access. The agent loop also holds a clone of this Arc.
    pub engine: Option<Arc<Mutex<Engine>>>,
    pub atom_path: String,
    pub summary: Summary,
    /// The table that is shown. The history keeps it too, so it is shared and not copied.
    pub output: Option<Arc<ResultTable>>,
    /// Data-flow result; when present the Output panel renders a master/detail flow view instead
    /// of the generic table.
    pub flows: Option<FlowSet>,
    pub repl: Repl,

    /// Case-insensitive substring filter applied to the Output table.
    pub table_filter: String,
    /// Whether the table filter is currently being edited (captures text input).
    pub table_filter_edit: bool,
    /// Active sort: (column index, ascending).
    pub table_sort: Option<(usize, bool)>,
    /// Row indices into `output.rows` after filter + sort (cdxui-style index vector).
    pub table_visible: Vec<usize>,

    pub focus: Panel,
    pub summary_state: ListState,
    pub output_state: ListState,
    /// Selection in the flow master list (indexes [`flow_visible`], not the raw flow vector).
    pub flow_state: ListState,
    /// Indices into `flows.flows` currently visible, after sub-flow / mitigation filtering.
    pub flow_visible: Vec<usize>,
    /// Show flows marked as sub-paths of longer flows (toggled with `s`).
    pub show_subflows: bool,
    /// Hide flows that contain a validation/sanitisation step (toggled with `m`).
    pub hide_mitigated: bool,
    /// The request to the engine that has not been answered yet.
    pub pending: Option<Pending>,
    /// Cancel flag for a request running on a background thread. Flipped by the `c` key or `Esc`.
    pub flow_cancel: Option<Arc<AtomicBool>>,
    /// Channel that delivers the outcome from the background thread.
    pub result_rx: Option<mpsc::Receiver<Outcome>>,
    /// Whether the arrow keys move in the list of flows or in the steps of the chosen one.
    pub flow_pane: FlowPane,
    /// The chosen row of the steps.
    pub flow_row: usize,
    /// The source file of the chosen step.
    pub flow_code: Option<crate::findings::Code>,
    /// Screen areas of the steps and their rows, for clicks.
    pub flow_step_rows: Vec<(u16, usize)>,
    /// `(file, line)` groups expanded in the detail pane (consecutive same-line steps collapse by
    /// default; clicking a group header expands it).
    pub expanded_lines: HashSet<(String, i64)>,
    /// What a model has said about flows and methods, and what it is asked now.
    pub explanations: crate::agent::explain_flow::Explanations,
    /// The pane that explains the chosen flow.
    pub flow_words: explain::FlowWords,
    /// The flow id whose detail is currently shown, so `expanded_lines` resets on flow change.
    pub flow_detail_id: Option<i64>,
    /// What is ticked, dismissed and asked about the flows that are shown.
    pub flow_work: FlowWork,

    pub should_quit: bool,
    pub status: String,

    // Hit-testing data populated during rendering.
    pub summary_rows_area: Option<Rect>,
    pub flow_rows_area: Option<Rect>,
    /// The area of the steps of a flow, for clicks and the wheel.
    pub flow_detail_area: Option<Rect>,
    /// The area of the explanation of a flow, for clicks and the wheel.
    pub flow_words_area: Option<Rect>,
    /// Screen rectangle of the agent transcript content area, for mouse scroll hit-testing.
    pub agent_transcript_area: Option<Rect>,
    /// Header-cell rects of the Output table, for click-to-sort hit-testing.
    pub table_header_cells: Vec<Rect>,
    pub panel_rects: Vec<(Panel, Rect)>,
    /// Screen position of the REPL caret, recorded during render so the completion popup can be
    /// anchored to it.
    pub repl_caret: Option<(u16, u16)>,
    last_click: Option<(Instant, usize)>,

    // Node detail panel state.
    /// What was asked for last, for what is said about its result.
    pub asked: String,
    /// The view of the result that was shown last. [`App::screen`] says what is shown.
    pub chosen: Option<Screen>,
    /// The number of the result that is shown, and of all so far.
    pub(crate) result: u64,
    pub(crate) results: u64,
    pub history: History,
    /// The last thing that failed, shown in the Output panel until something else is.
    pub failure: Option<Failure>,
    pub detail: Option<NodeDetail>,
    /// The code of `detail`, ready to be shown.
    pub detail_source: Option<SourceText>,
    /// The marks of the source files that were shown last.
    pub highlights: crate::highlight::Cache,
    pub detail_focused: bool,
    pub detail_child_scroll: usize,
    pub detail_code_scroll: usize,
    pub detail_query_kind: Option<String>,
    pub detail_child_visible: usize,
    pub detail_code_visible: usize,
    /// Hit-test rect for the child table inside the node-detail pane.
    pub detail_child_area: Option<Rect>,
    /// Hit-test rect for the code pane inside the node-detail pane.
    pub detail_code_area: Option<Rect>,

    // Flow detail (step list) scroll state.
    pub flow_detail_scroll: usize,
    pub flow_detail_total: usize,
    pub flow_detail_visible: usize,

    // Agent state.
    pub agent_enabled: bool,
    /// The model that the session was started with, for what is said about it.
    pub model_in_use: Option<crate::config::model::InUse>,
    /// The conversation that is current: what questions go to and what is shown of the agent.
    pub chat: Chat,
    /// The other conversations of the session. Their runs go on.
    parked: Vec<Chat>,
    /// Whether a parked conversation has been made current for a while to be looked after, so
    /// that what it finds does not reach what the session shows.
    pub(crate) away: bool,
    /// Whether the interface shows conversations and results in places of their own, as a window
    /// does. A conversation that goes on then keeps no view, finding or command waiting.
    pub chat_apart: bool,

    // BOM (CycloneDX SBOM) state.
    pub bom_store: Option<BomStore>,
    /// Another number for each SBOM that was put in the place of one.
    pub bom_made: u64,
    pub bom_generated: bool,
    /// The components that `output` lists, when it lists those of the SBOM.
    pub components: Option<Components>,

    // Loaded analysis backend (rusi/golem/kosi/dosai/blint).
    pub backend: Option<Box<dyn Backend>>,

    // Non-atom mode flag (rust/go/dotnet/binary). Hides the summary panel,
    // leaving only the REPL and Output panels, with REPL at the bottom.
    pub non_atom: bool,
    /// Human-readable project language name, set for non-atom mode (e.g. "Rust", "Go", ".NET").
    pub project_language: Option<String>,
    /// Starter questions shown in the Output panel's empty state.
    pub starter_questions: Vec<StarterQuestion>,
    /// Hit-test rect for the starter questions list during render.
    pub starter_questions_area: Option<Rect>,
    /// Set when template starter questions are ready and the agent is enabled, asking
    /// the driver to spawn a one-shot LLM call that refines them into context-aware ones.
    pub starter_refine_pending: bool,
    /// True once an LLM refinement has been requested, so it only fires once per session.
    pub starter_refined: bool,
    /// Channel delivering LLM-refined starter questions from the background thread.
    pub starter_rx: Option<mpsc::Receiver<Vec<StarterQuestion>>>,
    /// Cancel flag for the refinement thread (flipped when the deadline passes).
    pub starter_cancel: Option<Arc<AtomicBool>>,
    /// Deadline after which a slow refinement is abandoned and templates are kept.
    pub starter_deadline: Option<std::time::Instant>,

    // Background startup tasks (cdxgen, atom, rusi) and initialisation phase.
    pub bg_progress: Arc<Mutex<Vec<BgTaskInfo>>>,
    pub init_phase: InitPhase,
    /// Whether the engine of a session that was ready was ended to save memory, and is being
    /// opened again.
    pub(crate) engine_slept: bool,
    /// Atom path to use once deferred init completes (set at the start).
    pub deferred_atom_path: Option<String>,
    /// Engine command path for deferred init.
    pub deferred_engine_cmd: Option<String>,
    /// A report that is there and is still to be read. The driver has a thread do it.
    pub(crate) to_read: Option<crate::startup::ReadJob>,
    /// The commands and views that wait for the analysis of a start.
    pub(crate) waiting: std::collections::VecDeque<Waiting>,
    /// Reports directory for deferred init.
    pub deferred_reports_dir: Option<String>,
    /// Project source root directory (used by the `:memory` command and other
    /// paths that need the real project root, not the atom file path).
    pub source_root: Option<String>,
    /// The removal that `:session` showed and `:session confirm` carries out.
    session_plan: Option<crate::session::plan::Plan>,

    /// What the rules found, shown in the Output panel while it has no other result.
    pub findings: Findings,
    /// The round of triage that goes through the findings, while there is one.
    pub round: Option<Box<crate::findings::Round>>,
    /// The counts of the findings of the kept runs, once they are read.
    pub trend: std::sync::Arc<crate::trend::Trend>,
    /// The page of the fixes of a finding, while it is open.
    pub fix: Option<Box<crate::fix::Page>>,
    /// The comparison of two reports, while it is open.
    pub compare: Option<Box<crate::compare::Page>>,
    /// The fuzz targets and runs, over the panels.
    pub fuzz: Option<Box<FuzzPage>>,
    /// The review of a change, while it is open.
    pub review: Option<Box<ReviewPage>>,
    /// The remarks that are being posted, also after their page was closed.
    pub posting: Option<Posting>,
    /// A text that the interface is to put on the clipboard.
    pub clipboard_request: Option<String>,
    /// The view that `v` goes on from.
    pub view: Option<View>,
    /// The searchable list of everything that can be done, while it is open.
    pub palette: Option<Palette>,
    /// The first line shown of the key overview, while it is open.
    pub help: Option<usize>,
    /// Whether a strip that names the open projects is above the session. The bar then leaves
    /// out the name of the project.
    pub under_strip: bool,
    /// Whether a key was pressed or the mouse was used.
    pub touched: bool,
    /// Called by the background threads when they have something for [`crate::driver::Driver::tick`].
    pub waker: Waker,
    /// The project that the session works on. Its threads and commands run in it, so that what
    /// another session opens changes nothing here.
    pub context: Arc<ProjectContext>,
    /// Whether the analysis that is shown is still about the code.
    pub analysis: Checking,
    /// The run of dep-scan and what it found.
    pub depscan: Depscan,
    /// The scan of the whole project that follows the one of the open analysis.
    pub(crate) whole: crate::findings::Whole,
    /// The findings that workflows of this session reported, which stay when the rules are applied
    /// again.
    pub(crate) from_workflows: Vec<crate::agent::finding::Finding>,
    /// What was asked of the interface as a whole, which [`crate::hub::Hub::act`] takes.
    pub requested: Option<crate::hub::Request>,
    /// Whether leaving was asked for once while there is something to lose.
    pub quit_asked: bool,
    /// The editor that the interface is to start.
    pub editor_request: Option<crate::findings::editor::EditorCommand>,
}

impl App {
    /// Do `work` for the project of this session.
    pub(crate) fn in_project<T>(&mut self, work: impl FnOnce(&mut App) -> T) -> T {
        let context = self.context.clone();
        context.run(|| work(self))
    }

    pub fn new(engine: Option<Arc<Mutex<Engine>>>, atom_path: String, summary: Summary, source_root: Option<String>) -> Self {
        App {
            engine,
            atom_path,
            summary,
            output: None,
            flows: None,
            table_filter: String::new(),
            table_filter_edit: false,
            table_sort: None,
            table_visible: Vec::new(),
            repl: Repl::default(),
            focus: Panel::Summary,
            summary_state: ListState::default(),
            output_state: ListState::default(),
            flow_state: ListState::default(),
            flow_visible: Vec::new(),
            show_subflows: false,
            hide_mitigated: false,
            pending: None,
            flow_cancel: None,
            result_rx: None,
            expanded_lines: HashSet::new(),
            explanations: Default::default(),
            flow_words: Default::default(),
            flow_detail_id: None,
            flow_work: FlowWork::default(),
            should_quit: false,
            status: String::new(),
            summary_rows_area: None,
            flow_rows_area: None,
            flow_detail_area: None,
            flow_words_area: None,
            agent_transcript_area: None,
            table_header_cells: Vec::new(),
            panel_rects: Vec::new(),
            repl_caret: None,
            last_click: None,
            asked: String::new(),
            chosen: None,
            result: 0,
            results: 0,
            history: History::default(),
            flow_pane: FlowPane::List,
            flow_row: 0,
            flow_code: None,
            flow_step_rows: Vec::new(),
            failure: None,
            detail: None,
            detail_source: None,
            highlights: Default::default(),
            detail_focused: false,
            detail_child_scroll: 0,
            detail_code_scroll: 0,
            detail_query_kind: None,
            detail_child_visible: 0,
            detail_code_visible: 0,
            detail_child_area: None,
            detail_code_area: None,
            flow_detail_scroll: 0,
            flow_detail_total: 0,
            flow_detail_visible: 0,
            non_atom: false,
            project_language: None,
            starter_questions: Vec::new(),
            starter_questions_area: None,
            starter_refine_pending: false,
            starter_refined: false,
            starter_rx: None,
            starter_cancel: None,
            starter_deadline: None,
            agent_enabled: false,
            model_in_use: None,
            chat: Chat::default(),
            parked: Vec::new(),
            away: false,
            chat_apart: false,
            bom_store: None,
            bom_made: 0,
            components: None,
            bom_generated: false,
            backend: None,
            bg_progress: Arc::new(Mutex::new(Vec::new())),
            init_phase: InitPhase::Ready,
            engine_slept: false,
            deferred_atom_path: None,
            deferred_engine_cmd: None,
            to_read: None,
            waiting: Default::default(),
            deferred_reports_dir: None,
            source_root,
            session_plan: None,
            findings: Findings::default(),
            round: None,
            trend: Default::default(),
            fix: None,
            compare: None,
            fuzz: None,
            review: None,
            posting: None,
            clipboard_request: None,
            view: None,
            palette: None,
            help: None,
            under_strip: false,
            touched: false,
            waker: Waker::default(),
            context: crate::shared::context::current_or_user(),
            analysis: Checking::default(),
            depscan: Depscan::default(),
            whole: Default::default(),
            from_workflows: Vec::new(),
            requested: None,
            quit_asked: false,
            editor_request: None,
        }
    }
}

pub(crate) fn contains(r: &Rect, col: u16, row: u16) -> bool {
    col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height
}

#[cfg(test)]
mod testing {
    use super::*;
    use crate::model::SummaryRow;

    pub fn app_with_labels(labels: &[&str]) -> App {
        let rows = labels
            .iter()
            .map(|l| SummaryRow { label: l.to_string(), count: 1 })
            .collect();
        App::new(
            None,
            "x.atom".into(),
            Summary { language: "C".into(), version: "1".into(), rows },
            None,
        )
    }

    #[allow(dead_code)] // shared fixture for future App-level tests
    pub fn test_app() -> App {
        App::new(None, "x.atom".into(), Summary::default(), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::testing::*;

    #[test]
    fn list_state_selection_is_bounded() {
        let mut s = ListState { visible: 3, ..Default::default() };
        s.up();
        assert_eq!(s.selected, 0);
        for _ in 0..10 {
            s.down(3);
        }
        assert_eq!(s.selected, 2);
    }

    #[test]
    fn list_state_scroll_follows_selection() {
        let mut s = ListState { visible: 2, ..Default::default() };
        for _ in 0..5 {
            s.down(10);
        }
        assert_eq!(s.selected, 5);
        assert!(s.scroll <= s.selected && s.selected < s.scroll + 2);
    }

    #[test]
    fn focus_cycles_through_three_panels() {
        let mut app = app_with_labels(&["Files"]);
        assert_eq!(app.focus, Panel::Summary);
        app.focus = app.focus.next(false);
        assert_eq!(app.focus, Panel::Output);
        app.focus = app.focus.next(false);
        assert_eq!(app.focus, Panel::Repl);
        app.focus = app.focus.next(false);
        assert_eq!(app.focus, Panel::Summary);
    }
}
