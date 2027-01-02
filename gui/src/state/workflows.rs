//! The state of the Workflows section: what runs and what ran for the project, which of it is
//! chosen, and the log or result that is read.

use super::comparison::{Comparison, Since};
use chennai::compare::inside;
use super::diff;
use super::{Section, State, review};
use chennai::agent::markdown::visible;
use chennai::findings::read_code;
use chennai::hub::workflow::{self, Kind};
use chennai::hub::{Hub, Past, Start, Workflow};
use rune::{TextEdit, Tx};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The most of a patch or a report that is read.
/// The largest patch file that is read, and can be copied.
const MOST: u64 = 16 << 20;
/// The end of a log that is read.
const TAIL: u64 = 256 << 10;

/// A workflow of the list: one of this window, or the folder of an earlier run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Now(u32),
    Past(PathBuf),
}

/// What is asked before an audit or a question.
#[derive(Default)]
pub struct Ask {
    pub audit: bool,
    /// The objective of the audit, or the question.
    pub text: TextEdit,
    /// The most tokens of the audit, when it is given.
    pub budget: TextEdit,
}

impl Ask {
    /// The budget that is typed, if any, or nothing when it is not a number.
    pub fn budget(&self) -> Option<Option<u64>> {
        let typed = self.budget.text.trim().replace([',', '_'], "");
        if typed.is_empty() { Some(None) } else { typed.parse().ok().map(Some) }
    }

    pub fn ready(&self) -> bool {
        if self.audit { self.budget().is_some() } else { !self.text.text.trim().is_empty() }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Content {
    Text(Vec<String>),
    Patch(Patch),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Patch {
    /// The files that it changes, as they are drawn.
    pub files: Vec<diff::File>,
    /// What was found out about it.
    pub notes: Vec<String>,
    /// The patch as its files are written.
    all: String,
    /// Why it cannot be copied as it is, if it cannot.
    pub refused: Option<String>,
    /// Whether it holds characters that are not seen as what they are.
    pub odd: bool,
}

/// A log or a result that is shown.
#[derive(Debug, Clone)]
pub struct Shown {
    pub title: String,
    pub item: Item,
    /// Nothing while it is read.
    pub content: Option<Arc<Content>>,
    /// The file of a patch that is shown.
    pub file: usize,
}

#[derive(Default)]
pub struct WorkflowsState {
    pub chosen: Option<Item>,
    /// The runs of earlier times.
    pub past: Arc<Vec<Past>>,
    /// How many runs had ended when the earlier ones were listed.
    listed: Option<usize>,
    pub ask: Option<Ask>,
    pub shown: Option<Shown>,
    /// Counts what was asked to be shown, so that a late answer is told apart.
    asked: u64,
    /// When the times of the running ones are drawn again.
    pub ticking: Option<f64>,
    /// The comparison of two reports, which takes the place of the page while it is open.
    pub compare: Option<Comparison>,
    /// Counts the comparisons that were asked for.
    pub(super) compared: u64,
    /// The new findings of finished runs, by their folders.
    pub(super) since: HashMap<PathBuf, Since>,
    /// The fuzz targets and runs, which take the place of the page while they are open.
    pub fuzz: Option<super::fuzz::Fuzzing>,
    pub ask_review: Option<review::Ask>,
    /// The review that is read, which takes the place of the page while it is open.
    pub review: Option<review::Reading>,
    /// Counts what was asked for reviews.
    pub(super) reviews_asked: u64,
}

fn lines(folder: &Path, path: &Path) -> Vec<String> {
    let name = path.strip_prefix(folder).unwrap_or(path).to_string_lossy();
    read_code(folder, &name).unwrap_or_else(|why| vec![why])
}

/// The end of the log of the run in `folder`.
fn log(folder: &Path) -> Content {
    let read = || -> std::io::Result<(bool, String)> {
        let Some(path) = inside(folder, &folder.join(workflow::LOG)) else { return Ok((false, String::new())) };
        let mut file = std::fs::File::open(path)?;
        let length = file.metadata()?.len();
        file.seek(SeekFrom::Start(length.saturating_sub(TAIL)))?;
        let mut bytes = Vec::new();
        file.take(TAIL).read_to_end(&mut bytes)?;
        Ok((length > TAIL, String::from_utf8_lossy(&bytes).into_owned()))
    };
    let out = match read() {
        Ok((cut, text)) => {
            let mut out: Vec<String> = cut.then(|| "(the beginning of the log is left out)".to_string()).into_iter().collect();
            out.extend(text.lines().skip(usize::from(cut)).map(|l| {
                let line: String = l.chars().take(1000).collect();
                visible(&line.replace('\t', "    "))
            }));
            if out.is_empty() {
                out.push("Nothing was printed.".into());
            }
            out
        }
        Err(e) => vec![format!("The log could not be read: {e}.")],
    };
    Content::Text(out)
}

/// What the run in `folder` made: the diffs of a patch, or else its report.
fn result(folder: &Path) -> Content {
    let files = workflow::results(folder);
    let patches: Vec<&PathBuf> = files.iter().filter(|p| p.extension().is_some_and(|e| e == "patch")).collect();
    if patches.is_empty() {
        let first = files.iter().find(|p| !p.ends_with(workflow::LOG));
        return match first {
            Some(path) => Content::Text(lines(folder, path)),
            None => Content::Text(vec!["The run left no result. Its log says what happened.".into()]),
        };
    }
    let read: Vec<_> = patches.iter().filter_map(|path| inside(folder, path)).map(|path| whole(&path)).collect();
    let mut refused = None;
    let mut all = String::new();
    let mut diffs = Vec::new();
    for bytes in read {
        let text = match bytes {
            Ok(bytes) => String::from_utf8(bytes).unwrap_or_else(|e| {
                refused = Some("It is not UTF-8 text, so the clipboard cannot hold it as it is.".to_string());
                String::from_utf8_lossy(e.as_bytes()).into_owned()
            }),
            Err(why) => {
                refused = Some(why);
                continue;
            }
        };
        if !all.is_empty() && !all.ends_with('\n') {
            all.push('\n');
        }
        all.push_str(&text);
        diffs.extend(diff::parse(&text));
    }
    let odd = diff::holds_hidden(&all);
    let notes = files.iter().filter(|p| p.ends_with("patches.md")).flat_map(|p| lines(folder, p)).flat_map(|l| wrapped(&l, 80)).collect();
    Content::Patch(Patch { files: diffs, notes, all, refused, odd })
}

/// All of a patch file, which is copied as it is or not at all.
fn whole(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(MOST + 1).read_to_end(&mut bytes));
    read.map_err(|e| format!("The patch could not be read: {e}."))?;
    if bytes.len() as u64 > MOST {
        return Err(format!("A file of the patch is larger than {} MiB.", MOST / 1024 / 1024));
    }
    Ok(bytes)
}

/// A line of words as lines of at most `width` characters, broken between words where it can be.
fn wrapped(line: &str, width: usize) -> Vec<String> {
    let (mut out, mut last) = (Vec::new(), String::new());
    for word in line.split(' ') {
        if !last.is_empty() && last.chars().count() + word.chars().count() >= width {
            out.push(std::mem::take(&mut last));
        }
        if !last.is_empty() {
            last.push(' ');
        }
        last.push_str(word);
    }
    out.push(last);
    out
}

/// The part of the report of the run in `folder` that says what it looked at and what not.
fn coverage(folder: &Path) -> Content {
    let report = lines(folder, &folder.join("report.md"));
    let mut part = report.iter().skip_while(|l| l.trim_end() != "## Coverage").peekable();
    let Some(head) = part.next() else {
        return Content::Text(vec!["The report of this run has no Coverage part.".into()]);
    };
    let rest = part.take_while(|l| !l.starts_with("## "));
    Content::Text(std::iter::once(head).chain(rest).flat_map(|l| wrapped(l, 80)).collect())
}

/// Show `folder` in the file manager of the system.
pub fn open_folder(folder: &Path) -> Result<(), String> {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer"
    } else {
        "xdg-open"
    };
    let path = chennai::shared::programs::on_path(program).ok_or_else(|| format!("{program} is not on PATH"))?;
    let mut child = std::process::Command::new(path).arg(folder).spawn().map_err(|e| format!("{program}: {e}"))?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

impl State {
    /// The workflows of the project on screen, in the order in which they were asked for.
    pub fn workflows_here(&self) -> impl DoubleEndedIterator<Item = &Workflow> {
        let id = self.shown;
        self.hub.workflows().iter().filter(move |w| Some(w.session) == id)
    }

    pub fn workflow(&self, number: u32) -> Option<&Workflow> {
        self.hub.workflows().iter().find(|w| w.number == number)
    }

    /// The list from the top: what runs, what waits, what ended here and what ran earlier.
    pub fn workflow_items(&self) -> Vec<Item> {
        use chennai::hub::Status;
        let here = || self.workflows_here();
        let going = here().filter(|w| matches!(w.status, Status::Running | Status::Stopping));
        let queued = here().filter(|w| w.status == Status::Queued);
        let over = here().rev().filter(|w| w.status.is_over());
        let now = going.chain(queued).chain(over).map(|w| Item::Now(w.number));
        let past = self.workflows.past.iter().map(|p| Item::Past(p.folder.clone()));
        now.chain(past).collect()
    }

    /// The workflow that is chosen, or else the first of the list.
    pub fn chosen_workflow(&self) -> Option<Item> {
        let items = self.workflow_items();
        let chosen = self.workflows.chosen.as_ref().filter(|c| items.contains(c)).cloned();
        chosen.or_else(|| items.first().cloned())
    }

    /// Queue a workflow of the project on screen. Returns whether it was taken.
    pub fn start_workflow(&mut self, what: Start, tx: &mut Tx) -> bool {
        self.started(true, |hub, at| hub.start(at, what), tx)
    }

    /// Start what `start` asks of the hub, and say so unless the caller says something of its
    /// own.
    fn started(
        &mut self,
        told: bool,
        start: impl FnOnce(&mut Hub, usize) -> Result<String, String>,
        tx: &mut Tx,
    ) -> bool {
        let Some(at) = self.index() else { return false };
        match start(&mut self.hub, at) {
            Ok(_) => {
                let newest = self.workflows_here().next_back().map(|w| (w.number, w.kind.name(), w.status));
                if let Some((number, name, status)) = newest {
                    self.workflows.chosen = Some(Item::Now(number));
                    self.workflows.shown = None;
                    // The list shows it, unless words of a review would be lost for that.
                    self.workflows.review.take_if(|r| !r.has_unsaved_words());
                    // The page of the fuzz runs shows its own, and hides the others.
                    self.workflows.fuzz.take_if(|_| name != "fuzz");
                    let how = match status {
                        chennai::hub::Status::Queued => "is queued",
                        _ => "started",
                    };
                    // The list of this section shows it already.
                    if told && self.section != Section::Workflows {
                        self.toast(format!("The {name} {how}"), tx);
                    }
                }
                self.tick(tx);
                true
            }
            Err(why) => {
                self.toast(why, tx);
                false
            }
        }
    }

    /// A patch for each of the ticked findings, or for the chosen one.
    pub fn patch_findings(&mut self, tx: &mut Tx) {
        let ids = self.app().map(|a| self.findings.subjects(a)).unwrap_or_default();
        if ids.is_empty() {
            self.toast("Choose or tick a finding first", tx);
            return;
        }
        self.compare = false;
        // Each is a run of a model, so several are asked about first. Without a model the hub says
        // why none starts.
        if ids.len() > 1 && self.hub.template().config.enabled {
            let hidden = self.app().map_or(0, |a| self.findings.hidden(a, &ids));
            self.patching = Some((ids, hidden));
            return;
        }
        self.patch(ids, tx);
    }

    /// Start the patches that were asked about.
    pub fn start_patches(&mut self, tx: &mut Tx) {
        if let Some((ids, _)) = self.patching.take() {
            self.patch(ids, tx);
        }
    }

    fn patch(&mut self, ids: Vec<String>, tx: &mut Tx) {
        // The runs are listed where this goes to.
        if self.started(false, |hub, at| hub.patch(at, &ids), tx) {
            self.go(Section::Workflows);
        }
    }

    /// Ask for the objective of an audit, or for a question.
    pub fn ask_workflow(&mut self, audit: bool, tx: &mut Tx) {
        let mut ask = Ask { audit, ..Default::default() };
        ask.text.focused = true;
        self.workflows.ask = Some(ask);
        tx.focus("ask-text", false);
    }

    pub fn start_asked(&mut self, tx: &mut Tx) {
        let Some(ask) = &self.workflows.ask else { return };
        if !ask.ready() {
            return;
        }
        let text = ask.text.text.trim().to_string();
        let what = match ask.audit {
            true => Start::Audit { objective: (!text.is_empty()).then_some(text), token_budget: ask.budget().flatten() },
            false => Start::Question(text),
        };
        // What was typed stays when it cannot start.
        if self.start_workflow(what, tx) {
            self.workflows.ask = None;
        }
    }

    pub fn stop_workflow(&mut self, number: u32, tx: &mut Tx) {
        self.hub.stop(number);
        self.tick(tx);
    }

    pub fn remove_workflow(&mut self, number: u32, tx: &mut Tx) {
        if self.hub.remove(number) {
            if self.workflows.chosen == Some(Item::Now(number)) {
                self.workflows.chosen = None;
                self.workflows.shown = None;
            }
            // Its folder is listed with the earlier runs from here on.
            self.workflows.listed = None;
            self.list_past();
            self.tick(tx);
        }
    }

    pub fn run_again(&mut self, number: u32, tx: &mut Tx) {
        match self.hub.again(number) {
            Ok(()) => {
                let newest = self.workflows_here().next_back().map(|w| w.number);
                self.workflows.chosen = newest.map(Item::Now);
                self.workflows.shown = None;
                self.tick(tx);
            }
            Err(why) => self.toast(why, tx),
        }
    }

    pub fn choose_workflow(&mut self, item: Item) {
        if self.workflows.chosen.as_ref() != Some(&item) {
            self.workflows.shown = None;
        }
        self.workflows.chosen = Some(item);
        self.look_since();
    }

    pub fn move_workflow(&mut self, by: isize, tx: &mut Tx) {
        let items = self.workflow_items();
        let chosen = self.chosen_workflow();
        let Some(at) = items.iter().position(|i| Some(i) == chosen.as_ref()) else { return };
        let to = at.saturating_add_signed(by).min(items.len() - 1);
        self.choose_workflow(items[to].clone());
        tx.scroll_into_view_in("workflow-list", crate::views::workflows::row_key(&items[to]));
    }

    /// The folder of a run.
    pub fn folder_of(&self, item: &Item) -> Option<PathBuf> {
        match item {
            Item::Now(number) => self.workflow(*number).map(|w| w.folder.clone()),
            Item::Past(folder) => Some(folder.clone()),
        }
    }

    fn show_run(&mut self, item: Item, title: &str, read: fn(&Path) -> Content) {
        let Some(folder) = self.folder_of(&item) else { return };
        self.workflows.asked += 1;
        let asked = self.workflows.asked;
        self.workflows.shown = Some(Shown { title: title.into(), item, content: None, file: 0 });
        self.jobs.run(
            move || read(&folder),
            move |s, content, _| {
                if s.workflows.asked == asked
                    && let Some(shown) = &mut s.workflows.shown
                {
                    shown.content = Some(Arc::new(content));
                }
            },
        );
    }

    pub fn open_log(&mut self, item: Item) {
        self.show_run(item, "Log", log);
    }

    /// What a run covered, which is what a partial one is read for.
    pub fn open_coverage(&mut self, item: Item) {
        self.show_run(item, "Coverage", coverage);
    }

    /// Open what an ended run made: findings and components in their sections, the rest here.
    pub fn open_result(&mut self, item: Item, tx: &mut Tx) {
        if self.is_review(&item) {
            self.open_review(&item);
            return;
        }
        if let Item::Now(number) = &item
            && let Some(w) = self.workflow(*number)
            && w.taken
        {
            match w.kind {
                Kind::Scan | Kind::Audit { .. } => return self.go(Section::Findings),
                Kind::Bom => {
                    self.go(Section::Components);
                    self.tick(tx);
                    return;
                }
                // What it found is on the page of the runs. What one input did is in the log.
                Kind::Fuzz(ref job) if job.reports() => return self.open_fuzz(tx),
                _ => {}
            }
        }
        self.show_run(item, "Result", result);
    }

    pub fn open_run_folder(&mut self, item: &Item, tx: &mut Tx) {
        let Some(folder) = self.folder_of(item) else { return };
        if let Err(why) = (self.opener)(&folder) {
            self.toast(why, tx);
        }
    }

    /// Put the diff of a file of the patch that is shown on the clipboard, or all of them.
    pub fn copy_patch(&mut self, all: bool, tx: &mut Tx) {
        let Some(shown) = &self.workflows.shown else { return };
        let Some(content) = &shown.content else { return };
        let (text, words) = match content.as_ref() {
            Content::Patch(patch) if patch.refused.is_some() => return,
            Content::Patch(patch) if all => (patch.all.clone(), "Copied the whole patch"),
            Content::Patch(patch) => {
                (patch.files.get(shown.file).map(|f| f.text.clone()).unwrap_or_default(), "Copied the diff of the file")
            }
            Content::Text(lines) => (lines.join("\n"), "Copied the text"),
        };
        if !text.is_empty() {
            tx.copy(text);
            self.toast(words, tx);
        }
    }

    /// Have the earlier runs of the project read again, when more runs ended since.
    pub fn list_past(&mut self) {
        let ended = self.workflows_here().filter(|w| w.status.is_over()).count();
        let Some(at) = self.index() else { return };
        if self.workflows.listed == Some(ended) || self.driver().is_none() {
            return;
        }
        self.workflows.listed = Some(ended);
        self.hub.load_past(at);
    }

    /// Show the earlier runs that have been read. A run of now is not one of them.
    pub fn take_past(&mut self) {
        let Some(at) = self.index() else { return };
        let past = self.hub.past(at);
        if *self.workflows.past != past {
            self.workflows.past = Arc::new(past);
        }
    }

    /// Draw the times of the running workflows again in a second, while they are looked at.
    pub fn tick_times(&mut self, tx: &mut Tx) {
        let running = self.section == Section::Workflows && self.workflows_here().any(|w| !w.status.is_over());
        if running && self.workflows.ticking.is_none() {
            let at = tx.clock() + 1.0;
            self.workflows.ticking = Some(at);
            tx.wake_at(at);
        }
    }
}
