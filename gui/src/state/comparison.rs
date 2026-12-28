//! Comparing the report of a run with that of another: which runs have one, which is taken when
//! none is chosen, and how many findings a finished scan has that the one before it did not. What
//! differs is worked out by [`chennai::agent::diff`], on a thread.

use super::workflows::{Item, inside};
use super::{Section, State};
use chennai::agent::diff::{Diff, Entry, diff};
use chennai::agent::finding::Severity;
use chennai::agent::report::Report;
use chennai::hub::when;
use rune::{FileDialogOptions, Tx};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A report that can be compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    /// What it is, as it is listed.
    pub words: String,
    pub report: PathBuf,
    /// The run folder that the report must be inside of. A file that the user chose has none.
    folder: Option<PathBuf>,
}

impl Side {
    /// The report of the run of `kind` in `folder`, when it is one that can be compared.
    pub fn of_folder(kind: &str, folder: &Path) -> Option<Side> {
        Run::new(kind, folder).map(|run| Side::of_run(&run))
    }

    fn of_run(run: &Run) -> Side {
        Side { words: run.words.clone(), report: run.folder.join("report.json"), folder: Some(run.folder.clone()) }
    }

    fn is_there(&self) -> bool {
        match &self.folder {
            Some(folder) => inside(folder, &self.report).is_some(),
            None => self.report.is_file(),
        }
    }

    fn read(&self) -> Result<Report, String> {
        if !self.is_there() {
            return Err(format!("{}: there is no report.", self.words));
        }
        Report::read(&self.report).map(|(report, _)| report).map_err(|why| chennai::views::one_line(&why))
    }
}

/// A run whose report says what it found: a scan or an audit that is over.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    kind: String,
    words: String,
    folder: PathBuf,
    /// When it started, and its number among those of the same second.
    order: (String, u64),
}

impl Run {
    fn new(kind: &str, folder: &Path) -> Option<Run> {
        if !matches!(kind, "scan" | "audit") {
            return None;
        }
        let name = folder.file_name()?.to_string_lossy();
        let started: String = name.chars().take(15).collect();
        let number = name.rsplit('-').next().and_then(|n| n.parse().ok()).unwrap_or(0);
        let mut title = kind.to_string();
        title[..1].make_ascii_uppercase();
        let words = format!("{title}, {}", when(&name, chrono::Local::now().date_naive()));
        Some(Run { kind: kind.into(), words: chennai::views::one_line(&words), folder: folder.into(), order: (started, number) })
    }
}

/// The newest of `runs` of the same kind as `run` that started before it and has a report. It
/// looks at files.
fn before<'a>(run: &Run, runs: &'a [Run]) -> Option<&'a Run> {
    let earlier = runs.iter().filter(|r| r.kind == run.kind && r.order < run.order);
    earlier.filter(|r| Side::of_run(r).is_there()).max_by(|a, b| a.order.cmp(&b.order))
}

/// The list of the reports that the shown one can be compared with.
#[derive(Debug, Default)]
pub struct Picker {
    /// Nothing while they are looked for.
    pub sides: Option<Vec<Side>>,
}

pub struct Comparison {
    /// The run that is compared, whose findings are the new ones.
    pub new: Side,
    pub old: Option<Side>,
    /// Nothing while the reports are read.
    pub result: Option<Result<Arc<Diff>, String>>,
    /// Only findings of these severities are listed. None chosen lists all.
    pub severities: Vec<Severity>,
    pub unchanged_open: bool,
    pub picker: Option<Picker>,
    /// Tells a late answer apart.
    asked: u64,
}

impl Comparison {
    pub fn listed(&self, entry: &Entry) -> bool {
        self.severities.is_empty() || self.severities.contains(&entry.severity)
    }
}

/// What is known of the findings that a finished run has and the one before it had not.
#[derive(Debug, Clone)]
pub struct Since {
    /// The runs that the one before was looked for among, so that a list that has grown is
    /// looked at again.
    among: usize,
    /// How many are new, and what they were compared with. Nothing while it is read, or when
    /// there is nothing to compare with.
    pub found: Option<(usize, Side)>,
}

impl State {
    /// The scans and audits of the project that are over, of now and of earlier times.
    fn ended_runs(&self) -> Vec<Run> {
        let now = self.workflows_here().filter(|w| w.status.is_over());
        let now = now.filter_map(|w| Run::new(w.kind.name(), &w.folder));
        let past = self.workflows.past.iter().filter(|p| !p.running);
        now.chain(past.filter_map(|p| Run::new(p.kind(), &p.folder))).collect()
    }

    /// The run of `item`, when it is one whose report can be compared.
    fn run_to_compare(&self, item: &Item, runs: &[Run]) -> Option<Run> {
        let folder = self.folder_of(item)?;
        runs.iter().find(|r| r.folder == folder).cloned()
    }

    pub fn can_compare(&self, item: &Item) -> bool {
        self.run_to_compare(item, &self.ended_runs()).is_some()
    }

    /// Compare the run of `item` with the one of its kind before it, or ask which one to take
    /// when there is none.
    pub fn compare_run(&mut self, item: Item, tx: &mut Tx) {
        let runs = self.ended_runs();
        let Some(run) = self.run_to_compare(&item, &runs) else {
            self.toast("Only a finished scan or audit can be compared", tx);
            return;
        };
        let new = Side::of_run(&run);
        self.workflows.compare = Some(Comparison {
            new: new.clone(),
            old: None,
            result: None,
            severities: Vec::new(),
            unchanged_open: false,
            picker: None,
            asked: 0,
        });
        self.jobs.run(
            move || (new.is_there(), before(&run, &runs).map(Side::of_run), new),
            |s, (there, old, new), tx| {
                if s.workflows.compare.as_ref().is_none_or(|c| c.new != new || c.old.is_some()) {
                    return;
                }
                if !there {
                    s.workflows.compare = None;
                    s.toast("This run left no report to compare", tx);
                    return;
                }
                match old {
                    Some(old) => s.compare_with(old),
                    None => s.choose_other(),
                }
            },
        );
    }

    /// List the reports to compare with: the other runs, the report of the reports folder and a
    /// file that is chosen.
    pub fn choose_other(&mut self) {
        let Some(comparison) = &mut self.workflows.compare else { return };
        comparison.picker = Some(Picker::default());
        let new = comparison.new.clone();
        let mut runs = self.ended_runs();
        runs.sort_by(|a, b| b.order.cmp(&a.order));
        let saved = self.driver().map(|d| Side {
            words: "The report.json of the reports folder".into(),
            report: d.reports_dir().join("report.json"),
            folder: Some(d.reports_dir().to_path_buf()),
        });
        self.jobs.run(
            move || {
                let all = runs.iter().map(Side::of_run).chain(saved);
                all.filter(|s| s.report != new.report && s.is_there()).collect::<Vec<_>>()
            },
            |s, sides, _| {
                if let Some(picker) = s.workflows.compare.as_mut().and_then(|c| c.picker.as_mut()) {
                    picker.sides = Some(sides);
                }
            },
        );
    }

    /// Compare with `old`, which is read on a thread.
    pub fn compare_with(&mut self, old: Side) {
        self.workflows.compared += 1;
        let asked = self.workflows.compared;
        let Some(comparison) = &mut self.workflows.compare else { return };
        (comparison.old, comparison.result, comparison.picker) = (Some(old.clone()), None, None);
        comparison.asked = asked;
        let new = comparison.new.clone();
        self.jobs.run(
            move || Ok(Arc::new(diff(&old.read()?, &new.read()?))),
            move |s, result: Result<Arc<Diff>, String>, _| {
                if let Some(comparison) = s.workflows.compare.as_mut().filter(|c| c.asked == asked) {
                    comparison.result = Some(result);
                }
            },
        );
    }

    /// Ask for a report file to compare with.
    pub fn choose_report_file(&mut self, tx: &mut Tx) {
        let options = FileDialogOptions {
            title: "Choose a report.json".into(),
            directory: self.driver().map(|d| d.reports_dir().to_path_buf()).filter(|p| p.is_dir()),
            ..Default::default()
        }
        .filter("Report", &["json"]);
        tx.open_file(options, |s: &mut State, chosen, tx| match chosen {
            Ok(Some(path)) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                let words = chennai::views::one_line(&format!("The file {name}"));
                s.compare_with(Side { words, report: path, folder: None });
            }
            Ok(None) => {}
            Err(why) => s.toast(format!("No file can be chosen here: {why}"), tx),
        });
    }

    pub fn close_comparison(&mut self) {
        self.workflows.compare = None;
    }

    pub fn toggle_compared_severity(&mut self, severity: Severity) {
        if let Some(c) = &mut self.workflows.compare {
            match c.severities.iter().position(|s| *s == severity) {
                Some(at) => drop(c.severities.remove(at)),
                None => c.severities.push(severity),
            }
        }
    }

    pub fn toggle_unchanged(&mut self) {
        if let Some(c) = &mut self.workflows.compare {
            c.unchanged_open = !c.unchanged_open;
        }
    }

    /// Open a finding of the comparison: its page when the project has it, or else its place.
    pub fn open_compared(&mut self, fingerprint: &str, file: &str, line: Option<u32>, tx: &mut Tx) {
        let known = self.app().and_then(|a| a.findings.all.iter().find(|f| f.fingerprint == fingerprint));
        match known.map(|f| f.id.clone()) {
            Some(id) => self.show_finding(&id, tx),
            None if !file.is_empty() => {
                tx.blur();
                self.open_code(file, line);
            }
            None => self.toast("The report names no place for this finding", tx),
        }
    }

    /// Count the new findings of the chosen run, on a thread, when it is a finished scan or audit
    /// that is looked at.
    pub fn look_since(&mut self) {
        if self.section != Section::Workflows {
            return;
        }
        let Some(item) = self.chosen_workflow() else { return };
        let runs = self.ended_runs();
        let Some(run) = self.run_to_compare(&item, &runs) else { return };
        let among = runs.len();
        if self.workflows.since.get(&run.folder).is_some_and(|s| s.among == among) {
            return;
        }
        let folder = run.folder.clone();
        self.workflows.since.insert(folder.clone(), Since { among, found: None });
        self.jobs.run(
            move || {
                let old = Side::of_run(before(&run, &runs)?);
                let new = Side::of_run(&run).read().ok()?;
                Some((diff(&old.read().ok()?, &new).new.len(), old))
            },
            move |s, found, _| {
                if let Some(since) = s.workflows.since.get_mut(&folder) {
                    since.found = found;
                }
            },
        );
    }

    /// What is known of the new findings of the run of `item`.
    pub fn since_of(&self, item: &Item) -> Option<&(usize, Side)> {
        self.workflows.since.get(&self.folder_of(item)?)?.found.as_ref()
    }

    /// Open the comparison that a count of new findings is about.
    pub fn open_since(&mut self, item: Item, old: Side, tx: &mut Tx) {
        self.compare_run(item, tx);
        self.compare_with(old);
    }
}
