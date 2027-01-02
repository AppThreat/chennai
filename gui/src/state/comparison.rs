//! Comparing the report of a run with that of another: which runs have one, which is taken when
//! none is chosen, and how many findings a finished scan has that the one before it did not. What
//! differs is worked out by [`chennai::agent::diff`], on a thread.

use super::workflows::Item;
use super::{Section, State};
use chennai::agent::diff::{Diff, Entry, diff};
use chennai::agent::finding::Severity;
pub use chennai::compare::Side;
use chennai::compare::{Run, before};
use rune::{FileDialogOptions, Tx};
use std::sync::Arc;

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
        chennai::compare::lists(&self.severities, &entry.severity)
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
        if !self.words_are_saved(tx) {
            return;
        }
        let new = Side::of_run(&run);
        self.workflows.review = None;
        self.workflows.fuzz = None;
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
        let listed_for = new.clone();
        let runs = self.ended_runs();
        let reports = self.driver().map(|d| d.reports_dir().to_path_buf());
        self.jobs.run(
            move || chennai::compare::others(runs, reports.as_deref(), &new),
            move |s, sides, _| {
                // The comparison can have been closed and another opened since this was asked.
                let comparison = s.workflows.compare.as_mut().filter(|c| c.new == listed_for);
                if let Some(picker) = comparison.and_then(|c| c.picker.as_mut()) {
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
            move || chennai::compare::compare(&old, &new).map(Arc::new),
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
            Ok(Some(path)) => s.compare_with(Side::file(path)),
            Ok(None) => {}
            Err(why) => s.toast(format!("No file can be chosen here: {why}"), tx),
        });
    }

    pub fn close_comparison(&mut self) {
        self.workflows.compare = None;
    }

    pub fn toggle_compared_severity(&mut self, severity: Severity) {
        if let Some(c) = &mut self.workflows.compare {
            chennai::compare::toggle(&mut c.severities, severity);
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
