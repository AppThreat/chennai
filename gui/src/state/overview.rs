//! The state of the Overview section: what the core says about the project as a whole, and the
//! ways from it to the other sections.

use super::{Jobs, Open, Section, SectionState, State};
use chennai::agent::finding::Severity;
use chennai::overview::{Overview, of};
use rune::{TextEdit, Tx};
use super::comparison::Side;
use super::workflows::Item;
use std::path::PathBuf;

/// Counts and facts about the project, made again when the core changes.
#[derive(Default)]
pub struct OverviewState {
    pub facts: Overview,
    /// A run of the chart over time that is to be compared once the list of runs has it.
    pub compare: Option<Wanted>,
}

/// A run and the one before it, by their folders.
#[derive(Debug, Clone)]
pub struct Wanted {
    pub kind: &'static str,
    pub run: PathBuf,
    pub before: PathBuf,
}

impl OverviewState {
    fn update(&mut self, project: &Open) {
        let root = project.driver.app.findings.root().map(Into::into).or_else(|| project.root());
        self.facts = of(&project.driver.app, root.as_deref());
    }
}

impl SectionState for OverviewState {
    fn opened(&mut self, project: &mut Open, _jobs: &Jobs) {
        self.update(project);
    }

    fn refresh(&mut self, project: &mut Open, _jobs: &Jobs) {
        self.update(project);
    }

    fn shown(&mut self, project: &mut Open, _jobs: &Jobs) {
        self.update(project);
    }
}

impl State {
    /// Show the comparison of the run in `run` with the one in `before`, on the Workflows page.
    pub fn compare_kept(&mut self, kind: &'static str, run: PathBuf, before: PathBuf, tx: &mut Tx) {
        self.overview.compare = Some(Wanted { kind, run, before });
        self.visit(Section::Workflows, tx);
        self.follow_compare(tx);
    }

    /// Open the comparison that was asked for, when the list of runs has its run.
    pub fn follow_compare(&mut self, tx: &mut Tx) {
        let Some(wanted) = &self.overview.compare else { return };
        let now = self.workflows_here().find(|w| w.folder == wanted.run).map(|w| Item::Now(w.number));
        let past = || self.workflows.past.iter().any(|p| p.folder == wanted.run).then(|| Item::Past(wanted.run.clone()));
        let Some(item) = now.or_else(past) else { return };
        let Some(wanted) = self.overview.compare.take() else { return };
        self.workflows.chosen = Some(item.clone());
        self.workflows.shown = None;
        match Side::of_folder(wanted.kind, &wanted.before) {
            Some(before) => self.open_since(item, before, tx),
            None => self.compare_run(item, tx),
        }
    }

    /// List the findings that have the words of `filter` and, with one, this severity.
    pub fn findings_where(&mut self, filter: &str, severity: Option<Severity>, tx: &mut Tx) {
        self.findings.filter = TextEdit::new(filter);
        let words = filter.to_string();
        self.command(tx, |app| {
            app.findings.set_severities(severity.into_iter().collect());
            app.findings.set_filter(&words);
        });
        self.go(Section::Findings);
        tx.scroll_to_instant("findings", 0.0, 0.0);
    }
}
