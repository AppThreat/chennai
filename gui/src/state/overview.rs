//! The state of the Overview section: what the core says about the project as a whole, and the
//! ways from it to the other sections.

use super::{Jobs, Project, Section, SectionState, State};
use chennai::agent::finding::Severity;
use chennai::overview::{Overview, of};
use rune::{TextEdit, Tx};

/// Counts and facts about the project, made again when the core changes.
#[derive(Default)]
pub struct OverviewState {
    pub facts: Overview,
}

impl OverviewState {
    fn update(&mut self, project: &Project) {
        let root = project.driver.app.findings.root().map(Into::into).or_else(|| project.root());
        self.facts = of(&project.driver.app, root.as_deref());
    }
}

impl SectionState for OverviewState {
    fn opened(&mut self, project: &mut Project, _jobs: &Jobs) {
        self.update(project);
    }

    fn refresh(&mut self, project: &mut Project, _jobs: &Jobs) {
        self.update(project);
    }

    fn shown(&mut self, project: &mut Project, _jobs: &Jobs) {
        self.update(project);
    }
}

impl State {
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
