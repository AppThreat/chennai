//! The state of the Findings section: the rows of the list, which findings are ticked, the code
//! of the chosen step and the finding in words. What is listed, chosen and decided is the core's.

use super::source::CodePane;
use crate::views::code;
use super::{Jobs, Open, SectionState, State};
use chennai::agent::explain::{self, explanation};
use chennai::agent::finding::{Finding, Severity};
use chennai::agent::triage::Triage;
use chennai::app::App;
use chennai::findings::{Choice, Grouping, markdown_of, per_file, plain_title};
use rune::{TextEdit, Tx};
use std::collections::BTreeSet;
use std::sync::Arc;

pub use chennai::findings::per_file::SEVERITIES;

pub const GROUPINGS: [Grouping; 4] = [Grouping::Severity, Grouping::File, Grouping::Cwe, Grouping::Call];

/// A row of the list.
#[derive(Debug, Clone, PartialEq)]
pub enum Row {
    Heading { key: String, title: String, count: usize },
    /// A finding, as an index into the core's findings.
    Finding { at: usize, id: String },
    /// What the scan left out or could not look at.
    Note { key: String, text: String },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Path,
    Explanation,
    Evidence,
}

/// A finding with the decision about it.
#[derive(Debug, Clone, PartialEq)]
struct About {
    id: String,
    decision: Option<Triage>,
}

/// Why findings are dismissed, while it is typed.
#[derive(Default)]
pub struct Reason {
    pub text: TextEdit,
    /// The findings that were meant when the question was opened.
    pub about: Vec<String>,
    /// The digest of the code of each of them at that time.
    pub code: Vec<Option<String>>,
}

#[derive(Default)]
pub struct FindingsState {
    pub rows: Arc<Vec<Row>>,
    /// The findings that are ticked, to be decided about together.
    pub ticked: BTreeSet<String>,
    pub filter: TextEdit,
    pub tab: Tab,
    /// Whether the menu of further actions is open.
    pub more: bool,
    /// The file of the chosen step.
    pub doc: CodePane,
    /// The finding in words, with the id it is about.
    pub explanation: Option<(String, Arc<Vec<explain::Line>>)>,
    /// What [`Self::explanation`] was made from, and what is being put into words. The words tell
    /// the decision, so another decision asks for them again.
    explained: Option<About>,
    explaining: Option<About>,
    /// The question for the reason of a dismissal, while it is open.
    pub reason: Option<Reason>,
    /// How many findings of each of [`SEVERITIES`] are open.
    pub counts: [usize; 5],
}

/// The names of the files that the sinks of two findings are in can be the same, so a heading
/// shows the whole place.
fn place(finding: &Finding) -> String {
    let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
    format!("{}{line}", finding.sink.file)
}

fn heading(finding: &Finding, grouping: Grouping) -> String {
    match grouping {
        Grouping::Call => place(finding),
        Grouping::File => finding.sink.file.clone(),
        Grouping::Cwe => match &finding.cwe {
            Some(cwe) => format!("{cwe} {}", plain_title(&finding.title)),
            None => plain_title(&finding.title),
        },
        Grouping::Severity => format!("{:?}", finding.severity),
    }
}

fn rows(app: &App) -> Vec<Row> {
    let findings = &app.findings;
    let visible: Vec<usize> = findings.visible.iter().copied().filter(|i| *i < findings.all.len()).collect();
    let open = findings.visible_open().min(visible.len());
    let mut out = Vec::new();
    let push_groups = |indexes: &[usize], out: &mut Vec<Row>| {
        let mut start = 0;
        while start < indexes.len() {
            let first = &findings.all[indexes[start]];
            let count = indexes[start..]
                .iter()
                .take_while(|i| findings.grouping.same(first, &findings.all[**i]))
                .count();
            out.push(Row::Heading {
                key: format!("g-{}-{}", out.len(), first.id),
                title: heading(first, findings.grouping),
                count,
            });
            for &at in &indexes[start..start + count] {
                out.push(Row::Finding { at, id: findings.all[at].id.clone() });
            }
            start += count;
        }
    };
    push_groups(&visible[..open], &mut out);
    if open < visible.len() {
        out.push(Row::Heading { key: "aside".into(), title: "Set aside".into(), count: visible.len() - open });
        for &at in &visible[open..] {
            out.push(Row::Finding { at, id: findings.all[at].id.clone() });
        }
    }
    if findings.has_notes() {
        let mut notes = findings.left_out.clone();
        if !findings.complete {
            notes.insert(0, "The scan is not complete: some of the code or some paths were not looked at.".into());
        }
        out.push(Row::Heading { key: "notes".into(), title: "Left out".into(), count: notes.len() });
        out.extend(notes.into_iter().enumerate().map(|(i, text)| Row::Note { key: format!("note-{i}"), text }));
    }
    out
}

impl FindingsState {
    /// Bring the list, the code and the words in line with the core.
    pub fn update(&mut self, project: &mut Open, jobs: &Jobs) {
        // Another finding can be chosen elsewhere in the window while a round of triage goes on.
        project.driver.app.triage_return();
        let list = rows(&project.driver.app);
        self.counts = per_file::severities(&project.driver.app.findings.all);
        if *self.rows != list {
            self.rows = Arc::new(list);
        }
        self.ticked.retain(|id| project.driver.app.findings.all.iter().any(|f| f.id == *id));
        self.read(project, jobs);
        if self.tab == Tab::Explanation {
            self.explain(project, jobs);
        }
    }

    /// Have the file of the chosen step read, when it is not the one that is shown.
    fn read(&mut self, project: &mut Open, jobs: &Jobs) {
        let Some(place) = project.driver.app.findings.place() else {
            self.doc = CodePane::default();
            return;
        };
        let root = project.driver.app.findings.root().map(Into::into).or_else(|| project.root());
        self.doc.read(&place.file, root, jobs, |s| &mut s.findings.doc);
    }

    /// Have the chosen finding put into words. It reads files of the project.
    pub fn explain(&mut self, project: &mut Open, jobs: &Jobs) {
        let Some(finding) = project.driver.app.selected_finding() else { return };
        let about = About { id: finding.id.clone(), decision: finding.triage.clone() };
        if self.explained.as_ref() == Some(&about) {
            // What was asked for meanwhile is not wanted any more.
            self.explaining = None;
            return;
        }
        if self.explaining.as_ref() == Some(&about) {
            return;
        }
        let finding = finding.clone();
        self.explaining = Some(about.clone());
        let root = project.driver.app.findings.root().map(|r| r.to_string_lossy().into_owned()).or_else(|| {
            project.driver.source_root().map(String::from)
        });
        jobs.run(
            move || {
                let how = "Accept, Dismiss and Postpone above record your decision.";
                explanation(&finding, root.as_deref(), how)
            },
            |s, words, _| {
                // Another finding or decision may have been asked for meanwhile.
                if s.findings.explaining.as_ref() == Some(&about) {
                    s.findings.explaining = None;
                    s.findings.explanation = Some((about.id.clone(), Arc::new(words)));
                    s.findings.explained = Some(about);
                }
            },
        );
    }

    /// The findings that a decision is about: the ticked ones, or else the chosen one. A ticked
    /// finding that the filter hides is one of them.
    pub fn subjects(&self, app: &App) -> Vec<String> {
        if self.ticked.is_empty() {
            app.selected_finding().map(|f| f.id.clone()).into_iter().collect()
        } else {
            // In the order of the list, and after those the hidden ones.
            let listed = app.findings.visible.iter().filter_map(|i| app.findings.all.get(*i));
            let mut ids: Vec<String> = listed.filter(|f| self.ticked.contains(&f.id)).map(|f| f.id.clone()).collect();
            let shown: BTreeSet<&String> = ids.iter().collect();
            let hidden: Vec<String> = self.ticked.iter().filter(|id| !shown.contains(id)).cloned().collect();
            ids.extend(hidden);
            ids
        }
    }

    /// How many of the findings `ids` the list does not show.
    pub fn hidden(&self, app: &App, ids: &[String]) -> usize {
        let listed = app.findings.visible.iter().filter_map(|i| app.findings.all.get(*i));
        let listed: BTreeSet<&str> = listed.map(|f| f.id.as_str()).collect();
        ids.iter().filter(|id| !listed.contains(id.as_str())).count()
    }

    /// Tick or untick every finding between the chosen one and `id`.
    pub fn tick_to(&mut self, app: &App, id: &str) {
        let listed: Vec<&str> =
            app.findings.visible.iter().filter_map(|i| app.findings.all.get(*i)).map(|f| f.id.as_str()).collect();
        let at = |id: &str| listed.iter().position(|f| *f == id);
        let chosen = app.selected_finding().and_then(|f| at(&f.id));
        let (Some(from), Some(to)) = (chosen, at(id)) else { return };
        self.ticked.extend(listed[from.min(to)..=from.max(to)].iter().map(|id| id.to_string()));
    }
}

impl SectionState for FindingsState {
    fn opened(&mut self, project: &mut Open, jobs: &Jobs) {
        let app = &mut project.driver.app;
        app.findings.code_elsewhere = true;
        app.findings.set_grouping(Grouping::Severity);
        self.update(project, jobs);
    }

    fn refresh(&mut self, project: &mut Open, jobs: &Jobs) {
        self.update(project, jobs);
    }
}

impl State {
    /// Scroll to the chosen step, if that was asked for and its code is there.
    pub fn centre_code(&mut self, now: f64, tx: &mut Tx) -> bool {
        if !self.findings.doc.due(now) {
            return false;
        }
        let Some(place) = self.app().and_then(|a| a.findings.place()) else { return false };
        if self.findings.doc.as_ref().is_none_or(|d| d.file != place.file) {
            return false;
        }
        self.findings.doc.scrolled();
        if let Some(app) = self.app() {
            tx.scroll_into_view_in("path", format!("step-{}", app.findings.places.selected));
        }
        if let Some(line) = place.line {
            tx.scroll_center_in_instant(code::KEY, code::line_key(line));
        }
        true
    }

    /// Choose a finding of the list, which shows its path and code.
    pub fn select_finding(&mut self, id: &str, tx: &mut Tx) {
        let Some(mut project) = self.hub.project(self.shown) else { return };
        project.driver.app.findings.pick(id);
        self.findings.update(&mut project, &self.jobs);
        self.visited();
        self.findings.doc.center(tx);
        tx.scroll_into_view_in("findings", id.to_string());
    }

    /// Choose the finding `by` rows below or above the chosen one.
    pub fn move_finding(&mut self, by: isize, tx: &mut Tx) {
        let Some(app) = self.app() else { return };
        let listed = &app.findings.visible;
        if listed.is_empty() {
            return;
        }
        let at = app.findings.list.selected.saturating_add_signed(by).min(listed.len() - 1);
        let Some(id) = listed.get(at).and_then(|i| app.findings.all.get(*i)).map(|f| f.id.clone()) else { return };
        self.select_finding(&id, tx);
    }

    /// Choose a step of the path.
    pub fn select_step(&mut self, step: usize, tx: &mut Tx) {
        let Some(mut project) = self.hub.project(self.shown) else { return };
        let findings = &mut project.driver.app.findings;
        let count = findings.places_of_selected().len();
        if count == 0 {
            return;
        }
        findings.places.selected = step.min(count - 1);
        findings.sync();
        self.findings.update(&mut project, &self.jobs);
        self.findings.doc.center(tx);
    }

    pub fn move_step(&mut self, by: isize, tx: &mut Tx) {
        let Some(app) = self.app() else { return };
        self.select_step(app.findings.places.selected.saturating_add_signed(by), tx);
    }

    pub fn tick_finding(&mut self, id: &str) {
        if !self.findings.ticked.remove(id) {
            self.findings.ticked.insert(id.to_string());
        }
    }

    /// Show only the findings of the severities that are switched on, or all without any.
    pub fn toggle_severity(&mut self, severity: Severity, tx: &mut Tx) {
        let Some(app) = self.app() else { return };
        let mut wanted = app.findings.severities.clone();
        match wanted.iter().position(|s| *s == severity) {
            Some(at) => drop(wanted.remove(at)),
            None => wanted.push(severity),
        }
        self.command(tx, |app| app.findings.set_severities(wanted));
        tx.scroll_to_instant("findings", 0.0, 0.0);
    }

    pub fn filter_findings(&mut self, tx: &mut Tx) {
        let text = self.findings.filter.text.clone();
        self.command(tx, |app| app.findings.set_filter(&text));
        tx.scroll_to_instant("findings", 0.0, 0.0);
    }

    pub fn group_findings(&mut self, grouping: Grouping, tx: &mut Tx) {
        self.command(tx, |app| app.findings.set_grouping(grouping));
        tx.scroll_to_instant("findings", 0.0, 0.0);
    }

    /// Accept, dismiss or postpone the ticked findings, or the chosen one.
    pub fn decide(&mut self, choice: Choice, tx: &mut Tx) {
        let Some(app) = self.app() else { return };
        let ids = self.findings.subjects(app);
        self.decide_about(&ids, choice, tx);
    }

    fn decide_about(&mut self, ids: &[String], choice: Choice, tx: &mut Tx) {
        if ids.is_empty() {
            return;
        }
        self.command(tx, |app| app.decide_findings(ids, choice));
        self.findings.ticked.retain(|id| !ids.contains(id));
        self.findings.doc.center(tx);
    }

    pub fn undo(&mut self, tx: &mut Tx) {
        self.command(tx, |app| app.undo_decision());
        self.findings.doc.center(tx);
    }

    /// Dismiss for the reason that was typed, when there is one.
    pub fn dismiss_with_reason(&mut self, tx: &mut Tx) {
        let Some(typed) = self.findings.reason.as_ref() else { return };
        let (reason, about) = (typed.text.text.trim().to_string(), typed.about.clone());
        let code = typed.code.clone();
        if reason.is_empty() {
            return;
        }
        self.findings.reason = None;
        // A new analysis can have arrived while the reason was typed.
        let same = self.app().is_some_and(|app| {
            let still = |(id, code): (&String, &Option<String>)| {
                app.findings.all.iter().any(|f| f.id == *id && f.code_digest == *code)
            };
            let of_round = app.round.as_ref().is_none_or(|r| about.iter().map(String::as_str).eq(r.current()));
            of_round && about.iter().zip(&code).all(still)
        });
        if !same {
            self.toast("Nothing was dismissed: a finding is gone or its code changed since you were asked", tx);
            return;
        }
        if self.in_triage() {
            self.triage(tx, |app| {
                app.findings.asking = Some(reason);
                app.triage_dismiss();
            });
        } else {
            self.decide_about(&about, Choice::Dismiss(reason), tx);
        }
    }

    pub fn show_tab(&mut self, tab: Tab, tx: &mut Tx) {
        self.findings.tab = tab;
        let Some(mut project) = self.hub.project(self.shown) else { return };
        self.findings.update(&mut project, &self.jobs);
        if tab == Tab::Path {
            self.findings.doc.center(tx);
        }
    }

    pub fn open_editor(&mut self, tx: &mut Tx) {
        self.command(tx, |app| {
            // The core opens the place of the findings view, which is on screen here.
            app.show_findings();
            app.open_in_editor();
        });
    }

    pub fn copy_path(&mut self, tx: &mut Tx) {
        let Some(place) = self.app().and_then(|a| a.findings.place()) else { return };
        let line = place.line.map(|l| format!(":{l}")).unwrap_or_default();
        tx.copy(format!("{}{line}", place.file));
        self.toast("Copied the path", tx);
    }

    pub fn copy_markdown(&mut self, tx: &mut Tx) {
        let Some(app) = self.app() else { return };
        let ids = self.findings.subjects(app);
        let listed = ids.iter().filter_map(|id| app.findings.all.iter().find(|f| f.id == *id));
        let text = listed.map(markdown_of).collect::<Vec<_>>().join("\n");
        if !text.is_empty() {
            tx.copy(text);
            self.toast("Copied as Markdown", tx);
        }
    }

    /// Analyze the code again, where that did not work before.
    pub fn analyze_again(&mut self, tx: &mut Tx) {
        self.command(tx, |app| app.execute(":analyze"));
    }

    /// Put the question about the chosen finding to the agent.
    pub fn ask_agent(&mut self, tx: &mut Tx) {
        let Some(app) = self.app() else { return };
        if !app.agent_enabled {
            let why = app.provider_and_key().1;
            self.toast_model(format!("The agent has no model. {why}"), tx);
            return;
        }
        let Some(finding) = app.selected_finding() else { return };
        let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
        let question = format!(
            "Look at finding {}, \"{}\" at {}{line}. Is it real, how could it be used, and how is it fixed?",
            finding.id,
            finding.title,
            finding.sink.file
        );
        self.command(tx, |app| app.execute(&chennai::agent::markdown::visible(&question)));
    }
}
