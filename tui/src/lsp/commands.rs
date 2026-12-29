//! The commands of the server: the decisions about findings and the scan.

use super::{Event, MAX_UNDO, Progress, Scan, Server, show};
use crate::agent::finding::Finding;
use crate::views::one_line;
use crate::agent::triage::{Decisions, POSTPONE_DAYS, Triage, TriageState};
use crate::findings::{record_one, set_aside};
use serde_json::{Value, json};
use std::io::Write;

/// The most questions that wait for an answer. The oldest is forgotten for a further one.
const MAX_QUESTIONS: usize = 16;

/// Why a finding is dismissed, asked and not answered yet.
pub(super) struct Question {
    id: String,
    root: String,
    /// As it was when the user chose to dismiss it, so that the decision is about that code.
    finding: Box<Finding>,
}

/// A decision of this session that can be taken back.
pub(super) struct Undo {
    root: String,
    fingerprint: String,
    /// The digest of the code that was decided about.
    code: Option<String>,
    /// What was written, and what was there before.
    written: Triage,
    before: Option<Triage>,
}

fn dismissal(reason: &str) -> Triage {
    Triage { state: TriageState::Dismissed, reason: Some(reason.to_string()), until: None }
}

impl<W: Write> Server<W> {
    pub(super) fn execute(&mut self, params: &Value) -> std::io::Result<()> {
        let command = params["command"].as_str().unwrap_or_default();
        let argument = &params["arguments"][0];
        let root = argument["root"].as_str();
        let project = self.projects.iter().position(|p| Some(p.uri.as_str()) == root);
        if command == show::SCAN {
            let at = project.or((root.is_none() && self.projects.len() == 1).then_some(0));
            return match at {
                Some(at) => self.start_scan(at),
                None => self.say(1, "there is no folder to scan"),
            };
        }
        if command == show::TAKE_BACK && argument["finding"].is_null() {
            return self.take_back_last();
        }
        // Another program may have written since the folder was last looked at.
        if let Some(at) = project
            && self.projects[at].changed()
        {
            self.load(at)?;
        }
        let finding = project.and_then(|at| {
            let wanted = argument["finding"].as_str()?;
            let held = self.projects[at].held.iter().find(|h| h.finding.fingerprint == wanted)?;
            Some((at, held.finding.clone()))
        });
        let Some((at, finding)) = finding else { return self.say(1, "the report has no such finding any more") };
        if argument["code"] != json!(finding.code_digest) || argument["decided"] != json!(finding.triage) {
            return self.say(2, "the finding has changed since that action was offered. Open the code actions again.");
        }
        let today = chrono::Local::now().date_naive();
        let decided = |state| Triage { state, reason: None, until: None };
        let triage = match command {
            show::ACCEPT => Some(decided(TriageState::Accepted)),
            show::POSTPONE => Some(Triage {
                until: today.checked_add_days(chrono::Days::new(POSTPONE_DAYS)),
                ..decided(TriageState::Postponed)
            }),
            show::DISMISS => {
                let number = argument["reason"].as_u64();
                match number.and_then(|n| show::REASONS.get(usize::try_from(n).ok()?)) {
                    Some(reason) => Some(dismissal(reason)),
                    None if number.is_none() && self.client.asks => return self.ask_reason(at, finding),
                    None => return self.say(1, "a reason is needed to dismiss a finding"),
                }
            }
            show::TAKE_BACK => None,
            _ => return self.say(1, "there is no such command"),
        };
        self.decide(at, finding, triage)
    }

    fn ask_reason(&mut self, at: usize, finding: Finding) -> std::io::Result<()> {
        let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
        let message = one_line(&format!(
            "chennai: why is this finding dismissed? {} ({}{line})",
            finding.title, finding.sink.file
        ));
        let actions: Vec<Value> = show::REASONS.iter().map(|reason| json!({"title": reason})).collect();
        let params = json!({"type": 3, "message": message, "actions": actions});
        let id = self.request("window/showMessageRequest", params)?;
        if self.questions.len() >= MAX_QUESTIONS {
            self.questions.remove(0);
        }
        let root = self.projects[at].uri.clone();
        self.questions.push(Question { id, root, finding: Box::new(finding) });
        Ok(())
    }

    /// An answer of the editor to a request of the server.
    pub(super) fn answered(&mut self, id: &Value, answer: &Value) -> std::io::Result<()> {
        let Some(id) = id.as_str() else { return Ok(()) };
        if answer.get("error").is_some() && self.progress.as_ref().is_some_and(|p| !p.begun && p.token == id) {
            // The token cannot be used.
            self.progress = None;
            return Ok(());
        }
        if let Some(progress) = self.progress.as_mut().filter(|p| !p.begun && p.token == id) {
            progress.begun = true;
            let params = json!({"token": progress.token, "value":
                {"kind": "begin", "title": "chennai scan", "cancellable": true}});
            return self.notify("$/progress", params);
        }
        let Some(at) = self.questions.iter().position(|q| q.id == id) else { return Ok(()) };
        let Question { root, mut finding, .. } = self.questions.remove(at);
        if answer.get("error").is_some() {
            self.client.asks = false;
            return self.say(2, "the editor could not ask for the reason. The code actions now list the reasons.");
        }
        // No action is chosen where the question is closed.
        let chosen = answer["result"]["title"].as_str();
        let Some(reason) = show::REASONS.iter().find(|r| Some(**r) == chosen) else { return Ok(()) };
        let Some(at) = self.projects.iter().position(|p| p.uri == root) else {
            return self.say(1, "the folder of that finding is not open any more");
        };
        // A scan or another decision may have come while the question was open.
        if self.projects[at].changed() {
            self.load(at)?;
        }
        let held = self.projects[at].held.iter().find(|h| h.finding.fingerprint == finding.fingerprint);
        let same_code = held.is_some_and(|h| h.finding.code_digest == finding.code_digest);
        if held.is_some_and(|h| h.finding.triage.is_some() && h.finding.triage != finding.triage) {
            return self.say(2, "the finding was decided meanwhile, so your answer is not recorded");
        }
        if let Some(held) = held {
            finding.triage = held.finding.triage.clone();
        }
        self.decide(at, *finding, Some(dismissal(reason)))?;
        if !same_code {
            self.say(2, "the last scan no longer reports that code, so the decision is about what you were asked for")?;
        }
        Ok(())
    }

    /// Record `triage` about `finding`, or take back what was decided.
    fn decide(&mut self, at: usize, finding: Finding, triage: Option<Triage>) -> std::io::Result<()> {
        let words = triage.as_ref().map_or_else(|| "open again".to_string(), Triage::words);
        if let Err(why) = record_one(Some(&self.projects[at].root), &finding, triage.clone()) {
            return self.say(1, &format!("not recorded: {why}"));
        }
        let root = self.projects[at].uri.clone();
        match triage {
            Some(written) => {
                let (code, before) = (finding.code_digest.clone(), finding.triage.clone());
                self.undo.push(Undo { root, fingerprint: finding.fingerprint.clone(), code, written, before });
                if self.undo.len() > MAX_UNDO {
                    self.undo.remove(0);
                }
            }
            None => self.undo.retain(|u| u.root != root || u.fingerprint != finding.fingerprint),
        }
        self.load(at)?;
        self.say(3, &format!("{words}: {}", finding.title))
    }

    fn take_back_last(&mut self) -> std::io::Result<()> {
        let Some(last) = self.undo.last() else {
            return self.say(1, "there is no decision of this session to take back");
        };
        let Some(at) = self.projects.iter().position(|p| p.uri == last.root) else {
            return self.say(1, "the folder of that decision is not open");
        };
        if self.projects[at].changed() {
            self.load(at)?;
        }
        // Decisions or a report that cannot be read say nothing about what is there.
        if let Err(why) = Decisions::load(&self.projects[at].root) {
            return self.say(1, &format!("not undone: {why}"));
        }
        if let Some(why) = self.projects[at].problem.clone() {
            return self.say(1, &format!("not undone: {why}"));
        }
        let Some(last) = self.undo.last() else { return Ok(()) };
        let held = self.projects[at].held.iter().find(|h| h.finding.fingerprint == last.fingerprint);
        let finding = held.map(|h| &h.finding).filter(|f| {
            f.code_digest == last.code && f.triage.as_ref() == Some(&last.written)
        });
        let Some(finding) = finding.cloned() else {
            // It can never be taken back, so the one before it is next.
            self.undo.pop();
            return self.say(2, "the code or the decision has changed since, so it is not taken back");
        };
        // What a baseline file says is not a decision to write down.
        let before = last.before.clone().filter(|t| t.state != TriageState::Baseline);
        let words = before.as_ref().map_or_else(|| "open again".to_string(), Triage::words);
        if let Err(why) = record_one(Some(&self.projects[at].root), &finding, before) {
            return self.say(1, &format!("not undone: {why}"));
        }
        self.undo.pop();
        self.load(at)?;
        self.say(3, &format!("undone, {words}: {}", finding.title))
    }

    fn start_scan(&mut self, at: usize) -> std::io::Result<()> {
        if self.scan.is_some() {
            return self.say(3, "a scan is running already");
        }
        let project = &self.projects[at];
        let (uri, root) = (project.uri.clone(), project.root.clone());
        let (events, scanned) = (self.events.clone(), uri.clone());
        // Sent from a thread of its own, so that a full queue does not hold up the end of the scan.
        let done = move |outcome| {
            std::thread::spawn(move || events.send(Event::Scanned(scanned, outcome)));
        };
        self.scan = Some((Scan::start(&self.options.program, root, done), uri));
        if self.client.progress {
            let token = format!("chennai-{}", self.requests + 1);
            self.request("window/workDoneProgress/create", json!({"token": token}))?;
            self.progress = Some(Progress { token, begun: false });
        } else {
            self.say(3, "the scan has started")?;
        }
        Ok(())
    }

    pub(super) fn scanned(&mut self, uri: &str, outcome: Result<(), String>) -> std::io::Result<()> {
        self.scan = None;
        if let Some(progress) = self.progress.take().filter(|p| p.begun) {
            self.notify("$/progress", json!({"token": progress.token, "value": {"kind": "end"}}))?;
        }
        let Some(at) = self.projects.iter().position(|p| p.uri == uri) else { return Ok(()) };
        self.load(at)?;
        match outcome {
            Ok(()) => {
                self.refresh()?;
                let project = &self.projects[at];
                let open = project.held.iter().filter(|h| !set_aside(&h.finding)).count();
                self.say(3, &format!("the scan ended with {open} finding(s) to look at"))
            }
            Err(why) => self.say(1, &why),
        }
    }
}
