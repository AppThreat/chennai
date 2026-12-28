//! What `chennai scan --watch` says after each run: what is new and what is gone since the run
//! before, and how many findings there are. What differs is worked out as by `chennai diff`, so a
//! finding that is missing is "no longer reported" or "not seen", and never called fixed.

use crate::agent::diff::{Entry, diff};
use crate::agent::finding::{Finding, Severity};
use crate::agent::report::Report;
use crate::scan::saves::Saves;
use serde::Serialize;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

pub const SCHEMA: &str = "chennai.watch.v1";

const SEVERITIES: [(Severity, &str); 5] = [
    (Severity::Critical, "critical"),
    (Severity::High, "high"),
    (Severity::Medium, "medium"),
    (Severity::Low, "low"),
    (Severity::Info, "info"),
];

/// How many asserted findings the latest run has.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl Counts {
    fn of(findings: &[&Finding]) -> Counts {
        let of = |severity| findings.iter().filter(|f| f.severity == severity).count();
        Counts {
            total: findings.len(),
            critical: of(Severity::Critical),
            high: of(Severity::High),
            medium: of(Severity::Medium),
            low: of(Severity::Low),
            info: of(Severity::Info),
        }
    }

    pub fn words(&self) -> String {
        let counts = [self.critical, self.high, self.medium, self.low, self.info];
        let parts: Vec<String> = counts
            .iter()
            .zip(SEVERITIES)
            .filter(|(n, _)| **n > 0)
            .map(|(n, (_, name))| format!("{n} {name}"))
            .collect();
        let noun = if self.total == 1 { "finding" } else { "findings" };
        match parts.is_empty() {
            true => format!("{} {noun}", self.total),
            false => format!("{} {noun}: {}", self.total, parts.join(", ")),
        }
    }
}

/// One run as it is printed.
#[derive(Debug, Clone, Serialize)]
pub struct Round {
    pub schema: &'static str,
    /// The number of the run, from 1.
    pub run: u32,
    /// Whether the run assessed everything it set out to.
    pub complete: bool,
    /// Whether there was a run before to compare with: false for the first run that worked.
    pub compared: bool,
    pub counts: Counts,
    /// Empty for the first run, which has none before it.
    pub new: Vec<Entry>,
    pub no_longer_reported: Vec<Entry>,
    pub not_seen: Vec<Entry>,
}

/// The runs of a watch.
#[derive(Default)]
pub struct Watch {
    runs: u32,
    /// The last report, with the findings of earlier ones that it may not have looked for.
    before: Option<Report>,
    /// The fingerprints that were listed as not seen and have not come back.
    told_not_seen: BTreeSet<String>,
    /// Findings below this severity are not named.
    min_severity: Option<Severity>,
}

impl Watch {
    pub fn new(min_severity: Option<Severity>) -> Self {
        Watch { min_severity, ..Default::default() }
    }

    /// The number of the run that comes next.
    pub fn next_run(&mut self) -> u32 {
        self.runs += 1;
        self.runs
    }

    /// Take the report of the run that [`Watch::next_run`] numbered.
    pub fn take(&mut self, mut report: Report) -> Round {
        let shown = |severity: &Severity| self.min_severity.as_ref().is_none_or(|min| severity <= min);
        let kept = |entries: Vec<Entry>| -> Vec<Entry> {
            entries.into_iter().filter(|e| e.asserted && shown(&e.severity)).collect()
        };
        let found: Vec<&Finding> = report.findings.iter().filter(|f| f.asserted && shown(&f.severity)).collect();
        let (counts, complete) = (Counts::of(&found), report.coverage.complete);
        let compared = self.before.is_some();
        let (mut new, mut gone, mut not_seen) = Default::default();
        if let Some(before) = &self.before {
            let diff = diff(before, &report);
            let was: BTreeSet<&str> = before
                .findings
                .iter()
                .filter(|f| f.asserted && shown(&f.severity))
                .map(|f| f.fingerprint.as_str())
                .collect();
            // New is what is shown now and was not before, also a finding that the report had.
            new = kept(diff.new.into_iter().chain(diff.changed).collect());
            new.retain(|e: &Entry| !was.contains(e.fingerprint.as_str()));
            new.sort_by(|a, b| (&a.severity, &a.fingerprint).cmp(&(&b.severity, &b.fingerprint)));
            gone = kept(diff.no_longer_reported);
            not_seen = kept(diff.not_seen);
            // What was not looked for again stays, so that it is not told as new the next time.
            let missed: Vec<Finding> = before
                .findings
                .iter()
                .filter(|f| not_seen.iter().any(|e: &Entry| e.fingerprint == f.fingerprint))
                .cloned()
                .collect();
            report.findings.extend(missed);
        }
        let told = not_seen.iter().map(|e| e.fingerprint.clone()).collect();
        not_seen.retain(|e| !self.told_not_seen.contains(&e.fingerprint));
        self.told_not_seen = told;
        self.before = Some(report);
        Round { schema: SCHEMA, run: self.runs, complete, compared, counts, new, no_longer_reported: gone, not_seen }
    }
}

impl Round {
    /// For a terminal: the findings that came and went, and one line with the counts, which `time`
    /// begins.
    pub fn text(&self, time: &str) -> String {
        let mut out = String::new();
        let lists = [("New", &self.new), ("No longer reported", &self.no_longer_reported), ("Not seen", &self.not_seen)];
        for (name, entries) in lists {
            if entries.is_empty() {
                continue;
            }
            out.push_str(&format!("{name}:\n"));
            for e in entries {
                let line = e.line.map(|n| format!(":{n}")).unwrap_or_default();
                let severity = format!("{:?}", e.severity).to_lowercase();
                let text = format!("  {severity:<8} {}{line}  {}", e.file, e.title);
                // One line each, whatever a title or a file name holds.
                out.push_str(&crate::agent::markdown::visible(&text).replace(['\n', '\r'], " "));
                out.push('\n');
            }
        }
        let mut summary = Vec::new();
        if !self.compared && self.run > 1 {
            summary.push("first run that worked".into());
        }
        if self.compared {
            for (word, entries) in
                [("new", &self.new), ("no longer reported", &self.no_longer_reported), ("not seen", &self.not_seen)]
            {
                if !entries.is_empty() {
                    summary.push(format!("{} {word}", entries.len()));
                }
            }
            if summary.is_empty() {
                summary.push("nothing new".into());
            }
        }
        summary.push(self.counts.words());
        let incomplete = if self.complete { "" } else { " (incomplete run)" };
        out.push_str(&format!("{time}  {}{incomplete}.\n", summary.join("; ")));
        out
    }

    /// The places that [`Round::text`] names.
    pub fn places(&self) -> impl Iterator<Item = (&str, Option<u32>)> {
        let all = self.new.iter().chain(&self.no_longer_reported).chain(&self.not_seen);
        all.map(|e| (e.file.as_str(), e.line))
    }
}

/// Scan, and scan again after each time that files were saved, until `pause` says to end.
/// `scan` says whether it found no difference. `pause` waits about as long as it is given and
/// returns the time then. `say` gets what the user has to be told about the saves.
pub fn drive(
    saves: &mut Saves,
    mut scan: impl FnMut() -> bool,
    mut pause: impl FnMut(Duration) -> Option<Instant>,
    mut say: impl FnMut(String),
) {
    // What the sandbox refused is about one run.
    let mut run = || {
        crate::shared::sandbox::forget_refusals();
        scan()
    };
    run();
    while let Some(now) = pause(saves.interval()) {
        let saved = saves.look(now);
        if let Some(said) = saves.said() {
            say(said);
        }
        if saved {
            let same = run();
            if let Some(said) = saves.found(same) {
                say(said);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compare::tests::a;

    fn report(findings: Vec<Finding>, complete: bool) -> Report {
        let mut report = Report::of_findings(findings);
        report.coverage.complete = complete;
        report
    }

    #[test]
    fn only_what_came_and_went_since_the_run_before_is_named() {
        let (one, two) = (a("one", 1, Severity::High), a("two\x1b[2J", 2, Severity::Low));
        let mut watch = Watch::new(None);
        watch.next_run();
        let first = watch.take(report(vec![one.clone()], true));
        assert_eq!(first.text("12:00:00"), "12:00:00  1 finding: 1 high.\n");

        watch.next_run();
        let second = watch.take(report(vec![one.clone(), two.clone()], true));
        let text = second.text("t");
        assert!(text.starts_with("New:\n  low      two") && !text.contains('\x1b'), "{text}");
        assert!(text.ends_with("t  1 new; 2 findings: 1 high, 1 low.\n"), "{text}");

        // A run that did not look at everything does not say that a finding is gone, and the
        // next one does not call it new.
        watch.next_run();
        let third = watch.take(report(vec![two.clone()], false));
        assert_eq!((third.not_seen.len(), third.no_longer_reported.len()), (1, 0));
        assert!(third.text("t").contains("Not seen:") && third.text("t").ends_with("(incomplete run).\n"));
        watch.next_run();
        let fourth = watch.take(report(vec![one, two], true));
        assert!(fourth.new.is_empty(), "{:?}", fourth.new);
        assert_eq!(fourth.text("t"), "t  nothing new; 2 findings: 1 high, 1 low.\n");

        watch.next_run();
        let fifth = watch.take(report(Vec::new(), true));
        assert_eq!(fifth.no_longer_reported.len(), 2);
        assert!(!fifth.text("t").contains("fixed"));
        let json: serde_json::Value = serde_json::to_value(&fifth).unwrap();
        assert_eq!((json["schema"].as_str(), json["run"].as_u64()), (Some(SCHEMA), Some(5)));
        assert_eq!(json["counts"]["total"], 0);
    }

    #[test]
    fn a_lower_severity_than_asked_for_is_left_out() {
        let mut watch = Watch::new(Some(Severity::High));
        watch.next_run();
        watch.take(report(Vec::new(), true));
        watch.next_run();
        let round = watch.take(report(vec![a("low", 1, Severity::Low), a("crit", 2, Severity::Critical)], true));
        assert_eq!((round.new.len(), round.counts.total), (1, 1));
    }

    #[test]
    fn a_save_during_a_scan_is_scanned_after_it_and_a_log_of_each_scan_stops_starting_them() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("p");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.py"), "a\n").unwrap();
        let mut saves = Saves::new(&root, &root.join("reports"), crate::scan::saves::Which::Scanned).unwrap();
        let (mut scans, mut said, mut waits, mut now) = (0, Vec::new(), 0, Instant::now());
        drive(
            &mut saves,
            || {
                scans += 1;
                // The first scan is saved into, and each later one writes a log, as with `| tee`.
                let file = if scans == 1 { "a.py" } else { "x.log" };
                std::fs::write(root.join(file), "x".repeat(scans + 5)).unwrap();
                // The scan of the save finds something, and those of the log find nothing.
                scans != 2
            },
            |_| {
                waits += 1;
                now += Duration::from_secs(2);
                (waits <= 30).then_some(now)
            },
            |line| said.push(line),
        );
        assert_eq!(scans, 5, "one, one for the save and three for the log");
        assert_eq!(said.len(), 1);
        assert!(said[0].contains("x.log"), "{said:?}");
    }

    #[test]
    fn what_is_shown_now_and_was_not_before_is_new() {
        let shown = |round: &Round| round.new.iter().map(|e| e.title.clone()).collect::<Vec<_>>();
        // A finding that becomes asserted.
        let mut quiet = a("One", 1, Severity::High);
        quiet.asserted = false;
        let mut watch = Watch::new(None);
        watch.next_run();
        watch.take(report(vec![quiet], true));
        watch.next_run();
        assert_eq!(shown(&watch.take(report(vec![a("One", 1, Severity::High)], true))), ["One"]);
        // One that rises to the severity that is shown.
        let mut watch = Watch::new(Some(Severity::High));
        watch.next_run();
        watch.take(report(vec![a("One", 1, Severity::Low)], true));
        watch.next_run();
        assert_eq!(shown(&watch.take(report(vec![a("One", 1, Severity::Critical)], true))), ["One"]);
        // Nothing to compare with when the first run failed.
        let mut watch = Watch::new(None);
        watch.next_run();
        watch.next_run();
        let round = watch.take(report(vec![a("One", 1, Severity::High)], true));
        let text = round.text("10:00:00");
        assert!(text.contains("first run that worked") && !text.contains("nothing new"), "{text}");
    }

    #[test]
    fn a_finding_that_is_not_seen_is_listed_once() {
        let mut watch = Watch::new(None);
        let mut run = |findings| {
            watch.next_run();
            watch.take(report(findings, false))
        };
        run(vec![a("One", 1, Severity::High)]);
        assert_eq!(run(vec![]).not_seen.len(), 1);
        assert_eq!(run(vec![]).not_seen.len(), 0);
        let back = run(vec![a("One", 1, Severity::High)]);
        assert!(back.new.is_empty() && back.not_seen.is_empty());
        assert_eq!(run(vec![]).not_seen.len(), 1, "it went again");
    }

    #[test]
    fn what_the_sandbox_refused_a_run_does_not_stay_for_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let mut saves = Saves::new(dir.path(), &dir.path().join("reports"), crate::scan::saves::Which::Scanned).unwrap();
        let (mut now, runs, mut kept) = (Instant::now(), std::cell::Cell::new(0), Vec::new());
        // What is refused for no project would be in the report of a scan in another test.
        let context = crate::shared::context::ProjectContext::open(dir.path());
        let watch = || {
            drive(
                &mut saves,
                || {
                    kept.push(crate::shared::sandbox::refusals().len());
                    crate::shared::sandbox::refused(crate::shared::run::Tool::Atom, "made up".into());
                    runs.set(runs.get() + 1);
                    std::fs::write(dir.path().join("a.py"), "x".repeat(runs.get())).unwrap();
                    false
                },
                |_| {
                    now += Duration::from_secs(2);
                    (runs.get() < 3).then_some(now)
                },
                |_| {},
            );
        };
        context.run(watch);
        assert_eq!(kept, [0, 0, 0]);
    }
}
