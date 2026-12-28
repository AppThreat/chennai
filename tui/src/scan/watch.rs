//! What `chennai scan --watch` says after each run: what is new and what is gone since the run
//! before, and how many findings there are. What differs is worked out as by `chennai diff`, so a
//! finding that is missing is "no longer reported" or "not seen", and never called fixed.

use crate::agent::diff::{Entry, diff};
use crate::agent::finding::{Finding, Severity};
use crate::agent::report::Report;
use crate::scan::saves::Saves;
use serde::Serialize;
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
        let (new, gone, not_seen) = match &self.before {
            Some(before) => {
                let diff = diff(before, &report);
                (kept(diff.new), kept(diff.no_longer_reported), kept(diff.not_seen))
            }
            None => Default::default(),
        };
        // What was not looked for again stays, so that it is not told as new the next time.
        if let Some(before) = &self.before {
            let missed: Vec<Finding> = before
                .findings
                .iter()
                .filter(|f| not_seen.iter().any(|e| e.fingerprint == f.fingerprint))
                .cloned()
                .collect();
            report.findings.extend(missed);
        }
        self.before = Some(report);
        Round { schema: SCHEMA, run: self.runs, complete, counts, new, no_longer_reported: gone, not_seen }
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
        if self.run > 1 {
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
    scan();
    while let Some(now) = pause(saves.interval()) {
        if saves.look(now) {
            let same = scan();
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
}
