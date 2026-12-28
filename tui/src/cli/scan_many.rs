//! `chennai scan` of several projects: one after the other, one exit status and a table.

use super::{exit_unreadable};
use chennai::agent::finding::Severity;
use chennai::agent::report::{ExportFormat, Report, View};
use chennai::outside;
use chennai::projects::Counts;
use chennai::scan::run::{self, Options};
use chennai::shared::programs::RealPath;
use chennai::views::{escaped_json, one_line};
use std::io::IsTerminal;
use std::path::PathBuf;

/// What was asked for of every project.
pub struct Asked<'a> {
    pub view: View,
    pub exports: &'a [ExportFormat],
    pub fail_on: Option<Severity>,
    pub json: bool,
}

/// Put a project that a person scanned on the list of `chennai projects`. A run of a script or
/// of a build leaves the list as it is.
pub fn remember(options: &Options) {
    if !std::io::stdout().is_terminal() {
        return;
    }
    let project = options.source.as_deref().unwrap_or(&options.path);
    if let Ok(project) = project.real_path() {
        chennai::hub::recent::note(&project);
    }
}

/// What the table says about one project.
struct Line {
    path: PathBuf,
    findings: Option<Counts>,
    said: String,
    /// `--fail-on` applies.
    fails: bool,
    /// Something was not assessed.
    lost: bool,
}

/// The exit status of all of them: that of `--fail-on` decides first, as for one project.
fn status(lines: &[Line]) -> i32 {
    if lines.iter().any(|l| l.fails) {
        1
    } else if lines.iter().any(|l| l.lost) {
        2
    } else {
        0
    }
}

fn table(lines: &[Line]) -> String {
    let mut out = String::from("\nProjects\n");
    for line in lines {
        let findings = line.findings.map_or_else(|| "-".into(), |c| c.words());
        out.push_str(&format!(
            "  {}\n      {findings}; {}\n",
            one_line(&line.path.display().to_string()),
            one_line(&line.said)
        ));
    }
    out
}

pub fn run(first: Options, more: &[PathBuf], asked: &Asked) -> Result<(), Box<dyn std::error::Error>> {
    let of_one = [
        (first.source.is_some(), "--source"),
        (first.reports_dir.is_some(), "--reports-dir"),
        (first.threat_model.is_some(), "--threat-model"),
        (first.since.is_some(), "--since"),
    ];
    if let Some((_, option)) = of_one.iter().find(|(given, _)| *given) {
        exit_unreadable(&format!("{option} is about one project: scan one project with it, or several without it"));
    }
    let paths: Vec<PathBuf> = std::iter::once(first.path.clone()).chain(more.iter().cloned()).collect();
    let mut lines = Vec::new();
    let mut documents = Vec::new();
    for path in paths {
        let options = Options {
            path: path.clone(),
            engine: first.engine.clone(),
            baseline: first.baseline.clone(),
            allow_build: first.allow_build,
            ..Default::default()
        };
        eprintln!("[scan] {}", one_line(&path.display().to_string()));
        let mut line = Line { path, findings: None, said: String::new(), fails: false, lost: true };
        // A project that cannot be scanned does not keep the others from it.
        let opened = std::fs::metadata(&options.path)
            .map_err(|e| e.to_string())
            .and_then(|_| chennai::startup::begin_analysis(&options.path));
        let scanned = opened.and_then(|()| {
            let bar = outside::command_progress(outside::Settings::load().progress);
            let outcome = run::run(&options, &asked.view, asked.exports);
            drop(bar);
            outcome
        });
        match scanned {
            Err(why) => line.said = format!("not scanned: {why}"),
            Ok(outcome) => {
                let findings = Report::parse(outcome.document.clone()).map(|r| r.findings).unwrap_or_default();
                line.findings = Some(Counts::of(&findings));
                if asked.json {
                    documents.push(outcome.document.clone());
                } else {
                    let places = outside::say::places_of(&findings);
                    println!("== {}\n", one_line(&line.path.display().to_string()));
                    print!("{}", outside::say::printed(&outcome.markdown, places, &line.path));
                }
                line.fails = asked.fail_on.as_ref().is_some_and(|minimum| outcome.at_least(minimum) > 0);
                (line.lost, line.said) = match (&outcome.failed, &outcome.lost) {
                    (Some(why), _) => (true, format!("nothing was assessed: {why}")),
                    (None, Some(why)) => (true, format!("a part was not analyzed: {why}")),
                    (None, None) => (false, "scanned".into()),
                };
                if outcome.failed.is_none() {
                    remember(&options);
                } else {
                    line.findings = None;
                }
            }
        }
        lines.push(line);
    }
    if asked.json {
        println!("{}", escaped_json(&serde_json::to_string_pretty(&documents)?));
        eprint!("{}", table(&lines));
    } else {
        print!("{}", table(&lines));
    }
    match status(&lines) {
        0 => Ok(()),
        status => {
            chennai::events::finished(status, None);
            chennai::shared::run::exit(status)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(fails: bool, lost: bool) -> Line {
        Line { path: "p\u{1b}".into(), findings: None, said: "not scanned: \u{1b}[2J".into(), fails, lost }
    }

    #[test]
    fn the_worst_project_decides_the_exit_status() {
        assert_eq!(status(&[line(false, false)]), 0);
        assert_eq!(status(&[line(false, false), line(false, true)]), 2);
        assert_eq!(status(&[line(false, true), line(true, false)]), 1);
        assert!(!table(&[line(false, true)]).contains('\u{1b}'));
    }
}
