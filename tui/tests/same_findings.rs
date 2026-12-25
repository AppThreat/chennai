//! An interface ends with the findings of `chennai scan`.
//!
//! `cargo test --test same_findings -- --ignored --nocapture` uses a made-up project of two
//! languages, or the folder that `CHENNAI_SAME_PROJECT` names, which it writes into as a scan does.

use chennai::agent::report::View;
use chennai::config::Config;
use chennai::startup::{self, Host, Notice, Options};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct Yes;

impl Host for Yes {
    fn confirm(&self, _: &str) -> bool {
        true
    }
    fn notice(&self, _: Notice) {}
}

/// A Go and a Python file, each with input of a request that reaches a shell.
fn made_up(dir: &Path) {
    let go = "package main\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"name\")\n\texec.Command(\"sh\", \"-c\", name).Run()\n}\n\nfunc main() {\n\thttp.HandleFunc(\"/\", handler)\n}\n";
    let python = "import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route(\"/ping\")\ndef ping():\n    host = request.args.get(\"host\")\n    os.system(\"ping \" + host)\n    return \"ok\"\n";
    std::fs::write(dir.join("go.mod"), "module example.com/demo\n\ngo 1.22\n").unwrap();
    std::fs::write(dir.join("main.go"), go).unwrap();
    std::fs::create_dir(dir.join("web")).unwrap();
    std::fs::write(dir.join("web/app.py"), python).unwrap();
}

/// What tells two findings apart, sorted.
fn named(findings: impl Iterator<Item = (String, String, String)>) -> Vec<(String, String, String)> {
    let mut all: Vec<_> = findings.collect();
    all.sort();
    all
}

#[test]
#[ignore = "needs atom, golem and the engine"]
fn an_interface_ends_with_the_findings_of_a_scan() {
    let made = tempfile::tempdir().unwrap();
    let project = match std::env::var_os("CHENNAI_SAME_PROJECT") {
        Some(project) => PathBuf::from(project),
        None => {
            made_up(made.path());
            made.path().to_path_buf()
        }
    };
    let mut config = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
    config.enabled = false;
    let mut options = Options::new(config);
    options.path = Some(project.clone());
    chennai::shared::sandbox::configure(None).unwrap();

    let started = Instant::now();
    let mut driver = startup::start(options, &Yes).unwrap();
    let mut first = None;
    loop {
        driver.tick();
        let app = &driver.app;
        let done = matches!(app.findings.progress, chennai::findings::Progress::Done | chennai::findings::Progress::Failed(_));
        if done && first.is_none() {
            first = Some((app.findings.all.len(), started.elapsed()));
        }
        // What follows the first list starts with the next tick.
        if done && !app.is_looking_at_more() {
            driver.tick();
            if !driver.app.is_looking_at_more() {
                break;
            }
        }
        assert!(started.elapsed() < Duration::from_secs(900), "{} {:?}", driver.app.status, driver.app.findings.progress);
        std::thread::sleep(Duration::from_millis(50));
    }
    let shown = &driver.app.findings;
    let interface = named(shown.all.iter().map(|f| {
        let place = format!("{}:{:?}", f.sink.file, f.sink.line);
        (f.fingerprint.clone(), place, format!("{:?} {:?} {}", f.severity, f.proof.state, f.title))
    }));
    let whole = started.elapsed();
    let left_out = shown.left_out.clone();
    // The engine of the session has the atom locked, which the command opens next.
    drop(driver);

    let scan = chennai::scan::run::Options { path: project, ..Default::default() };
    let outcome = chennai::scan::run::run(&scan, &View::default(), &[]).unwrap();
    let report = chennai::agent::report::Report::parse(outcome.document).unwrap();
    let command = named(report.findings.iter().filter(|f| !f.refuted()).map(|f| {
        let place = format!("{}:{:?}", f.sink.file, f.sink.line);
        (f.fingerprint.clone(), place, format!("{:?} {:?} {}", f.severity, f.proof.state, f.title))
    }));

    let (count, at) = first.unwrap();
    println!(
        "first list: {count} findings after {:.1}s; whole project: {} after {:.1}s; chennai scan: {}",
        at.as_secs_f64(),
        interface.len(),
        whole.as_secs_f64(),
        command.len()
    );
    println!("left out: {left_out:#?}");
    let only = |a: &[(String, String, String)], b: &[(String, String, String)]| {
        a.iter().filter(|f| !b.contains(f)).cloned().collect::<Vec<_>>()
    };
    assert_eq!(only(&interface, &command), Vec::new(), "only the interface has these");
    assert_eq!(only(&command, &interface), Vec::new(), "only chennai scan has these");
    assert!(command.iter().any(|f| f.1.ends_with(".py:Some(10)")) || std::env::var_os("CHENNAI_SAME_PROJECT").is_some());
}
