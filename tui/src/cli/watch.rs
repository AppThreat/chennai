//! `chennai scan --watch`: scan, wait for saved files, and scan again. There is one thread, so
//! there are never two scans at once. Ctrl+C ends it as it ends a scan.

use super::exit_unreadable;
use chennai::agent::markdown::visible;
use chennai::agent::report::{ExportFormat, Report, View};
use chennai::analysis::current::Spec;
use chennai::outside;
use chennai::scan::run::{Options, run};
use chennai::scan::saves::{Saves, Which};
use chennai::scan::watch::{SCHEMA, Watch, drive};
use chennai::views::escaped_json;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

/// Print one piece of the output. A reader that went away ends the watch.
fn print(text: &str) {
    let mut out = std::io::stdout().lock();
    if out.write_all(text.as_bytes()).and_then(|()| out.flush()).is_err() {
        chennai::shared::run::exit(0);
    }
}

/// A reader that went away ends the watch with status 0, also where the message that found it
/// out is written by `eprintln!`, which panics.
fn end_well_without_a_reader() {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let said = panic.payload().downcast_ref::<String>();
        if said.is_some_and(|said| said.starts_with("failed printing to ")) {
            chennai::shared::run::exit(0);
        }
        before(panic);
    }));
}

pub fn watch(options: &Options, view: &View, exports: &[ExportFormat], json: bool) -> ! {
    if !options.path.is_dir() {
        exit_unreadable("--watch needs the folder of a project");
    }
    let spec = Spec::of(&options.path, options.source.as_deref(), options.reports_dir.as_deref(), None, None, None);
    let (root, reports_dir) = (spec.source.as_path(), spec.reports_dir.as_path());
    if root.starts_with(reports_dir) {
        exit_unreadable("--watch cannot tell the reports from the project when the reports folder is the project");
    }
    // The files as they are before the first scan, so that what is saved during it counts.
    let mut saves = Saves::new(root, reports_dir, Which::Scanned)
        .unwrap_or_else(|| exit_unreadable("the project has too many files to watch"));
    end_well_without_a_reader();
    let mut watch = Watch::new(view.min_severity.clone());
    drive(
        &mut saves,
        || {
            let same = scan(&mut watch, options, view, exports, root, json);
            if !json {
                eprintln!("Waiting for saved files in {}. Ctrl+C ends it.", visible(&root.display().to_string()));
            }
            same
        },
        |time| {
            std::thread::sleep(time);
            Some(Instant::now())
        },
        |said| eprintln!("{said}"),
    );
    // Ctrl+C ends the process, so the saves are waited for until then.
    chennai::shared::run::exit(0)
}

/// Scan and print the run. Says whether it found no difference; a run that failed found none.
fn scan(watch: &mut Watch, options: &Options, view: &View, exports: &[ExportFormat], root: &Path, json: bool) -> bool {
    let number = watch.next_run();
    let bar = outside::command_progress(outside::Settings::load().progress);
    let outcome = run(options, view, exports);
    drop(bar);
    let report = outcome.and_then(|outcome| match &outcome.failed {
        Some(why) => Err(format!("nothing was assessed: {why}")),
        None => Report::parse(outcome.document).map(|report| (report, outcome.lost)),
    });
    let time = chrono::Local::now().format("%H:%M:%S").to_string();
    match report {
        Ok((report, lost)) => {
            if let Some(why) = lost {
                eprintln!("[scan] a part of the project was not analyzed: {}", visible(&why));
            }
            let round = watch.take(report);
            if json {
                print(&format!("{}\n", escaped_json(&serde_json::json!(round).to_string())));
            } else {
                print(&outside::say::printed(&round.text(&time), round.places(), root));
            }
            round.new.is_empty() && round.no_longer_reported.is_empty()
        }
        // What the next run is compared with stays the last one that worked.
        Err(why) => {
            if json {
                print(&format!("{}\n", escaped_json(&serde_json::json!({ "schema": SCHEMA, "run": number, "error": why }).to_string())));
            } else {
                print(&format!("{time}  the scan failed: {}\n", visible(&why).replace('\n', " ")));
            }
            true
        }
    }
}
