use super::*;

fn point(total: usize, complete: bool) -> Point {
    Point { folder: PathBuf::new(), when: String::new(), counts: [total, 0, 0, 0, 0], complete }
}

fn series(totals: &[usize]) -> Trend {
    let points = totals.iter().map(|t| point(*t, true)).collect();
    Trend { series: vec![Series { kind: "scan", scope: String::new(), points }] }
}

#[test]
fn the_line_has_a_bar_and_a_count_for_each_run() {
    assert_eq!(Trend::default().line(80), None);
    assert_eq!(series(&[4]).line(80).unwrap(), "Scans: 4 open findings in the one kept");
    let line = series(&[8, 0, 4]).line(80).unwrap();
    assert_eq!(line, "Scans: \u{2588}\u{2581}\u{2585} 8, 0, 4 open");
    let narrow = series(&[9, 8, 7, 6, 5, 4]).line(30).unwrap();
    assert!(narrow.chars().count() <= 30 && narrow.ends_with("5, 4 open"), "{narrow}");
    let mut partial = series(&[3, 1]);
    partial.series[0].points[1].complete = false;
    assert!(partial.line(80).unwrap().ends_with("3, 1* open  * not complete"));
}

/// A run folder as the hub leaves it, sealed, with a report of `findings` severities.
fn run(runs: &Path, name: &str, kind: &str, high: usize, since: Option<&str>) {
    use crate::agent::export::tests::{finding, report};
    use crate::agent::proof::ProofState;
    let folder = runs.join(name);
    std::fs::create_dir_all(&folder).unwrap();
    let record = serde_json::json!({"kind": kind, "result": "done"});
    crate::agent::seal::write(&folder.join(crate::hub::workflow::RECORD), &record.to_string()).unwrap();
    let findings: Vec<Finding> =
        (0..high).map(|i| finding("t", "a.py", i as u32 + 1, ProofState::Proven)).collect();
    let coverage = report(Vec::new(), true).coverage;
    let change = since.map(|s| serde_json::json!({"since": s, "base": "0", "files": []}));
    let document = serde_json::json!({
        "schema": "chennai.audit.v2",
        "tool": {"name": "chennai", "version": "2.0.0"},
        "findings": findings.iter().enumerate().map(|(i, f)| {
            let mut f = f.clone();
            f.id = format!("F-{i:016x}");
            f.fingerprint = format!("v1:{i:032x}");
            f
        }).collect::<Vec<_>>(),
        "coverage": coverage,
        "change": change,
    });
    std::fs::write(folder.join("report.json"), document.to_string()).unwrap();
}

#[test]
fn runs_of_other_kinds_and_scopes_have_series_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let runs = dir.path().join("runs");
    run(&runs, "20260101-100000-scan-1-1", "scan", 3, None);
    run(&runs, "20260102-100000-scan-1-2", "scan", 1, Some("main"));
    run(&runs, "20260103-100000-audit-1-3", "audit", 2, None);
    run(&runs, "20260104-100000-scan-1-4", "scan", 2, None);
    run(&runs, "20260105-100000-bom-1-5", "bom", 9, None);
    // A folder that the project brought has no seal.
    std::fs::create_dir(runs.join("20270101-100000-scan-1-9")).unwrap();
    std::fs::write(runs.join("20270101-100000-scan-1-9").join("record.json"), "{\"kind\":\"scan\"}").unwrap();

    let trend = read(&runs);
    let titles: Vec<String> = trend.series.iter().map(Series::title).collect();
    assert_eq!(titles, ["Scans", "Audits", "Scans of the change since main"]);
    let totals: Vec<usize> = trend.series[0].points.iter().map(Point::total).collect();
    assert_eq!(totals, [3, 2]);
    assert!(trend.series[0].points.iter().all(|p| p.complete));
    assert_eq!(read(&dir.path().join("none")), Trend::default());
}
