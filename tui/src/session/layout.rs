//! The names of what chennai and its tools write below `.chen` and into a reports folder, and what
//! each of them is. A name that is not known here and not in the list of the session is left alone.

use crate::agent::{export::advisory, report, seal};
use crate::blint::runner as blint;
use crate::bom::atom_gen::ATOM_FILENAME;
use crate::bom::LIFECYCLES;
use crate::depscan;
use crate::dosai::runner as dosai;
use crate::evidence::produce;
use crate::golem::runner as golem;
use crate::kosi::runner as kosi;
use crate::rusi::runner as rusi;
use crate::shared::places;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// The folder of chennai in a project.
pub const CHEN: &str = ".chen";
/// The reports folder below [`CHEN`].
pub const REPORTS: &str = "chennai-reports";
/// Below [`REPORTS`], with a folder for each program or package that was opened by itself.
pub const FILES: &str = "files";
/// The list of the files without a fixed name, below [`CHEN`].
pub const SESSION: &str = "session.json";
/// The file that a chennai working in the project holds a lock on.
pub const LOCK: &str = "session.lock";
/// What `chennai fuzz` keeps, with a folder for each target, below [`CHEN`].
pub const FUZZ: &str = "fuzz";
pub const IGNORE: &str = ".gitignore";
/// The roles and the orchestration that a person wrote, below [`CHEN`].
pub const ROLES: &str = "agents";

/// What a file is, which says what removes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// Made again by the next run: atoms, slices, caches and tool logs.
    Cache,
    /// What a run is for: reports, exports and BOMs.
    Result,
    /// What the audit keeps to resume.
    State,
    /// Decisions about findings and remembered facts, which hold a person's work.
    Decision,
    /// Written by a person, or not known to chennai.
    Person,
    /// The ignore file, the list of the session and its lock.
    Bookkeeping,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Cache => "cache",
            Class::Result => "result",
            Class::State => "state",
            Class::Decision => "decision",
            Class::Person => "person",
            Class::Bookkeeping => "bookkeeping",
        }
    }
}

const STATE_FILES: [&str; 4] = ["findings.json", "process_note.json", "audit-progress.json", "profile.json"];
/// The ending of the folder or file that atom and chennai rename into place.
const TEMPORARY: &str = ".tmp";
/// The prefix of folders that chennai makes beside a target.
const TEMPORARY_FOLDER: &str = ".chennai-tmp-";

fn hex(text: &str, at_least: usize) -> bool {
    text.len() >= at_least && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// The name that a temporary of `.name.<id>.tmp` is renamed to, or else `name`.
fn settled(name: &str) -> &str {
    let temporary = name.strip_prefix('.').and_then(|n| n.strip_suffix(TEMPORARY)).and_then(|n| n.rsplit_once('.'));
    match temporary {
        Some((target, id)) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()) => target,
        _ => name,
    }
}

/// Whether a part of a path is a folder that chennai made to work in.
fn is_work(parts: &[&str]) -> bool {
    parts.iter().any(|p| p.starts_with(TEMPORARY_FOLDER))
}

/// What the file or link at `parts` below `.chen` is.
pub fn classify(parts: &[&str]) -> Class {
    if is_work(parts) {
        return Class::Cache;
    }
    let settled: Vec<&str> = parts.iter().map(|p| settled(p)).collect();
    match settled[..] {
        [IGNORE] | [LOCK] | [SESSION] | [places::RECORD] => Class::Bookkeeping,
        [name] if name.strip_suffix(".seal") == Some(places::RECORD) => Class::Bookkeeping,
        [places::TOOLS | places::TEMP, ..] => Class::Cache,
        [name] if name.strip_suffix(".seal") == Some(SESSION) => Class::Bookkeeping,
        ["triage.json" | "triage.json.seal"] => Class::Decision,
        ["facts-memory", name] if name.strip_suffix(".seal").unwrap_or(name).ends_with(".md") => Class::Decision,
        ["agent-state", name] | ["agent-state", "runs", _, name]
            if STATE_FILES.contains(&name.strip_suffix(".seal").unwrap_or(name)) =>
        {
            Class::State
        }
        ["agent-state", "last-audit" | "last-audit.seal"] => Class::State,
        [crate::app::CONVERSATIONS, name] if name.strip_suffix(".seal").unwrap_or(name).ends_with(".json") => {
            Class::State
        }
        ["chennai-debug-logs", name] if is_tool_log(name) => Class::Cache,
        [FUZZ, "reach.json" | "reach.json.seal"] => Class::Cache,
        [FUZZ, _, ref rest @ ..] => in_fuzz(rest),
        [REPORTS, ref rest @ ..] => in_reports(rest).unwrap_or(Class::Person),
        _ if is_cache(&settled) => Class::Cache,
        _ => Class::Person,
    }
}

/// What a file of a fuzz target is. The harness, the valid files and the cases are a person's to change,
/// so they are only known by the list of the session.
fn in_fuzz(parts: &[&str]) -> Class {
    match parts {
        ["build" | "build.out" | "out", ..] | ["build.log" | "build.lock"] => Class::Cache,
        [name] if name.starts_with("chennai-fuzz-runner-") => Class::Cache,
        ["accepted.json" | "accepted.json.seal"] => Class::State,
        ["runs", _, "asked"] => Class::Cache,
        ["runs", _, ..] => Class::Result,
        _ => Class::Person,
    }
}

/// `<tool>-<day>-<time>.json`, as the debug log names it.
fn is_tool_log(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".json") else { return false };
    let mut parts = stem.rsplitn(3, '-');
    let (Some(time), Some(day), Some(tool)) = (parts.next(), parts.next(), parts.next()) else { return false };
    time.len() == 9 && digits(time) && day.len() == 8 && digits(day) && !tool.is_empty()
}

/// What atom kept for its next run in `.chen`, for chennai 2.0 and earlier. The caches of atom are
/// now outside of the project, and this only says what removing the old ones takes.
fn is_cache(parts: &[&str]) -> bool {
    let entry = |name: &str| {
        let hashed = name.rsplit_once('.').is_some_and(|(stem, e)| matches!(e, "frag" | "ast") && hex(stem, 64));
        let graph = name.strip_prefix("cpg-").and_then(|n| n.strip_suffix(".atom")).is_some_and(|n| hex(n, 16));
        hashed || graph
    };
    match parts {
        [name] => entry(name),
        ["compilers", name] => name.strip_suffix(".macros").is_some_and(|n| hex(n, 32)),
        ["cache", rest @ ..] => is_cache(rest),
        ["astgen", key, .., name] if hex(key, 32) => {
            [".json", ".jsonl", ".typemap", ".typespans"].iter().any(|e| name.ends_with(e))
        }
        ["pydeps", _, .., name] => entry(name),
        _ => false,
    }
}

/// What a file at `parts` below a reports folder is, when its name is fixed.
fn in_reports(parts: &[&str]) -> Option<Class> {
    match parts {
        [name] => report_file(settled(name)),
        ["parts" | FILES, _, rest @ ..] => in_reports(rest),
        [depscan::kept::FOLDER, name] => {
            let name = settled(name);
            let own = [depscan::kept::FINDINGS, depscan::kept::MANIFEST, depscan::kept::PLAN, depscan::kept::NOTE];
            own.contains(&name.strip_suffix(".seal").unwrap_or(name)).then_some(Class::Result)
        }
        // The folder of a workflow holds what a reports folder does, and what the run said.
        ["runs", _, "events.jsonl" | "output.log" | "chosen.json"] => Some(Class::Result),
        ["runs", _, "session.atom" | "session.parse.json"] => Some(Class::Cache),
        ["runs", _, rest @ ..] => in_reports(rest),
        ["patches", _, name] => {
            let name = settled(name);
            let number = name.strip_suffix(".patch").map(|n| {
                n.strip_suffix(".rejected").or_else(|| n.strip_suffix(".unreviewed")).unwrap_or(n)
            });
            (matches!(name, "patches.json" | "patches.json.seal" | "patches.md") || number.is_some_and(digits)).then_some(Class::Result)
        }
        _ => None,
    }
}

fn report_file(name: &str) -> Option<Class> {
    let atom = Path::new(ATOM_FILENAME);
    let left_out = crate::bom::atom_gen::left_out_path(atom);
    let base = name.strip_suffix(".seal");
    // The files that are sealed, and the atom with what atom says about it.
    match base.unwrap_or(name) {
        "scan-stamp" | "tls-records.json" | "callsites.slices.json" | "reachables.slices.json" => return Some(Class::Cache),
        "report.json" | crate::reviews::FILE | crate::bom::made::RECORD => return Some(Class::Result),
        _ if base.is_some() => return None,
        n if Path::new(n) == atom || Path::new(n) == left_out => return Some(Class::Cache),
        _ => {}
    }
    let sbom = name.strip_prefix("sbom-").and_then(|n| n.strip_suffix(".cdx.json"));
    let made_bom = sbom.is_some_and(|n| LIFECYCLES.iter().any(|l| n == *l || n.ends_with(&format!("-{l}"))));
    let saved = name.strip_prefix("chennai_report_").and_then(|n| n.strip_suffix(".md"));
    let saved = saved.and_then(|n| n.split_once('_')).is_some_and(|(day, time)| digits(day) && digits(time));
    let draft = advisory::is_draft_name(name);
    let fixed = report::FILE_NAMES.contains(&name)
        || [
            rusi::RUSI_REPORT_FILENAME,
            rusi::RUSI_CALLGRAPH_FILENAME,
            rusi::RUSI_DATAFLOW_FILENAME,
            rusi::SYNTAX_MEMORY,
            rusi::COMPILED_MEMORY,
            golem::GOLEM_REPORT_FILENAME,
            golem::GOLEM_DATAFLOW_FILENAME,
            kosi::KOSI_REPORT_FILENAME,
            dosai::DOSAI_DATAFLOWS_FILENAME,
            dosai::DOSAI_METHODS_FILENAME,
            dosai::DOSAI_CRYPTO_FILENAME,
            crate::scan::MEMORY_REPORT,
            blint::BLINT_SBOM_FILENAME,
            produce::AUDIT_FILE,
            produce::PQC_FILE,
            produce::AI_BOM,
        ]
        .contains(&name);
    (fixed || made_bom || saved || draft).then_some(Class::Result)
}

/// Whether a listed file of a reports folder outside `.chen` has a name that chennai or one of its
/// tools gives. Other files there are left alone, even when they appeared during a run.
pub fn is_report_name(parts: &[&str]) -> bool {
    let of_blint = |name: &str| {
        [
            blint::BLINT_METADATA_SUFFIX,
            blint::BLINT_FINDINGS_SUFFIX,
            blint::BLINT_REVIEWS_SUFFIX,
            blint::BLINT_FUZZABLES_SUFFIX,
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    };
    match parts {
        ["reproducers", _, run, ..] => run.starts_with("run-"),
        [name] => in_reports(parts).is_some() || of_blint(name),
        ["parts", _, name] => in_reports(parts).is_some() || of_blint(name),
        _ => in_reports(parts).is_some(),
    }
}

/// What a file is that only the list of the session knows.
pub fn listed_class(parts: &[&str]) -> Class {
    if is_work(parts) { Class::Cache } else { in_reports(parts).unwrap_or(Class::Result) }
}

/// The folders of a reports folder outside `.chen` that only chennai writes into.
pub const REPORT_FOLDERS: [&str; 4] = ["parts", "patches", "reproducers", "runs"];

const IGNORE_HEADER: &str = "# What chennai writes here. `chennai session` removes it.";
/// The entries of the ignore file. The ignore file ignores itself, so that a project without one
/// stays clean.
const IGNORED: [&str; 19] = [
    "/.gitignore",
    "/chennai-reports/",
    "/agent-state/",
    "/chennai-debug-logs/",
    "/facts-memory/",
    "/triage.json",
    "/triage.json.seal",
    "/cache/",
    "/fuzz/",
    "/tool/",
    "/tmp/",
    "/astgen/",
    "/pydeps/",
    "/compilers/",
    "/*.frag",
    "/.chennai-tmp-*",
    "/session.json",
    "/session.json.seal",
    "/session.lock",
];
/// Entries that chennai 1.x wrote.
const EARLIER: [&str; 4] = ["facts-memory/", "chennai-debug-logs/", "chennai-reports/", "agent-state/"];

/// Whether an ignore file holds nothing that a person added.
pub fn is_own_ignore(text: &str) -> bool {
    text.lines().map(str::trim).all(|l| l.is_empty() || l == IGNORE_HEADER || IGNORED.contains(&l) || EARLIER.contains(&l))
}

/// The project that `path` stands for. An atom or a binary stands for the folder that it is in, and
/// what lies in a state root for the project that it is of.
pub fn project_around(path: &Path) -> PathBuf {
    let folder = path.parent().filter(|_| path.is_file()).unwrap_or(path);
    if let Some(project) = places::project_of_state(folder) {
        return project;
    }
    let around = folder.ancestors().find(|a| a.file_name().is_some_and(|n| n == CHEN));
    around.and_then(Path::parent).unwrap_or(folder).to_path_buf()
}

/// Make `.chen/.gitignore` of the project complete, keeping the lines that are there. Nothing is
/// written through a link.
pub fn ignore(project: &Path) {
    // A state root outside of the project is in no repository of it.
    if places::place(project).moved() {
        return;
    }
    let file = project.join(CHEN).join(IGNORE);
    if seal::refuse_links(&file).is_err() || std::fs::create_dir_all(project.join(CHEN)).is_err() {
        return;
    }
    let existing = match seal::read_plain(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        // A file that cannot be read may hold lines of a person.
        Err(_) => return,
    };
    let lines: Vec<&str> = existing.lines().map(str::trim).collect();
    let missing: Vec<&str> = IGNORED.iter().copied().filter(|e| !lines.contains(e)).collect();
    if missing.is_empty() {
        return;
    }
    let mut text = existing.clone();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    if !lines.contains(&IGNORE_HEADER) {
        text.push_str(IGNORE_HEADER);
        text.push('\n');
    }
    for entry in missing {
        text.push_str(entry);
        text.push('\n');
    }
    let _ = report::write_file(&file, &text);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(path: &str) -> Class {
        classify(&path.split('/').collect::<Vec<_>>())
    }

    #[test]
    fn a_path_stands_for_the_project_around_it() {
        let dir = tempfile::tempdir().unwrap();
        let reports = dir.path().join(CHEN).join("chennai-reports");
        std::fs::create_dir_all(&reports).unwrap();
        for file in [reports.join("app.atom"), dir.path().join("app.atom")] {
            std::fs::write(&file, "").unwrap();
            assert_eq!(project_around(&file), dir.path());
        }
        assert_eq!(project_around(&reports), dir.path());
        assert_eq!(project_around(dir.path()), dir.path());
    }

    #[test]
    fn the_names_that_chennai_writes_have_a_class() {
        let hash = "a".repeat(64);
        for (path, expected) in [
            ("chennai-reports/app.atom", Class::Cache),
            ("chennai-reports/app.parse.json", Class::Cache),
            ("chennai-reports/scan-stamp.seal", Class::Cache),
            ("chennai-reports/callsites.slices.json", Class::Cache),
            ("chennai-reports/parts/rust-a/app.atom", Class::Cache),
            ("chennai-reports/files/app.apk-0123456789ab/report.json", Class::Result),
            ("chennai-reports/files/app.apk-0123456789ab/runs/20260101-000000-audit-7-1/output.log", Class::Result),
            ("chennai-reports/.chennai-tmp-x1/app.atom", Class::Cache),
            ("chennai-reports/report.json", Class::Result),
            ("chennai-reports/runs/20260101-000000-audit-7-1/report.json", Class::Result),
            ("chennai-reports/runs/20260101-000000-audit-7-1/events.jsonl", Class::Result),
            ("chennai-reports/runs/20260101-000000-audit-7-1/output.log", Class::Result),
            ("chennai-reports/runs/20260101-000000-audit-7-1/session.atom", Class::Cache),
            ("chennai-reports/report.json.seal", Class::Result),
            ("chennai-reports/.report.md.812.tmp", Class::Result),
            ("chennai-reports/report.html", Class::Result),
            ("chennai-reports/review.json.seal", Class::Result),
            ("chennai-reports/sbom-js-build.cdx.json", Class::Result),
            ("chennai-reports/sbom-build.cdx.json", Class::Result),
            ("chennai-reports/sbom-made.json", Class::Result),
            ("chennai-reports/sbom-made.json.seal", Class::Result),
            ("chennai-reports/chennai_report_20261224_101500.md", Class::Result),
            ("chennai-reports/advisory-F-12ab.md", Class::Result),
            ("chennai-reports/golem-report.json", Class::Result),
            ("chennai-reports/parts/go/golem-report.json", Class::Result),
            ("chennai-reports/patches/F-1/2.rejected.patch", Class::Result),
            ("agent-state/findings.json.seal", Class::State),
            ("conversations/000001735000000-12.json", Class::State),
            ("conversations/000001735000000-12.json.seal", Class::State),
            ("chennai-debug-logs/atom_query-20261224-101500123.json", Class::Cache),
            (&format!("{hash}.frag"), Class::Cache),
            (&format!("cache/{hash}.frag"), Class::Cache),
            (&format!("cache/compilers/{}.macros", "b".repeat(32)), Class::Cache),
            (&format!("compilers/{}.macros", "b".repeat(32)), Class::Cache),
            (&format!("astgen/{hash}/src/a.ts.typemap"), Class::Cache),
            (&format!("astgen/.{hash}.1k2j.tmp/a.js.json"), Class::Cache),
            (&format!("pydeps/flask-3.0.0/{hash}.frag"), Class::Cache),
            ("fuzz/parse/build/src/main.go", Class::Cache),
            ("fuzz/parse/out/judge/0-1.output", Class::Cache),
            ("fuzz/parse/build.log", Class::Cache),
            ("fuzz/parse/chennai-fuzz-runner-aarch64", Class::Cache),
            ("fuzz/parse/accepted.json.seal", Class::State),
            ("fuzz/parse/runs/20260101-000000-ab12/run.json", Class::Result),
            ("fuzz/parse/runs/20260101-000000-ab12/inputs/0123456789abcdef", Class::Result),
            ("triage.json", Class::Decision),
            ("facts-memory/login.md", Class::Decision),
            ("facts-memory/login.md.seal", Class::Decision),
            (".gitignore", Class::Bookkeeping),
            ("session.json.seal", Class::Bookkeeping),
        ] {
            assert_eq!(class(path), expected, "{path}");
        }
    }

    #[test]
    fn a_name_that_only_looks_like_one_of_chennai_belongs_to_a_person() {
        for path in [
            "agents/roles/recon.md",
            "agents/orchestrate.toml",
            "fuzz/parse/target.toml",
            "fuzz/parse/harness/main.go",
            "fuzz/parse/seeds/valid.bin",
            "notes.md",
            "app.atom",
            "my.frag",
            "cache/readme.txt",
            "compilers/gcc.macros",
            "astgen/notes/a.json",
            "chennai-reports/Report.md",
            "chennai-reports/report.md.bak",
            "chennai-reports/app.atom.seal",
            "chennai-reports/notes.txt",
            "chennai-reports/files/app.apk-0123456789ab/notes.txt",
            "chennai-reports/sbom-mine.cdx.json",
            "chennai-reports/patches/F-1/fix.patch",
            "agent-state/todo.json",
            "facts-memory/plan.txt",
            "chennai-debug-logs/build.log",
            "Triage.json",
        ] {
            assert_eq!(class(path), Class::Person, "{path}");
        }
    }

    #[test]
    fn the_ignore_file_keeps_the_lines_of_a_person() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CHEN).join(IGNORE);
        ignore(dir.path());
        let first = std::fs::read_to_string(&file).unwrap();
        assert!(is_own_ignore(&first) && first.contains("/triage.json\n"), "{first}");
        ignore(dir.path());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), first);

        std::fs::write(&file, "facts-memory/\nmine.txt").unwrap();
        ignore(dir.path());
        let merged = std::fs::read_to_string(&file).unwrap();
        assert!(merged.starts_with("facts-memory/\nmine.txt\n") && merged.contains("/cache/"), "{merged}");
        assert!(!is_own_ignore(&merged));
    }

    #[cfg(unix)]
    #[test]
    fn no_ignore_file_is_written_through_a_link() {
        let (dir, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        std::os::unix::fs::symlink(outside.path(), dir.path().join(CHEN)).unwrap();
        ignore(dir.path());
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    }
}
