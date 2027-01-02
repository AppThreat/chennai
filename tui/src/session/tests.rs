//! A project that tries to make a removal take something that is not chennai's.

use super::plan::{self, Action, Plan};
use super::*;
use crate::shared::programs::RealPath;
use sha2::{Digest, Sha256};

/// Every file, folder and link below `roots`, with the content of each file and the target of
/// each link. Links are not followed.
fn snapshot(roots: &[&Path]) -> BTreeMap<PathBuf, String> {
    let mut found = BTreeMap::new();
    let mut pending: Vec<PathBuf> = roots.iter().map(|r| r.to_path_buf()).collect();
    while let Some(path) = pending.pop() {
        let Ok(metadata) = path.symlink_metadata() else { continue };
        let value = if metadata.file_type().is_symlink() {
            format!("link to {}", std::fs::read_link(&path).unwrap().display())
        } else if metadata.is_dir() {
            pending.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            "folder".into()
        } else if !metadata.is_file() {
            // A program that watches the repository for git leaves a socket in it.
            "neither file nor folder".into()
        } else {
            let hash = Sha256::digest(std::fs::read(&path).unwrap());
            format!("{hash:02x?} {}", metadata.permissions().readonly())
        };
        found.insert(path, value);
    }
    found
}

fn put(path: &Path, content: &str) -> PathBuf {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    path.to_path_buf()
}

struct Hostile {
    /// Holds everything, so that the parent of the project is watched too.
    _root: tempfile::TempDir,
    top: PathBuf,
    project: PathBuf,
    reports: PathBuf,
    archives: tempfile::TempDir,
    /// What no action may change or remove.
    foreign: Vec<PathBuf>,
    /// What chennai made, by class.
    cache: Vec<PathBuf>,
    results: Vec<PathBuf>,
    decisions: Vec<PathBuf>,
}

fn hostile() -> Hostile {
    let root = tempfile::tempdir().unwrap();
    let top = root.path().real_path().unwrap();
    let project = top.join("app");
    let reports = top.join("reports");
    let outside = top.join("elsewhere");
    let chen = project.join(".chen");
    let own = chen.join("chennai-reports");
    let hash = "a".repeat(64);
    let mut foreign = vec![
        put(&project.join("src/main.py"), "print()\n"),
        put(&project.join(".chennai/threat-model.md"), "mine\n"),
        put(&project.join("app.atom"), "a file of the person\n"),
        put(&project.join("report.md"), "a file of the person\n"),
        put(&chen.join("agents/roles/recon.md"), "my role\n"),
        put(&chen.join("notes.txt"), "mine\n"),
        put(&chen.join("cache/readme.txt"), "mine\n"),
        put(&own.join("Report.md.bak"), "mine\n"),
        put(&own.join("patches/F-1/mine.patch"), "mine\n"),
        put(&outside.join("precious.txt"), "precious\n"),
        put(&outside.join("report.md"), "precious\n"),
        put(&outside.join("findings.json"), "precious\n"),
        put(&reports.join("thesis.md"), "mine\n"),
        put(&reports.join("report.html"), "was here before chennai\n"),
    ];
    put(&chen.join(".gitignore"), "mine.txt\n");

    // A run records what appears in a reports folder outside .chen.
    let recording = Recording::start(&project, &reports);
    let results = vec![
        put(&reports.join("report.md"), "chennai\n"),
        put(&reports.join("patches/F-1/1.patch"), "chennai\n"),
        put(&own.join("report.md"), "chennai\n"),
        put(&own.join("golem-report.json"), "{}\n"),
        put(&chen.join("agent-state/findings.json"), "{}\n"),
    ];
    // Appeared during the run, but is no name that chennai gives.
    foreign.push(put(&reports.join("saved-by-the-person.txt"), "mine\n"));
    let cache = vec![
        put(&own.join("app.atom"), "atom"),
        put(&chen.join(format!("{hash}.frag")), "frag"),
        put(&chen.join(format!("astgen/{hash}/a.js.json")), "{}"),
        put(&chen.join(format!("pydeps/flask/{hash}.frag")), "frag"),
        put(&chen.join("chennai-debug-logs/atom-20261224-101500123.json"), "{}"),
    ];
    drop(recording);

    let decision = chen.join("triage.json");
    seal::write(&decision, "{}").unwrap();
    let decisions = vec![decision, chen.join("triage.json.seal")];
    let archives = tempfile::tempdir().unwrap();
    Hostile { _root: root, top, project, reports, archives, foreign, cache, results, decisions }
}

/// Links that lead out of the project from places whose names are chennai's.
#[cfg(unix)]
fn plant_links(hostile: &mut Hostile) {
    use std::os::unix::fs::symlink;
    let outside = hostile.top.join("elsewhere");
    let chen = hostile.project.join(".chen");
    for (target, link) in [
        (outside.clone(), chen.join("astgen").join("b".repeat(64))),
        (outside.clone(), chen.join("chennai-reports/parts")),
        (outside.join("precious.txt"), chen.join("chennai-reports/report.sarif")),
        (outside.clone(), chen.join("facts-memory")),
        (outside.clone(), hostile.reports.join("reproducers")),
    ] {
        symlink(target, link).unwrap();
    }
    hostile.foreign.push(outside);
}

/// The same with junctions, which Windows lets every user make.
#[cfg(windows)]
fn plant_links(hostile: &mut Hostile) {
    let outside = hostile.top.join("elsewhere");
    let chen = hostile.project.join(".chen");
    for link in [
        chen.join("astgen").join("b".repeat(64)),
        chen.join("chennai-reports").join("parts"),
        chen.join("facts-memory"),
        hostile.reports.join("reproducers"),
    ] {
        junction(&link, &outside);
    }
    hostile.foreign.push(outside);
}

#[cfg(windows)]
fn junction(link: &Path, target: &Path) {
    let made = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).args([link, target]).output().unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
}

#[cfg(windows)]
#[test]
fn a_chen_folder_that_is_a_junction_is_not_looked_into() {
    let (root, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let project = root.path().real_path().unwrap();
    let kept = put(&elsewhere.path().join(format!("{}.frag", "a".repeat(64))), "frag");
    junction(&project.join(".chen"), elsewhere.path());
    let why = plan::plan(&project, Action::Delete { decisions: true }).unwrap_err();
    assert!(why.contains("is a link"), "{why}");
    assert!(kept.is_file());
}

#[test]
fn a_file_with_a_second_name_is_kept() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().real_path().unwrap().join("app");
    let frag = put(&project.join(".chen").join(format!("{}.frag", "a".repeat(64))), "frag");
    std::fs::hard_link(&frag, project.join("second-name")).unwrap();
    let plan = plan::plan(&project, Action::Clear).unwrap();
    assert!(plan.remove.is_empty(), "{:?}", plan.remove);
    assert!(plan.keep[0].1.contains("hard link"), "{:?}", plan.keep);
}

fn run(hostile: &Hostile, action: Action) -> (Plan, plan::Done) {
    let before = snapshot(&[&hostile.top, hostile.archives.path()]);
    let plan = plan::plan(&hostile.project, action).unwrap();
    assert_eq!(snapshot(&[&hostile.top, hostile.archives.path()]), before, "making a plan changed something");
    let done = plan::apply(&plan, Some(hostile.archives.path())).unwrap();
    let after = snapshot(&[&hostile.top]);
    for path in &hostile.foreign {
        for (name, value) in before.iter().filter(|(p, _)| p.starts_with(path)) {
            assert_eq!(after.get(name), Some(value), "{} was touched", name.display());
        }
    }
    // Nothing that was not planned is gone or changed.
    for (path, value) in before.iter().filter(|(p, v)| v.as_str() != "folder" && p.starts_with(&hostile.top)) {
        let planned = plan.remove.iter().any(|f| f.path == *path);
        let books = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with("session."));
        assert!(planned || books || after.get(path) == Some(value), "{} was not planned", path.display());
    }
    (plan, done)
}

fn gone(paths: &[PathBuf]) -> bool {
    paths.iter().all(|p| p.symlink_metadata().is_err())
}

fn there(paths: &[PathBuf]) -> bool {
    paths.iter().all(|p| p.symlink_metadata().is_ok())
}

#[test]
fn clear_removes_the_caches_and_nothing_else() {
    let mut hostile = hostile();
    plant_links(&mut hostile);
    let (_, done) = run(&hostile, Action::Clear);
    assert!(done.failed.is_empty(), "{:?}", done.failed);
    assert!(gone(&hostile.cache), "{:?}", done.removed);
    assert!(there(&hostile.results) && there(&hostile.decisions));
}

#[test]
fn archive_packs_the_results_before_it_removes_them() {
    let mut hostile = hostile();
    plant_links(&mut hostile);
    let (_, done) = run(&hostile, Action::Archive);
    assert!(done.failed.is_empty(), "{:?}", done.failed);
    assert!(gone(&hostile.cache) && gone(&hostile.results) && there(&hostile.decisions));

    let path = done.archive.unwrap();
    assert!(path.starts_with(hostile.archives.path()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let file = File::open(&path).unwrap();
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let mut names: Vec<String> = Vec::new();
    for entry in tar.entries().unwrap() {
        let entry = entry.unwrap();
        assert!(entry.header().entry_type().is_file());
        let name = entry.path().unwrap().to_string_lossy().into_owned();
        assert!(!name.starts_with('/') && !name.contains(".."), "{name}");
        names.push(name);
    }
    for name in [".chen/triage.json", ".chen/chennai-reports/report.md", "reports-1/report.md", "MANIFEST.json"] {
        assert!(names.iter().any(|n| n == name), "{name} is not in {names:?}");
    }
    let foreign = ["thesis", "notes", "precious", "saved-by"];
    assert!(!names.iter().any(|n| foreign.iter().any(|f| n.contains(f))), "{names:?}");
    let listing = plan::list(&hostile.project, Some(hostile.archives.path())).unwrap();
    assert_eq!(listing.archives.len(), 1);
}

#[test]
fn delete_keeps_decisions_until_they_are_asked_for() {
    let mut hostile = hostile();
    plant_links(&mut hostile);
    let (_, done) = run(&hostile, Action::Delete { decisions: false });
    assert!(done.failed.is_empty(), "{:?}", done.failed);
    assert!(gone(&hostile.cache) && gone(&hostile.results) && there(&hostile.decisions));

    let (_, done) = run(&hostile, Action::Delete { decisions: true });
    assert!(done.failed.is_empty(), "{:?}", done.failed);
    assert!(gone(&hostile.decisions));
    // The files of the person keep .chen, with its ignore file.
    let chen = hostile.project.join(".chen");
    assert!(chen.join("notes.txt").exists() && chen.join(".gitignore").exists());
}

#[test]
fn delete_leaves_no_trace_in_a_project_that_only_chennai_wrote_in() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap().join("app");
    put(&project.join("main.go"), "package main\n");
    let before = snapshot(&[&project]);
    let own = project.join(".chen/chennai-reports");
    let recording = Recording::start(&project, &own);
    put(&own.join("report.json"), "{}");
    put(&own.join("a-file-of-a-new-tool.bin"), "x");
    put(&project.join(".chen/cache").join(format!("{}.frag", "c".repeat(64))), "x");
    drop(recording);
    let plan = plan::plan(&project, Action::Delete { decisions: false }).unwrap();
    let done = plan::apply(&plan, None).unwrap();
    assert!(done.failed.is_empty(), "{:?}", done.failed);
    assert_eq!(snapshot(&[&project]), before);
}

#[test]
fn a_list_that_chennai_did_not_seal_removes_nothing() {
    let hostile = hostile();
    let precious = hostile.top.join("elsewhere");
    let state = |p: &Path| state_of(&p.metadata().unwrap());
    let forged = serde_json::json!({
        "schema": SCHEMA,
        "files": {"notes.txt": state(&hostile.project.join(".chen/notes.txt"))},
        "folders": {
            precious.to_str().unwrap(): {"report.md": state(&precious.join("report.md"))},
            hostile.project.to_str().unwrap(): {"app.atom": state(&hostile.project.join("app.atom"))},
        },
    });
    put(&Record::path(&hostile.project), &forged.to_string());
    let (plan, _) = run(&hostile, Action::Delete { decisions: true });
    assert!(plan.notes.iter().any(|n| n.contains("was not written by chennai")), "{:?}", plan.notes);
    // The forged list is left for the person to look at, and the outside reports stay.
    assert!(Record::path(&hostile.project).exists() && hostile.reports.join("report.md").exists());
}

#[test]
fn a_listed_file_that_changed_is_kept() {
    let hostile = hostile();
    let report = put(&hostile.reports.join("report.md"), "edited by the person\n");
    let (plan, _) = run(&hostile, Action::Delete { decisions: false });
    assert!(report.exists());
    assert!(plan.keep.iter().any(|(f, why)| f.path == report && why.starts_with("changed")), "{:?}", plan.keep);
}

#[test]
fn a_file_that_changes_between_the_plan_and_the_removal_is_kept() {
    let hostile = hostile();
    let plan = plan::plan(&hostile.project, Action::Clear).unwrap();
    let atom = put(&hostile.cache[0], "another content");
    let done = plan::apply(&plan, None).unwrap();
    assert!(atom.exists() && done.failed.iter().any(|(_, why)| why.contains("changed")), "{:?}", done.failed);
}

#[cfg(unix)]
#[test]
fn a_folder_that_becomes_a_link_after_the_plan_leads_nowhere() {
    let hostile = hostile();
    let own = hostile.project.join(".chen/chennai-reports");
    let plan = plan::plan(&hostile.project, Action::Delete { decisions: false }).unwrap();
    let outside = hostile.top.join("moved");
    std::fs::rename(&own, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &own).unwrap();
    let before = snapshot(&[&outside]);
    let done = plan::apply(&plan, None).unwrap();
    assert_eq!(snapshot(&[&outside]), before);
    assert!(!done.failed.is_empty());
}

#[cfg(unix)]
#[test]
fn hard_linked_and_read_only_files_are_kept() {
    let hostile = hostile();
    let other = hostile.top.join("elsewhere/other-name");
    std::fs::hard_link(&hostile.cache[0], &other).unwrap();
    let mut permissions = hostile.cache[1].metadata().unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&hostile.cache[1], permissions).unwrap();
    run(&hostile, Action::Clear);
    assert!(there(&hostile.cache[..2]) && other.exists() && gone(&hostile.cache[2..]));
}

#[cfg(unix)]
#[test]
fn nothing_is_removed_when_the_chen_folder_is_a_link() {
    let hostile = hostile();
    let chen = hostile.project.join(".chen");
    let moved = hostile.top.join("moved");
    std::fs::rename(&chen, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &chen).unwrap();
    let before = snapshot(&[&hostile.top]);
    for action in [Action::Clear, Action::Archive, Action::Delete { decisions: true }] {
        let why = plan::plan(&hostile.project, action).unwrap_err();
        assert!(why.contains("is a link"), "{why}");
    }
    assert!(plan::list(&hostile.project, None).unwrap().files.is_empty());
    drop(Recording::start(&hostile.project, &chen.join("chennai-reports")));
    assert_eq!(snapshot(&[&hostile.top]), before);
}

#[test]
fn nothing_is_removed_from_the_home_folder_or_the_root() {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap();
    let root = std::env::temp_dir().ancestors().last().unwrap().to_path_buf();
    for path in [PathBuf::from(home), root] {
        let why = plan::plan(&path, Action::Delete { decisions: true }).unwrap_err();
        assert!(why.starts_with("nothing is removed"), "{why}");
    }
}

#[test]
fn what_git_tracks_is_kept() {
    let hostile = hostile();
    let git = |args: &[&str]| {
        let done = std::process::Command::new("git").args(args).current_dir(&hostile.project).output().unwrap();
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    };
    git(&["init", "-q"]);
    git(&["add", "-f", ".chen/chennai-reports/report.md", ".chen/chennai-reports/app.atom"]);
    let (plan, _) = run(&hostile, Action::Delete { decisions: false });
    assert!(hostile.cache[0].exists() && hostile.results[2].exists());
    let committed = plan.keep.iter().filter(|(_, why)| why == "is committed to git").count();
    assert_eq!(committed, 2, "{:?}", plan.keep);
}

#[test]
fn an_archive_that_cannot_be_written_removes_nothing() {
    let hostile = hostile();
    // A file where the folder of the archives would be.
    let blocked = put(&hostile.archives.path().join("blocked"), "");
    let plan = plan::plan(&hostile.project, Action::Archive).unwrap();
    let mut before = snapshot(&[&hostile.top]);
    assert!(plan::apply(&plan, Some(&blocked)).is_err());
    assert!(plan::apply(&plan, Some(&hostile.project.join("archives-inside"))).is_err());
    assert!(plan::apply(&plan, None).is_err());
    let mut after = snapshot(&[&hostile.top]);
    for seen in [&mut before, &mut after] {
        seen.retain(|p, _| !p.ends_with(".chen/session.lock") && !p.ends_with("archives-inside"));
    }
    assert_eq!(after, before);
}

#[test]
fn another_chennai_in_the_project_stops_a_removal() {
    let hostile = hostile();
    let plan = plan::plan(&hostile.project, Action::Clear).unwrap();
    // A lock of another open file stands for another process.
    let other = File::create(hostile.project.join(".chen/session.lock")).unwrap();
    other.lock_shared().unwrap();
    let why = plan::apply(&plan, None).unwrap_err();
    assert!(why.contains("another chennai"), "{why}");
    assert!(there(&hostile.cache));
    drop(other);

    // The lock of this process does not.
    let recording = Recording::start(&hostile.project, &hostile.project.join(".chen/chennai-reports"));
    plan::apply(&plan, None).unwrap();
    assert!(gone(&hostile.cache));
    drop(recording);
}

#[test]
fn the_shared_caches_are_cleared_and_other_files_in_them_stay() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let (cache, go) = (root.join("jvm-engine"), root.join("sandbox/go-build"));
    let id = "0a".repeat(32);
    let own = [
        put(&cache.join("abc123/.complete"), ""),
        put(&cache.join("abc123/lib/a.jar"), "jar"),
        put(&go.join("README"), "go"),
        put(&go.join("0a").join(format!("{id}-d")), "built"),
    ];
    let foreign = [
        put(&root.join("other/a.jar"), "x"),
        put(&go.join("0a/notes-d"), "mine"),
        put(&go.join("mine/a").join(format!("{id}-d")), "x"),
        put(&cache.join("notes.txt"), "mine"),
        put(&cache.join("abc123/lib/notes.txt"), "mine"),
        put(&cache.join("my folder/a.jar"), "x"),
    ];
    assert!(plan::plan_all(Some(&root), true).remove.is_empty());
    let done = plan::apply_all(&plan::plan_all(Some(&root), false));
    assert!(done.failed.is_empty(), "{:?}", done.failed);
    assert!(gone(&own) && there(&foreign));
}

#[test]
fn an_atom_in_the_reports_folder_stands_for_its_project() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap();
    let atom = put(&project.join(".chen/chennai-reports/app.atom"), "atom");
    drop(Recording::start(&atom, &atom.join(".chen/chennai-reports")));
    assert!(!project.join(".chen/chennai-reports/.chen").exists());
    assert!(project.join(".chen/.gitignore").exists());
}

#[test]
fn what_an_open_project_got_so_far_is_known_as_chennais() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().real_path().unwrap();
    let reports = project.join("out");
    std::fs::create_dir_all(project.join(".chen")).unwrap();
    let recording = Recording::start(&project, &reports);
    let report = put(&reports.join("report.json"), "{}");
    let plan = plan::plan(&project, Action::Delete { decisions: false }).unwrap();
    assert!(plan.remove.iter().any(|f| f.path == report), "{:?}", plan.keep);
    drop(recording);
}

#[test]
fn a_role_that_a_person_writes_during_a_run_is_never_listed() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap();
    let chen = project.join(".chen");
    std::fs::create_dir(&chen).unwrap();
    let recording = Recording::start(&project, &chen);
    let role = put(&chen.join("agents/roles/new.md"), "mine\n");
    drop(recording);
    // Even a sealed list that names it does not make it removable.
    let mut record = Record::read(&project).unwrap();
    record.files.insert("agents/roles/new.md".into(), state_of(&role.metadata().unwrap()));
    record.write(&project).unwrap();
    let plan = plan::plan(&project, Action::Delete { decisions: true }).unwrap();
    plan::apply(&plan, None).unwrap();
    assert!(role.exists());
}
