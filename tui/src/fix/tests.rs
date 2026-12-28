use super::*;
use serde_json::json;

const APP: &str = "import os\n\ndef show(name):\n    os.system(\"cat \" + name)\n";
const DIFF: &str = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -3,2 +3,2 @@ \n def show(name):\n-    os.system(\"cat \" + name)\n+    run([\"cat\", \"--\", name])\n";

/// A project, and the folder with the patches that a run wrote for the finding `F-1`.
struct Project {
    dir: tempfile::TempDir,
}

impl Project {
    fn new() -> Project {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.py"), APP).unwrap();
        Project { dir }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn reports(&self) -> PathBuf {
        self.root().join(".chen/chennai-reports")
    }

    fn write(&self, below: &str, patch: &str, sealed: bool) -> PathBuf {
        let folder = self.reports().join(below).join("patches/F-1");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("1.patch"), patch).unwrap();
        let list = json!({"finding": "F-1", "note": null, "patches": [{
            "number": 1, "state": "verified", "title": "Run without a shell", "explanation": "No shell reads it.",
            "file": "1.patch", "reasons": [], "checks": {"notes": ["app.py parses"]},
            "review": {"accepted": true, "reason": "Fine."},
            "digest": digest(patch.as_bytes()), "before": {"app.py": digest(APP.as_bytes())},
        }]})
        .to_string();
        let file = folder.join("patches.json");
        match sealed {
            true => seal::write(&file, &list).unwrap(),
            false => std::fs::write(&file, list).unwrap(),
        }
        folder
    }

    fn load(&self) -> Loaded {
        load(&self.reports(), Some(self.root()), "F-1")
    }
}

#[test]
fn a_sealed_run_says_what_it_found_and_a_file_of_the_project_does_not() {
    let project = Project::new();
    project.write("", DIFF, true);
    let loaded = project.load();
    let shown = &loaded.proposals[0];
    assert_eq!((shown.verdict, shown.title.as_str()), (Some(Verdict::Verified), "Run without a shell"));
    assert!(shown.warnings.is_empty(), "{:?}", shown.warnings);
    assert_eq!(shown.why, ["The reviewer: Fine.", "Checked: app.py parses"]);
    assert_eq!((shown.files[0].name.as_str(), shown.files[0].added), ("app.py", 1));
    let command = shown.command.as_ref().unwrap();
    assert!(command.starts_with("git -C ") && command.ends_with("1.patch"), "{command}");

    // The same files as a project could bring them.
    let project = Project::new();
    project.write("", DIFF, false);
    let shown = &project.load().proposals[0];
    assert_eq!(shown.verdict, None);
    assert!(shown.warnings[0].contains("may have come with the project"), "{:?}", shown.warnings);
    assert!(shown.why.is_empty(), "{:?}", shown.why);

    // A patch that was changed after the run wrote it.
    let project = Project::new();
    let folder = project.write("", DIFF, true);
    std::fs::write(folder.join("1.patch"), DIFF.replace("cat", "curl")).unwrap();
    let shown = &project.load().proposals[0];
    assert_eq!(shown.verdict, None);
    assert!(shown.warnings[0].contains("was changed after"), "{:?}", shown.warnings);
}

#[test]
fn what_a_project_brings_comes_after_what_a_run_wrote() {
    let project = Project::new();
    project.write("", DIFF, true);
    for i in 0..MOST + 5 {
        project.write(&format!("runs/2{i}"), DIFF, false);
    }
    let loaded = project.load();
    assert_eq!(loaded.proposals.len(), MOST);
    assert_eq!(loaded.proposals[0].verdict, Some(Verdict::Verified));
    assert!(loaded.proposals[1..].iter().all(|p| !p.trusted));
}

#[test]
fn a_patch_that_does_more_than_change_lines_has_no_command_and_says_so() {
    let project = Project::new();
    project.write("", &DIFF.replace("--- a/app.py", "old mode 100644\nnew mode 100755\n--- a/app.py"), true);
    let shown = &project.load().proposals[0];
    assert!(shown.command.is_err());
    assert!(shown.warnings.iter().any(|w| w.contains("old mode 100644")), "{:?}", shown.warnings);
}

#[test]
fn the_runs_of_workflows_are_read_too() {
    let project = Project::new();
    project.write("runs/20270101-000000-patch-1", DIFF, true);
    assert_eq!(project.load().proposals.len(), 1);
    assert_eq!(load_run(&project.reports().join("runs/20270101-000000-patch-1"), Some(project.root())).proposals.len(), 1);
    assert!(load(&project.reports(), Some(project.root()), "F-2").proposals.is_empty());
    assert!(load(&project.reports(), Some(project.root()), "../..").proposals.is_empty());
}

#[test]
fn a_file_that_has_changed_is_named() {
    let project = Project::new();
    project.write("", DIFF, true);
    let file = project.root().join("app.py");
    for (now, said) in [
        (format!("# a comment\n{APP}"), "have moved"),
        (APP.replace("import os", "import os, re"), "The lines that it changes have not"),
        (APP.replace("    os.system(\"cat \" + name)", "    run([\"cat\", \"--\", name])"), "may have been applied"),
        (APP.replace("cat ", "head "), "git apply will refuse"),
    ] {
        std::fs::write(&file, &now).unwrap();
        let warnings = project.load().proposals[0].warnings.join(" ");
        assert!(warnings.contains(said), "{said}: {warnings}");
    }
}

#[test]
fn what_is_not_seen_is_written_out_and_said() {
    let project = Project::new();
    project.write("", &DIFF.replace("cat", "c\u{202e}t"), true);
    let shown = &project.load().proposals[0];
    assert!(shown.warnings.iter().any(|w| w.contains("not seen")), "{:?}", shown.warnings);
    let text: String = shown.files[0].lines.iter().map(|l| l.text.as_str()).collect();
    assert!(!text.contains('\u{202e}'));
}

#[test]
fn a_name_that_leads_out_of_the_folder_is_not_read() {
    let project = Project::new();
    let folder = project.write("", DIFF, false);
    let list = std::fs::read_to_string(folder.join("patches.json")).unwrap();
    for name in ["../../../app.py", "/etc/passwd", "x.txt"] {
        std::fs::write(folder.join("patches.json"), list.replace("\"1.patch\"", &format!("\"{name}\""))).unwrap();
        assert!(project.load().proposals.is_empty(), "{name}");
    }
}

#[cfg(unix)]
#[test]
fn a_folder_that_is_a_link_is_not_followed() {
    let project = Project::new();
    let other = Project::new();
    let folder = other.write("", DIFF, true);
    std::fs::create_dir_all(project.reports().join("patches")).unwrap();
    std::os::unix::fs::symlink(folder, project.reports().join("patches/F-1")).unwrap();
    assert!(project.load().proposals.is_empty());
}
