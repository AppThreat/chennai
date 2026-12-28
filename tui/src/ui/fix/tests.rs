use crate::app::App;
use crate::diff;
use crate::fix::{Loaded, Page, Proposal, Verdict};
use crate::model::Summary;
use crate::ui::testing::{SIZES, drawn, lines_of};
use crate::ui::theme::Theme;

fn proposal(number: usize, verdict: Option<Verdict>) -> Proposal {
    let patch = "--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n import os\n-os.system(\"cat \" + name)\n+run([\"cat\", name])\n";
    Proposal {
        trusted: true,
        number,
        verdict,
        title: "Run without a shell".into(),
        explanation: "No shell reads the name.".into(),
        why: vec!["The test command fails.".into()],
        path: "1.patch".into(),
        files: diff::parse(patch, |_, code| code.iter().map(|_| Vec::new()).collect()),
        warnings: vec!["a.py has changed since the patch was made.".into()],
        command: Ok("git -C /p apply /p/1.patch".into()),
    }
}

fn app(proposals: Vec<Proposal>) -> App {
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.fix = Some(Box::new(Page::of("a.py:2 A shell command", Loaded { proposals, notes: Vec::new() })));
    app
}

#[test]
fn the_old_code_is_beside_the_new_one_from_100_columns_on() {
    let mut app = app(vec![proposal(1, Some(Verdict::Verified)), proposal(2, Some(Verdict::Rejected))]);
    for theme in [Theme::dark(), Theme::no_color()] {
        for (width, height) in SIZES {
            let lines = lines_of(&drawn(&mut app, &theme, width, height));
            let text = lines.join("\n");
            for part in ["1 verified", "2 rejected", "verified:", "has changed", "git -C /p apply /p/1.patch", "+1 -1"] {
                assert!(text.contains(part), "{width}x{height} has no {part:?}:\n{text}");
            }
            let row = lines.iter().position(|l| l.contains("os.system")).unwrap();
            assert_eq!(lines[row].contains("run(["), width >= 100, "{width}x{height}: {}", lines[row]);
            // Without colors the marks say what was removed and added.
            assert!(lines[row].contains("- os.system"), "{}", lines[row]);
        }
    }
}

#[test]
fn another_patch_shows_its_state_and_why() {
    let mut app = app(vec![proposal(1, Some(Verdict::Verified)), proposal(2, None)]);
    app.fix_move(crate::keys::Action::NextPatch);
    let text = lines_of(&drawn(&mut app, &Theme::dark(), 120, 40)).join("\n");
    assert!(text.contains("2 not checked here") && text.contains("its checks are not known"), "{text}");
    app.fix_move(crate::keys::Action::NextPatch);
    assert_eq!(app.fix.as_ref().unwrap().chosen, 0);
    app.copy_fix();
    assert_eq!(app.clipboard_request.as_deref(), Some("git -C /p apply /p/1.patch"));
}

#[test]
fn without_a_patch_a_run_is_offered() {
    let mut app = app(Vec::new());
    let text = lines_of(&drawn(&mut app, &Theme::dark(), 80, 24)).join("\n");
    assert!(text.contains("There is no patch for this finding yet") && text.contains("start a patch run"), "{text}");
    app.start_fix();
    assert!(app.fix.is_none());
    assert_eq!(app.requested, Some(crate::hub::Request::Start(crate::hub::Start::Patch)));
}
