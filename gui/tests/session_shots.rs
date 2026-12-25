//! Pictures of a window with several projects and their workflows, for looking at. They are not
//! compared with anything, so they are only made when asked for:
//!
//! ```text
//! CHENNAI_GUI_PROJECTS=/copy/one:/copy/two:/copy/three:/copy/four \
//!     CHENNAI_GUI_SHOTS=/path/for/the/pictures \
//!     cargo test --test session_shots -- --ignored --nocapture
//! ```
//!
//! The projects are opened as the program opens them, which writes their analysis into them. The
//! workflows are those of a script, so that no model is asked anything.

#![cfg(unix)]

mod support;

use chennai::hub::{Start, Status};
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::args::Args;
use chennai_gui::state::settings::Theme;
use chennai_gui::state::start::Phase;
use chennai_gui::state::workflows::Item;
use chennai_gui::state::{Section, State};
use rune::Runtime;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const SCRIPT: &str = r#"#!/bin/sh
what=other
while [ $# -gt 0 ]; do
  case "$1" in scan|audit|patch) what=$1 ;; esac
  [ "$1" = --events ] && events=$2
  [ "$1" = --reports-dir ] && out=$2
  shift
done
say() { echo "$1" >> "$events"; }
stage() { say '{"v":1,"event":"stage","name":"'$1'","state":"started"}'
  say '{"v":1,"event":"stage","name":"'$1'","state":"ended","seconds":'$2',"tokens":'$3',"findings":'$4'}'; }
echo "reading the atom"
say '{"v":1,"event":"started","workflow":"'$what'","pid":1}'
case $what in
patch)
  mkdir -p "$out/patches/F"
  cat > "$out/patches/F/fix.patch" <<'PATCH'
diff --git a/util/database/query.go b/util/database/query.go
--- a/util/database/query.go
+++ b/util/database/query.go
@@ -12,7 +12,7 @@ func Find(db *sql.DB, id string) (*sql.Rows, error) {
 	if id == "" {
 		return nil, errNoID
 	}
-	query := fmt.Sprintf("SELECT * FROM profile WHERE id = %s", id)
-	return db.Query(query)
+	const query = "SELECT * FROM profile WHERE id = $1"
+	return db.Query(query, id)
 }
 
PATCH
  printf 'The value of the request is now a parameter of the query. The change was not applied.\n' > "$out/patches/F/patches.md"
  ;;
audit)
  stage recon 41 18230 3
  stage hunt 188 96400 7
  say '{"v":1,"event":"stage","name":"verify","state":"started"}'
  say '{"v":1,"event":"usage","input_tokens":118200,"output_tokens":9800,"weighted_tokens":128000}'
  exec sleep 600
  ;;
*)
  stage analyze 12 0 0
  stage flows 7 0 5
  if [ $what = scan ]; then
    printf '## Coverage\n\nThe run is incomplete.\n\n- **Languages:** java\n- **Not assessed:** the rules of one language were not applied\n' > "$out/report.md"
    say '{"v":1,"event":"result","status":"partial","summary":""}'
    exit 0
  fi
  ;;
esac
say '{"v":1,"event":"result","status":"done","summary":""}'
"#;

#[test]
#[ignore = "makes pictures of real projects; see the top of the file"]
fn write_the_screenshots_of_several_projects() {
    let projects: Vec<PathBuf> =
        std::env::split_paths(&std::env::var_os("CHENNAI_GUI_PROJECTS").expect("CHENNAI_GUI_PROJECTS")).collect();
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    let engine = std::env::var("CHENNAI_GUI_ENGINE").ok();
    std::fs::create_dir_all(&shots).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("run.sh");
    std::fs::write(&program, SCRIPT).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let asking = dir.path().join("payment-gateway");
    std::fs::create_dir(&asking).unwrap();
    let _process = chennai::startup::prepare_process(None, || {}).unwrap();
    chennai::startup::use_rules(&[]).unwrap();

    for (theme, size, tag) in [
        (Theme::Light, SIZE, "light"),
        (Theme::Dark, SIZE, "dark"),
        (Theme::Light, MIN, "light-small"),
        (Theme::Dark, MIN, "dark-small"),
    ] {
        let mut state = State::new(Args { engine: engine.clone(), ..Default::default() });
        state.settings.theme = theme;
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();

        macro_rules! until {
            ($done:expr) => {
                for turn in 0.. {
                    stepper.step_frame().unwrap();
                    let rt = stepper.runtime_mut();
                    if turn > 2 && $done(rt) {
                        break;
                    }
                    assert!(turn < 60_000, "it did not happen");
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            };
        }
        macro_rules! shot {
            ($what:expr) => {{
                for _ in 0..90 {
                    stepper.step_frame().unwrap();
                }
                let picture = stepper.read_rgba_buffer().unwrap();
                let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
                std::fs::write(shots.join(format!("{}-{tag}.png", $what)), png).unwrap();
            }};
        }
        macro_rules! act {
            ($change:expr) => {{
                let handle = stepper.runtime_mut().state.jobs.handle().unwrap();
                handle.update($change);
                for _ in 0..4 {
                    stepper.step_frame().unwrap();
                }
            }};
        }

        until!(|rt: &mut Runtime<State>| rt.state.jobs.handle().is_some());
        for path in &projects {
            let path = path.clone();
            act!(move |s, _| chennai_gui::bridge::open(s, path));
            loop {
                until!(|rt: &mut Runtime<State>| {
                    rt.state.question().is_some() || matches!(rt.state.start.phase, Phase::Failed(_) | Phase::Open)
                });
                let Some(question) = stepper.runtime_mut().state.question().map(str::to_string) else { break };
                let yes = !question.to_lowercase().contains("install");
                act!(move |s, tx| s.answer(yes, tx));
            }
            assert!(!matches!(stepper.runtime_mut().state.start.phase, Phase::Failed(_)), "the start failed");
            until!(|rt: &mut Runtime<State>| {
                rt.state.app().is_some_and(|a| {
                    a.init_phase == chennai::app::InitPhase::Ready
                        && !matches!(a.findings.progress, chennai::findings::Progress::Waiting | chennai::findings::Progress::Running)
                })
            });
        }
        let script = program.clone();
        act!(move |s, tx| {
            s.hub.set_program(script);
            let mut template = s.hub.template().clone();
            (template.config.enabled, template.config.api_key) = (true, None);
            s.hub.set_template(template);
            s.hub.limits.workflows = 2;
            s.switch_project(0, tx);
        });
        // An earlier scan, then an audit, a scan behind it and a patch that waits.
        act!(|s, tx| {
            s.go(Section::Workflows);
            s.start_workflow(Start::Scan, tx);
        });
        until!(|rt: &mut Runtime<State>| rt.state.workflows_here().any(|w| w.status == Status::Partial));
        act!(|s, tx| {
            s.start_workflow(Start::Audit { objective: Some("injection in the handlers".into()), token_budget: Some(500_000) }, tx);
            s.start_workflow(Start::Question("Which handlers read files by a name from the request?".into()), tx);
        });
        until!(|rt: &mut Runtime<State>| rt.state.workflows_here().any(|w| w.record.stages.len() == 3));
        act!(|s, _| {
            let audit = s.workflows_here().find(|w| w.record.stages.len() == 3).unwrap().number;
            s.go(Section::Findings);
            let ids: Vec<String> = s.app().unwrap().findings.all.iter().take(3).map(|f| f.id.clone()).collect();
            s.findings.ticked.extend(ids);
            s.workflows.chosen = Some(Item::Now(audit));
        });
        shot!("findings-ticked");
        act!(|s, _| s.compare = true);
        shot!("compare");
        act!(|s, tx| {
            s.compare = false;
            s.patch_findings(tx);
        });
        shot!("patches-question");
        act!(|s, tx| {
            s.start_patches(tx);
            let audit = s.workflows_here().find(|w| w.record.stages.len() == 3).unwrap().number;
            s.choose_workflow(Item::Now(audit));
        });
        shot!("workflows");
        act!(|s, tx| {
            let audit = s.workflows_here().find(|w| w.record.stages.len() == 3).unwrap().number;
            s.choose_workflow(Item::Now(audit));
            s.stop_workflow(audit, tx);
        });
        until!(|rt: &mut Runtime<State>| rt.state.workflows_here().filter(|w| w.status.is_over()).count() >= 5);
        act!(|s, tx| {
            let patch = s.workflows_here().filter(|w| matches!(w.kind, chennai::hub::Kind::Patch(_))).map(|w| w.number);
            let patch = patch.max().unwrap();
            s.choose_workflow(Item::Now(patch));
            s.open_result(Item::Now(patch), tx);
        });
        until!(|rt: &mut Runtime<State>| rt.state.workflows.shown.as_ref().is_some_and(|s| s.content.is_some()));
        shot!("patch");
        act!(|s, _| {
            let scan = s.workflows_here().find(|w| w.status == Status::Partial).unwrap().number;
            s.workflows.shown = None;
            s.choose_workflow(Item::Now(scan));
        });
        shot!("partial");
        act!(|s, _| {
            let scan = s.workflows_here().find(|w| w.status == Status::Partial).unwrap().number;
            s.open_coverage(Item::Now(scan));
        });
        until!(|rt: &mut Runtime<State>| rt.state.workflows.shown.as_ref().is_some_and(|s| s.content.is_some()));
        shot!("coverage");
        act!(|s, tx| {
            s.workflows.shown = None;
            s.ask_workflow(true, tx);
        });
        shot!("ask-audit");
        act!(|s, tx| {
            s.workflows.ask = None;
            s.app_mut().unwrap().agent_active = true;
            s.tick(tx);
            s.shut(tx);
        });
        shot!("close-question");
        act!(|s, tx| {
            s.closing = None;
            s.app_mut().unwrap().agent_active = false;
            s.switch_project(1, tx);
            s.go(Section::Overview);
        });
        shot!("other-project");
        // A project whose start asks something, first seen at its entry and then on its page.
        let asked = asking.clone();
        act!(move |s, tx| {
            s.hub.open_with(&asked, |_, host| {
                host.confirm("The analysis of this project is missing. Make it now?");
                Err("given up".to_string())
            });
            s.tick(tx);
        });
        until!(|rt: &mut Runtime<State>| rt.state.hub.sessions()[4].row().asks);
        shot!("asking-elsewhere");
        let asked = asking.clone();
        act!(move |s, tx| {
            s.switch_project(4, tx);
            s.start.begin(asked);
            s.start.step("Look at the project");
        });
        shot!("asking");
        act!(|s, tx| s.answer(false, tx));
        stepper.runtime_mut().state.jobs.handle().unwrap().update(|s, _| s.hub.end());
        stepper.step_frame().unwrap();
    }
}
