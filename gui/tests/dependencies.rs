//! The tree of the dependencies in the Components section, over a made-up BOM.
//!
//! The pictures are made when asked for, also of another BOM:
//!
//! ```text
//! CHENNAI_SBOM=/path/of/bom.json CHENNAI_GUI_SHOTS=/path/for/the/pictures \
//!     cargo test --test dependencies -- --ignored
//! ```

mod support;

use chennai::bom::BomStore;
use chennai::bom::tree::NOT_RECORDED;
use chennai_gui::app::{MIN, SIZE, app_sized};
use chennai_gui::state::settings::Theme;
use chennai_gui::state::{Project, Section, State};
use rune::{Key, Mods, Runtime};
use std::path::{Path, PathBuf};
use support::*;

const BOM: &str = r#"{"bomFormat":"CycloneDX",
  "metadata":{"component":{"type":"application","name":"shop","version":"1.0","bom-ref":"shop"}},
  "components":[
    {"type":"library","name":"express","version":"4.0.0","bom-ref":"e","purl":"pkg:npm/express@4.0.0"},
    {"type":"library","name":"debug","version":"2.6.9","bom-ref":"d","purl":"pkg:npm/debug@2.6.9"},
    {"type":"library","name":"ms","version":"2.0.0","bom-ref":"m","purl":"pkg:npm/ms@2.0.0",
     "licenses":[{"license":{"id":"MIT"}}]},
    {"type":"library","name":"lonely","version":"1.0.0","bom-ref":"l","purl":"pkg:npm/lonely@1.0.0"}],
  "dependencies":[{"ref":"shop","dependsOn":["e","d"]},{"ref":"e","dependsOn":["d"]},{"ref":"d","dependsOn":["m"]}]}"#;

fn with_bom(root: &Path, bom: &Path) -> Project {
    let mut project = project(root);
    let mut store = BomStore::new();
    store.load_path(bom).unwrap();
    project.driver.app.bom_store = Some(store);
    project
}

fn window(root: &Path, bom: &str) -> Runtime<State> {
    let file = root.join("bom.json");
    std::fs::write(&file, bom).unwrap();
    let mut rt = start(State::default());
    open(&mut rt, with_bom(root, &file));
    click(&mut rt, "nav-components");
    rt
}

fn key(rt: &mut Runtime<State>, key: Key) {
    press(rt, key, Mods::default());
}

fn names(rt: &Runtime<State>) -> Vec<String> {
    let view = rt.state.components.tree.tree().unwrap();
    view.rows.iter().map(|r| view.tree.words(r).0).collect()
}

fn chosen(rt: &Runtime<State>) -> &str {
    &rt.state.components.chosen_package().unwrap().name
}

#[test]
fn the_tree_is_unfolded_and_folded_with_the_keys() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), BOM);
    text(&mut rt, "t");
    assert_eq!(names(&rt), ["shop", "debug", "express", "No recorded relation"]);
    assert_eq!(chosen(&rt), "debug", "the component that was chosen in the list");
    key(&mut rt, Key::Right);
    key(&mut rt, Key::Right);
    assert_eq!(chosen(&rt), "ms");
    key(&mut rt, Key::Left);
    key(&mut rt, Key::Left);
    assert_eq!(names(&rt).len(), 4);
    key(&mut rt, Key::Enter);
    assert_eq!(names(&rt).len(), 5);
    text(&mut rt, "+");
    assert_eq!(names(&rt), ["shop", "debug", "ms", "express", "debug", "No recorded relation"]);
    text(&mut rt, "-");
    assert_eq!(names(&rt), ["shop", "No recorded relation"]);
    text(&mut rt, "t");
    assert!(rt.state.components.tree.tree().is_none());
}

#[test]
fn a_reader_is_told_the_level_and_the_state_of_a_row() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), BOM);
    click(&mut rt, "components-as-1");
    let said = tree(&rt);
    for words in ["\"tree\"", "\"tree-item\"", "shop 1.0, unfolded, level 1", "debug 2.6.9, folded, level 2"] {
        assert!(said.to_lowercase().contains(words), "{words}: {said}");
    }
}

#[test]
fn the_mouse_chooses_unfolds_and_goes_to_a_neighbour() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), BOM);
    text(&mut rt, "t");
    click(&mut rt, "sign-1");
    assert_eq!(names(&rt)[2], "ms");
    let ms = rt.state.components.tree.tree().unwrap().rows[2];
    click(&mut rt, &chennai_gui::state::dependencies::row_key(&ms));
    assert_eq!(chosen(&rt), "ms");
    let said = tree(&rt);
    for words in ["What brings it in", "shop 1.0 \u{2192} debug 2.6.9 \u{2192} ms 2.0.0", "express 4.0.0 \u{2192} debug 2.6.9", "MIT"] {
        assert!(said.contains(words), "{words}: {said}");
    }
    let debug = rt.state.components.tree.why.as_ref().unwrap().needed_by[0];
    click(&mut rt, &format!("needed-by-{debug}"));
    assert_eq!(chosen(&rt), "debug");
    // The press leaves no focus behind that takes Enter from the tree.
    key(&mut rt, Key::Enter);
    assert_eq!(names(&rt).len(), 4);
}

#[test]
fn the_search_leaves_what_is_found_with_the_ways_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), BOM);
    text(&mut rt, "t/ms");
    assert_eq!(names(&rt), ["shop", "debug", "ms"]);
    assert_eq!(chosen(&rt), "ms");
    text(&mut rt, "nothing");
    assert!(tree(&rt).contains("Nothing matches"));
}

#[test]
fn the_command_shows_the_tree_with_what_was_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path(), BOM);
    click(&mut rt, "nav-overview");
    let handle = rt.state.jobs.handle().unwrap();
    handle.update(|s, tx| s.command(tx, |app| app.execute("bom tree ms")));
    settle(&mut rt);
    assert_eq!(rt.state.section, Section::Components);
    assert_eq!(names(&rt), ["shop", "debug", "ms"]);
}

#[test]
fn a_bom_without_dependencies_says_how_to_get_them() {
    let dir = tempfile::tempdir().unwrap();
    let bom = &BOM[..BOM.find(",\n  \"dependencies\"").unwrap()];
    let mut rt = window(dir.path(), &format!("{bom}}}"));
    text(&mut rt, "t");
    let said = tree(&rt);
    assert!(said.contains(NOT_RECORDED) && said.contains("cdxgen -o"), "{said}");
}

#[test]
#[ignore = "makes pictures; see the top of the file"]
fn write_the_screenshots_of_the_tree() {
    let shots = PathBuf::from(std::env::var_os("CHENNAI_GUI_SHOTS").expect("CHENNAI_GUI_SHOTS"));
    std::fs::create_dir_all(&shots).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let made = dir.path().join("bom.json");
    std::fs::write(&made, BOM).unwrap();
    let bare = dir.path().join("bare.json");
    std::fs::write(&bare, format!("{}}}", &BOM[..BOM.find(",\n  \"dependencies\"").unwrap()])).unwrap();
    let real = std::env::var_os("CHENNAI_SBOM").map_or(made, PathBuf::from);
    for (theme, size, tag) in [
        (Theme::Light, SIZE, "light"),
        (Theme::Dark, SIZE, "dark"),
        (Theme::Light, MIN, "light-small"),
        (Theme::Dark, MIN, "dark-small"),
    ] {
        let mut state = State::default();
        state.settings.theme = theme;
        let mut stepper = app_sized(state, size).headless_stepper(Default::default()).unwrap();
        let search = std::env::var("CHENNAI_FIND").unwrap_or_else(|_| "ms".into());
        for what in ["tree", "unfolded", "found", "list", "none"] {
            for _ in 0..10 {
                stepper.step_frame().unwrap();
            }
            let project = with_bom(dir.path(), if what == "none" { &bare } else { &real });
            let search = search.clone();
            let handle = stepper.runtime_mut().state.jobs.handle().unwrap();
            handle.update(move |s, tx| {
                match what {
                    "tree" | "none" => {
                        s.opened(project, tx);
                        s.go(Section::Components);
                        s.show_as_tree(true, tx);
                    }
                    "unfolded" => {
                        s.unfold_all_dependencies(tx);
                        s.step_in_tree(6, tx);
                    }
                    "found" => s.find_in_tree(&search, tx),
                    _ => s.show_as_tree(false, tx),
                }
                s.toasts.clear();
            });
            for _ in 0..60 {
                stepper.step_frame().unwrap();
            }
            let picture = stepper.read_rgba_buffer().unwrap();
            let png = rune::encode_png_rgba8(picture.width, picture.height, &picture.bytes).unwrap();
            std::fs::write(shots.join(format!("{what}-{tag}.png")), png).unwrap();
        }
    }
}
