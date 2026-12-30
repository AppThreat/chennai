use super::*;
use crate::bom::rows::{Column, listed};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// A tree of SBOMs that are files of one folder.
fn made(boms: &[Value]) -> DependencyTree {
    let dir = tempfile::tempdir().unwrap();
    for (at, bom) in boms.iter().enumerate() {
        std::fs::write(dir.path().join(format!("sbom-{at}.cdx.json")), bom.to_string()).unwrap();
    }
    of_path(dir.path())
}

fn of_path(path: &Path) -> DependencyTree {
    let mut store = BomStore::new();
    store.load_path(path).unwrap();
    let packages = Arc::new(packages(&store));
    DependencyTree::new(&store, packages)
}

/// An SBOM of `app` in which each component has a letter, and `a>bc` says that a needs b and c.
fn bom(components: &str, relations: &[&str]) -> Value {
    let components: Vec<Value> = components
        .chars()
        .map(|c| json!({"type": "library", "name": c, "version": "1", "bom-ref": c, "purl": format!("pkg:npm/{c}@1")}))
        .collect();
    let dependencies: Vec<Value> = relations
        .iter()
        .map(|r| {
            let (from, to) = r.split_once('>').unwrap();
            json!({"ref": from, "dependsOn": to.chars().collect::<Vec<_>>()})
        })
        .collect();
    json!({
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
        "components": components,
        "dependencies": dependencies,
    })
}

fn id(tree: &DependencyTree, name: &str) -> Id {
    (0..tree.below.len()).find(|&id| tree.package(id).name == name).unwrap_or_else(|| panic!("no {name}"))
}

/// The rows as lines, with their depth as spaces and their mark as a sign.
fn drawn(view: &TreeView) -> Vec<String> {
    let line = |r: &Row| {
        let sign = match r.mark {
            Mark::Leaf => "",
            Mark::Folded => "+",
            Mark::Unfolded => "-",
            Mark::Elsewhere => "=",
            Mark::Circle => "@",
        };
        format!("{}{}{sign}", " ".repeat(r.depth), view.tree.words(r).0)
    };
    view.rows.iter().map(line).collect()
}

fn unfolded(tree: DependencyTree) -> TreeView {
    let mut view = TreeView::new(Arc::new(tree));
    view.unfold_all();
    view
}

fn ways(tree: &DependencyTree, name: &str) -> Vec<String> {
    let why = tree.why(id(tree, name));
    why.ways.iter().map(|w| w.iter().map(|&id| tree.package(id).name.clone()).collect::<Vec<_>>().join(">")).collect()
}

fn search(view: &mut TreeView, query: &str) {
    let found = view.tree.matching(&listed(&view.tree.packages, query, Column::Name, false), query);
    view.search((!query.is_empty()).then_some(found));
}

#[test]
fn a_shared_component_is_unfolded_once_and_leads_there_from_elsewhere() {
    let tree = made(&[bom("abcd", &["app>ab", "a>c", "b>c", "c>d"])]);
    assert_eq!(ways(&tree, "d"), ["app>a>c>d", "app>b>c>d"]);
    assert_eq!(tree.relation(id(&tree, "a")), Relation::Direct);
    assert_eq!(tree.relation(id(&tree, "d")), Relation::Transitive(3));
    assert_eq!(tree.relation(id(&tree, "app")), Relation::Project);
    let mut view = TreeView::new(Arc::new(tree));
    assert_eq!(drawn(&view), ["app-", " a+", " b+"], "the project starts unfolded");
    assert_eq!(view.unfold_all(), "Unfolded all that is recorded");
    assert_eq!(drawn(&view), ["app-", " a-", "  c-", "   d", " b-", "  c="]);
    view.choose(5);
    view.unfold();
    assert_eq!(view.at, 2, "where it is unfolded");
}

#[test]
fn circles_end_and_one_that_nothing_leads_into_is_still_listed() {
    let tree = made(&[bom("abcxyz", &["app>a", "a>b", "b>ac", "x>y", "y>xz", "c>c"])]);
    assert_eq!(ways(&tree, "c"), ["app>a>b>c"]);
    assert_eq!(ways(&tree, "z"), ["x>y>z"]);
    assert_eq!(tree.relation(id(&tree, "z")), Relation::Unreached);
    let view = unfolded(tree);
    assert_eq!(drawn(&view), ["app-", " a-", "  b-", "   a@", "   c", "x-", " y-", "  x@", "  z"]);
}

#[test]
fn a_way_ends_at_the_project_also_when_something_needs_the_project() {
    let mut bom = bom("ab", &["app>a", "a>b"]);
    bom["dependencies"].as_array_mut().unwrap().push(json!({"ref": "b", "dependsOn": ["app"]}));
    let tree = made(&[bom]);
    assert_eq!(ways(&tree, "b"), ["app>a>b"]);
    assert_eq!(tree.relation(id(&tree, "app")), Relation::Project);
    assert_eq!(drawn(&unfolded(tree)), ["app-", " a-", "  b-", "   app@"]);
}

#[test]
fn a_reference_to_no_component_is_shown_as_such() {
    let mut bom = bom("a", &["app>a"]);
    bom["dependencies"].as_array_mut().unwrap().push(json!({"ref": "a", "dependsOn": ["pkg:npm/%40scope/gone@2.0", "\u{202e}odd"]}));
    let tree = made(&[bom]);
    let gone = id(&tree, "@scope/gone");
    assert_eq!((tree.name(gone).as_str(), tree.is_bare(gone), tree.listed(gone)), ("@scope/gone 2.0", true, None));
    assert_eq!(ways(&tree, "@scope/gone"), ["app>a>@scope/gone"]);
    let view = unfolded(tree);
    let words: Vec<_> = view.rows.iter().map(|r| view.tree.words(r)).collect();
    assert!(words.iter().any(|w| w.0 == "U+202Eodd" && w.2 == "not among the components"), "{words:?}");
}

#[test]
fn a_reference_written_as_the_decoded_purl_is_found() {
    let bom = json!({"components": [
        {"type": "library", "name": "core", "group": "@babel", "version": "7", "bom-ref": "1", "purl": "pkg:npm/%40babel/core@7"},
        {"type": "library", "name": "b", "bom-ref": "2"}],
        "dependencies": [{"ref": "pkg:npm/@babel/core@7", "dependsOn": ["2"]}]});
    let tree = made(&[bom]);
    assert_eq!(tree.others.len(), 0);
    assert_eq!(tree.relation(1), Relation::NoProject);
    assert_eq!(drawn(&TreeView::new(Arc::new(tree))), ["@babel/core-", " b"], "a single top starts unfolded");
}

#[test]
fn components_of_several_sboms_are_joined_by_purl_and_references_stay_with_their_sbom() {
    let one = json!({"metadata": {"component": {"type": "application", "name": "web", "bom-ref": "root"}},
        "components": [{"type": "library", "name": "a", "bom-ref": "1", "purl": "pkg:npm/a@1"},
                       {"type": "library", "name": "b", "bom-ref": "2", "purl": "pkg:npm/b@1"}],
        "dependencies": [{"ref": "root", "dependsOn": ["1"]}, {"ref": "1", "dependsOn": ["2"]}]});
    let two = json!({"metadata": {"component": {"type": "application", "name": "api", "bom-ref": "main"}},
        "components": [{"type": "library", "name": "c", "bom-ref": "1", "purl": "pkg:npm/c@1"},
                       {"type": "library", "name": "b", "bom-ref": "9", "purl": "pkg:npm/b@1"}],
        "dependencies": [{"ref": "main", "dependsOn": ["1"]}, {"ref": "1", "dependsOn": ["9"]}]});
    let tree = made(&[one, two]);
    let mut both = ways(&tree, "b");
    both.sort();
    assert_eq!(both, ["api>c>b", "web>a>b"]);
    assert_eq!(tree.packages.len(), 3);
}

#[test]
fn components_without_a_relation_are_listed_apart() {
    let tree = made(&[bom("abcd", &["app>a", "c>"])]);
    let said = |name| tree.why(id(&tree, name)).said;
    assert_eq!(tree.relation(id(&tree, "b")), Relation::Alone);
    assert!(said("b").contains("neither what it depends on"), "{}", said("b"));
    assert!(said("c").contains("depends on nothing"), "{}", said("c"));
    let mut view = TreeView::new(Arc::new(tree));
    assert_eq!(drawn(&view), ["app-", " a", "No recorded relation+"]);
    let b = id(&view.tree, "b");
    view.go_to(b);
    assert_eq!(drawn(&view), ["app-", " a", "No recorded relation-", " b", " c", " d"]);
    assert_eq!(view.chosen(), Some(b));
    view.fold();
    assert_eq!((view.at, view.chosen()), (2, None), "to the heading");
}

#[test]
fn modules_of_the_project_stand_at_the_top_unless_something_depends_on_them() {
    let mut bom = bom("ab", &["app>m", "m>a", "n>b"]);
    bom["metadata"]["component"]["components"] = json!([
        {"type": "application", "name": "m", "bom-ref": "m"}, {"type": "application", "name": "n", "bom-ref": "n"}]);
    let tree = made(&[bom]);
    assert_eq!(tree.relation(id(&tree, "b")), Relation::Direct);
    assert_eq!(drawn(&unfolded(tree)), ["app-", " m-", "  a", "n-", " b"]);
}

#[test]
fn a_search_leaves_what_it_found_and_every_way_to_it() {
    let tree = made(&[bom("abcdef", &["app>abe", "a>c", "b>c", "c>d", "e>f"])]);
    let mut view = TreeView::new(Arc::new(tree));
    search(&mut view, "pkg:npm/c");
    assert_eq!(drawn(&view), ["app-", " a-", "  c+", " b-", "  c="]);
    assert_eq!((view.at, view.found()), (2, Some(1)), "the first that was found is chosen");
    view.unfold();
    assert_eq!(drawn(&view), ["app-", " a-", "  c-", "   d", " b-", "  c="]);
    view.choose(4);
    view.unfold();
    search(&mut view, "");
    assert_eq!(drawn(&view), ["app-", " a-", "  c+", " b+", " e+"], "the chosen one stays in sight");
    assert_eq!(view.chosen(), Some(id(&view.tree, "c")));
    search(&mut view, "nothing");
    assert!(view.rows.is_empty() && view.row().is_none());
    let f = id(&view.tree, "f");
    view.go_to(f);
    assert_eq!((view.chosen(), view.found()), (Some(f), None), "going elsewhere ends the search");
}

#[test]
fn folding_goes_up_and_folding_all_keeps_the_top() {
    let mut view = unfolded(made(&[bom("abc", &["app>a", "a>b", "b>c"])]));
    view.choose(3);
    view.fold();
    assert_eq!(view.at, 2);
    view.fold();
    assert_eq!(drawn(&view), ["app-", " a-", "  b+"]);
    view.fold_all();
    assert_eq!((drawn(&view), view.at), (vec!["app+".to_string()], 0));
    view.toggle();
    assert_eq!(drawn(&view), ["app-", " a+"]);
    view.toggle();
    assert_eq!(drawn(&view), ["app+"]);
}

#[test]
fn an_sbom_without_dependencies_says_so_and_how_to_get_them() {
    for dependencies in [json!([]), Value::Null, json!([{"ref": "a", "dependsOn": []}])] {
        let mut bom = bom("a", &[]);
        bom["dependencies"] = dependencies;
        let tree = made(&[bom]);
        assert!(!tree.is_recorded());
        assert_eq!(tree.relation(id(&tree, "a")), Relation::Unrecorded);
    }
    let [.., command] = how_to_record(Some("/my project"), Path::new("/r"));
    assert!(command.starts_with("cdxgen -o") && command.contains("sbom-tree.cdx.json"), "{command}");
    if cfg!(unix) {
        assert_eq!(command, "cdxgen -o /r/sbom-tree.cdx.json '/my project'");
        // A folder can have a name that a shell would run.
        let [.., command] = how_to_record(Some("/a$(id)"), Path::new("/r"));
        assert!(command.ends_with(" '/a$(id)'"), "{command}");
    }
}

#[test]
fn the_sboms_of_the_smoke_tests_are_read() {
    let smoke = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ci/smoke");
    let tree = |name: &str| of_path(&smoke.join(name).join("bom.json"));
    let js = tree("js");
    assert!(js.is_recorded());
    assert_eq!(js.relation(0), Relation::Direct);
    for name in ["c", "java", "python"] {
        assert!(!tree(name).is_recorded(), "{name}");
    }
}

/// Component `i` needs three others, so that nearly everything is shared, and the last ones need
/// the first again.
fn large(size: usize) -> Value {
    let name = |i: usize| format!("p{i}");
    let components: Vec<Value> = (0..size)
        .map(|i| json!({"type": "library", "name": name(i), "version": "1", "bom-ref": name(i), "purl": format!("pkg:npm/p{i}@1")}))
        .collect();
    let mut dependencies: Vec<Value> = (0..size)
        .map(|i| json!({"ref": name(i), "dependsOn": [name((i * 3 + 1) % size), name((i * 3 + 2) % size), name((i + 7) % size)]}))
        .collect();
    dependencies.push(json!({"ref": "app", "dependsOn": [name(0)]}));
    json!({"metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
        "components": components, "dependencies": dependencies})
}

/// The bound is far above what it takes, and far below what a search through the SBOM for each
/// component would take.
#[test]
fn ten_thousand_components_are_quick() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bom.json"), large(10_000).to_string()).unwrap();
    let mut store = BomStore::new();
    store.load_path(dir.path()).unwrap();
    let packages = Arc::new(packages(&store));
    let start = Instant::now();
    let mut view = TreeView::new(Arc::new(DependencyTree::new(&store, packages)));
    println!("the tree is made after {:?}", start.elapsed());
    assert!(view.unfold_all().contains("5000"));
    println!("it is unfolded after {:?}", start.elapsed());
    assert!(view.rows.len() <= MOST_ROWS && view.rows.len() > MOST_ROWS / 2, "{}", view.rows.len());
    search(&mut view, "p99");
    assert_eq!(view.found(), Some(111));
    println!("it is searched after {:?}", start.elapsed());
    search(&mut view, "");
    for id in (0..10_000).step_by(100) {
        let why = view.tree.why(id);
        assert!(!why.ways.is_empty() && why.ways.len() <= 10);
        assert!(why.ways.windows(2).all(|w| w[0].len() <= w[1].len()), "shortest first");
        view.go_to(id);
        assert_eq!(view.chosen(), Some(id));
    }
    println!("the ways to a hundred components are found after {:?}", start.elapsed());
    assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
}

/// A chain as long as this would end a walk that calls itself.
#[test]
fn a_long_chain_is_walked() {
    let size = 10_000;
    let components: Vec<Value> = (0..size).map(|i| json!({"type": "library", "name": format!("p{i}"), "bom-ref": format!("p{i}")})).collect();
    let dependencies: Vec<Value> =
        (0..size - 1).map(|i| json!({"ref": format!("p{i}"), "dependsOn": [format!("p{}", i + 1)]})).collect();
    let tree = made(&[json!({"components": components, "dependencies": dependencies})]);
    let last = id(&tree, "p9999");
    assert_eq!(tree.why(last).ways[0].len(), size);
    let mut view = TreeView::new(Arc::new(tree));
    view.go_to(last);
    assert_eq!(view.rows.len(), size);
}

/// Measure a real SBOM: `CHENNAI_SBOM=/path/of/bom.json cargo test --lib real_sbom -- --ignored --nocapture`.
#[test]
#[ignore = "reads an SBOM that is named by CHENNAI_SBOM"]
fn a_real_sbom_is_read() {
    let mut store = BomStore::new();
    store.load_path(Path::new(&std::env::var_os("CHENNAI_SBOM").expect("CHENNAI_SBOM"))).unwrap();
    let packages = Arc::new(packages(&store));
    let start = Instant::now();
    let tree = Arc::new(DependencyTree::new(&store, packages));
    println!("index of {} in {:?}", tree.below.len(), start.elapsed());
    let mut kinds = std::collections::BTreeMap::new();
    for id in 0..tree.below.len() {
        *kinds.entry(format!("{:?}", tree.relation(id)).split('(').next().unwrap().to_string()).or_insert(0) += 1;
    }
    println!("{kinds:?}, {} at the top, {} apart, {} bare", tree.tops.len(), tree.apart.len(), (0..tree.below.len()).filter(|&i| tree.is_bare(i)).count());
    let mut view = TreeView::new(tree.clone());
    let start = Instant::now();
    println!("{}: {} rows in {:?}", view.unfold_all(), view.rows.len(), start.elapsed());
    let start = Instant::now();
    let most = (0..tree.below.len()).max_by_key(|&id| tree.above[id].len()).unwrap();
    let took = |id| {
        let start = Instant::now();
        tree.why(id);
        start.elapsed()
    };
    let slowest = (0..tree.below.len()).map(took).max().unwrap();
    println!("the ways to all in {:?}, the slowest {slowest:?}", start.elapsed());
    let why = tree.why(most);
    println!("{}: {}\n{}", tree.name(most), why.said, tree.ways_title(&why));
    why.ways.iter().for_each(|w| println!("  {}", tree.way_words(w)));
}
