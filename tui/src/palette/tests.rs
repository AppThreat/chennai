use super::*;
use crate::findings::tests::screen;
use crate::model::Summary;
use crate::views::tests::backends;

fn app(backend: usize) -> App {
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.backend = backends().into_iter().nth(backend);
    app
}

fn found(app: &App, search: &str) -> Vec<String> {
    let mut palette = Palette::new(app);
    search.chars().for_each(|c| palette.type_char(c));
    palette.shown().iter().map(|e| e.name.clone()).collect()
}

#[test]
fn the_search_looks_at_names_descriptions_and_letters() {
    let app = app(1);
    assert_eq!(found(&app, "call")[0], "Call graph");
    assert_eq!(found(&app, "requests come in"), ["Endpoints"]);
    assert_eq!(found(&app, "cagr")[0], "Call graph");
    assert_eq!(found(&app, "FINDINGS")[0], "Findings (f)");
    assert!(found(&app, "zzz").is_empty());
    assert!(found(&app, "").len() > 25);
}

#[test]
fn every_backend_has_its_views_and_tools_with_a_description() {
    for (i, name) in ["rusi", "golem", "kosi", "dosai", "blint"].iter().enumerate() {
        let app = app(i);
        let palette = Palette::new(&app);
        let shown = palette.shown();
        for view in View::ALL {
            assert!(shown.iter().any(|e| e.name == view.title()), "{name} {view:?}");
        }
        assert!(shown.iter().any(|e| e.name == format!("Tool: {name}_summary")));
        assert!(shown.iter().all(|e| e.what.len() > 5), "{name}");
        // A tool that is new needs words here, unless it is for agents only.
        for tool in app.active_tool_defs() {
            let tool = tool["name"].as_str().unwrap();
            let for_agents = ["report_finding", "process_note"].contains(&tool);
            assert_eq!(tool_words(tool).is_none(), for_agents, "{tool}");
        }
    }
    let atom = crate::agent::tools::all_tool_definitions();
    let unknown: Vec<&str> =
        atom.iter().filter_map(|t| t["name"].as_str()).filter(|t| tool_words(t).is_none()).collect();
    assert_eq!(unknown, ["report_finding", "process_note"]);
}

#[test]
fn a_tool_that_needs_an_argument_is_put_into_the_repl() {
    let mut app = app(1);
    let mut palette = Palette::new(&app);
    "golem_detail".chars().for_each(|c| palette.type_char(c));
    palette.chosen().unwrap().run(&mut app, Path::new("."));
    assert_eq!((app.repl.text().as_str(), app.focus), (":golem_detail ", Panel::Repl));
    let mut palette = Palette::new(&app);
    "golem_summary".chars().for_each(|c| palette.type_char(c));
    palette.chosen().unwrap().run(&mut app, Path::new("."));
    assert_eq!(app.output.as_ref().unwrap().title, ":golem_summary");
    assert_eq!(app.focus, Panel::Output);
}

#[test]
fn decisions_are_offered_for_a_finding_on_the_screen() {
    let mut app = app(1);
    assert!(found(&app, "dismiss").is_empty());
    let steps = [("a.go", 1, "in"), ("a.go", 3, "out")];
    let one = crate::findings::tests::finding("One", ("a.go", 3), crate::agent::finding::Severity::High, &steps);
    app.open_findings(Path::new("."), vec![one]);
    for (word, name) in [("explain", "Explain the finding (e)"), ("dismiss", "Dismiss the finding (x)")] {
        assert_eq!(found(&app, word)[0], name);
    }
    let mut palette = Palette::new(&app);
    "dismiss".chars().for_each(|c| palette.type_char(c));
    palette.chosen().unwrap().run(&mut app, Path::new("."));
    assert!(app.findings.asking.is_some());
}

#[test]
fn the_palette_fits_a_small_terminal() {
    let mut app = app(1);
    app.palette = Some(Palette::new(&app));
    let text = screen(&mut app, 80, 24);
    assert!(text.contains("\u{203a} Search views, commands") && text.contains("Call graph"), "{text}");
    app.palette.as_mut().unwrap().act(Action::PageDown, 500);
    let text = screen(&mut app, 80, 24);
    assert!(text.contains("Tool: "), "{text}");
    for (width, height) in [(20, 6), (10, 3), (3, 1)] {
        screen(&mut app, width, height);
        app.help = Some(0);
        screen(&mut app, width, height);
        app.help = None;
    }
}

#[test]
fn a_finding_is_found_by_title_or_file_and_jumped_to() {
    let mut app = app(1);
    let high = crate::agent::finding::Severity::High;
    let one = crate::findings::tests::finding("A shell command", ("run.go", 3), high.clone(), &[("run.go", 3, "x")]);
    let two = crate::findings::tests::finding("A redirect", ("web/out.go", 8), high, &[("web/out.go", 8, "y")]);
    app.open_findings(Path::new("."), vec![one, two]);
    for search in ["redirect", "web/out", "out.go:8"] {
        assert_eq!(found(&app, search)[0], "out.go:8", "{search}");
    }
    app.findings.set_filter("shell");
    app.output = Some(Default::default());
    let mut palette = Palette::new(&app);
    "redirect".chars().for_each(|c| palette.type_char(c));
    palette.chosen().unwrap().run(&mut app, Path::new("."));
    assert!(app.showing_findings() && app.findings.filter.is_empty());
    assert_eq!(app.selected_finding().unwrap().title, "A redirect");
    for (width, height) in [(80, 24), (120, 40), (200, 60)] {
        app.palette = Some(Palette::new(&app));
        "redirect".chars().for_each(|c| app.palette.as_mut().unwrap().type_char(c));
        let text = screen(&mut app, width, height);
        assert!(text.contains("out.go:8") && text.contains("A redirect"), "{text}");
    }
}

#[test]
fn a_window_searches_with_the_whole_text_and_chooses_by_place() {
    let app = app(1);
    let mut palette = Palette::new(&app);
    palette.set_search("call");
    assert_eq!(palette.shown()[0].name, "Call graph");
    palette.set_search("");
    palette.choose(2);
    let third = palette.shown()[2].name.clone();
    assert!(palette.shown()[2].finding().is_none());
    assert_eq!(palette.chosen().map(|e| e.name), Some(third));
}

#[test]
fn an_action_can_be_named_without_the_key_of_the_terminal() {
    let app = App::new(None, "x".into(), crate::model::Summary::default(), None);
    let palette = Palette::new(&app);
    let shown = palette.shown();
    let save = shown.iter().find(|e| e.action() == Some(Action::Save)).expect("saving is offered");
    assert_eq!(save.title(), "Save a report");
    assert!(save.name.starts_with("Save a report ("));
}
