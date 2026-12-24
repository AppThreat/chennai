use super::*;
use crate::app::FlowPane;
use crate::app::AgentEntry;
use crate::agent::triage::Decisions;
use crate::findings::tests::{finding, screen};
use crate::agent::finding::Severity;
use crate::model::{Cell, FlowSet, NodeDetail, ResultTable, Summary};
use crate::views::tests::golem;

fn press(app: &mut App, code: KeyCode) {
    handle_key(app, KeyEvent::new(code, KeyModifiers::NONE), Path::new("/nonexistent"));
}

fn press_ctrl(app: &mut App, c: char) {
    handle_key(app, KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL), Path::new("/nonexistent"));
}

fn table() -> ResultTable {
    let row = |v: &str| vec![Cell { v: v.into(), k: String::new() }];
    ResultTable { title: "T".into(), columns: vec!["Name".into()], rows: vec![row("b"), row("a")], total: 2, offset: 0 }
}

fn plain() -> App {
    let mut app = App::new(None, "x".into(), Summary::default(), None);
    app.non_atom = true;
    app.focus = Panel::Output;
    app
}

fn with_findings() -> App {
    let mut app = plain();
    let steps = [("a.go", 1, "in"), ("a.go", 2, "mid"), ("a.go", 3, "out")];
    app.findings.all = vec![
        finding("One", ("a.go", 3), Severity::High, &steps),
        finding("Two", ("b.go", 9), Severity::Medium, &[("b.go", 1, "in"), ("b.go", 2, "mid"), ("b.go", 9, "run")]),
    ];
    app.findings.complete = true;
    app.findings.open = true;
    app
}

/// An app in which `context` holds.
fn app_in(context: Context) -> App {
    let mut app = plain();
    match context {
        Context::Anywhere | Context::Panels => {}
        Context::Findings => app = with_findings(),
        Context::InsideFinding => {
            app = with_findings();
            app.findings.pane = Pane::Path;
        }
        Context::Reason => {
            app = with_findings();
            app.findings.asking = Some(String::new());
        }
        Context::Table | Context::Filter | Context::Detail | Context::InsideDetail => {
            app.output = Some(table());
            app.recompute_table_view();
            app.table_filter_edit = context == Context::Filter;
            if matches!(context, Context::Detail | Context::InsideDetail) {
                app.detail = Some(NodeDetail::default());
                app.detail_focused = context == Context::InsideDetail;
            }
        }
        Context::Flows | Context::FlowSteps => {
            app.flows = Some(FlowSet::default());
            app.flow_pane = if context == Context::Flows { FlowPane::List } else { FlowPane::Steps };
        }
        Context::Agent => app.agent_transcript.push(AgentEntry::Text("answer".into())),
        Context::Failure => app.failure = Some(crate::app::Failure { what: String::new(), message: "no".into(), scroll: 0 }),
        Context::Repl | Context::EmptyRepl => app.focus = Panel::Repl,
        Context::Completion => {
            app.focus = Panel::Repl;
            app.repl.open_completion(vec!["one".into(), "two".into()], 0);
        }
        Context::Palette => app.palette = Some(Palette::new(&app)),
        Context::Help => app.help = Some(0),
    }
    app
}

#[test]
fn every_key_of_the_table_does_what_the_table_says() {
    for context in Context::ALL {
        let app = app_in(context);
        assert!(contexts(&app).contains(&context), "{context:?} never holds");
        for binding in BINDINGS.iter().filter(|b| b.context == context) {
            for key in binding.keys {
                let modifiers = if key.1 { KeyModifiers::CONTROL } else { KeyModifiers::NONE };
                let event = KeyEvent::new(key.0, modifiers);
                let found = find(&app, &event);
                assert_eq!(found, Some((context, binding.action)), "{} in {context:?}", key.name());
            }
        }
    }
}

#[test]
fn a_key_that_is_not_in_the_table_does_nothing_outside_of_text() {
    let texts = [Context::Filter, Context::Reason, Context::Repl, Context::EmptyRepl, Context::Completion, Context::Palette];
    for context in Context::ALL.into_iter().filter(|c| !texts.contains(c)) {
        let known = |app: &App, c| find(app, &KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)).is_some();
        let mut app = app_in(context);
        let before = screen(&mut app, 100, 40);
        let mut tried = 0;
        for c in (' '..='~').filter(|c| !known(&app_in(context), *c)) {
            press(&mut app, KeyCode::Char(c));
            tried += 1;
        }
        assert!(tried > 40);
        assert_eq!(screen(&mut app, 100, 40), before, "{context:?}");
        assert!(!app.should_quit && app.repl.text().is_empty());
    }
}

#[test]
fn the_overview_has_every_binding_and_scrolls() {
    let mut app = app_in(Context::Panels);
    press(&mut app, KeyCode::Char('?'));
    // Every page is read, on a narrow terminal.
    let mut text = String::new();
    loop {
        let top = app.help;
        text.push_str(&screen(&mut app, 80, 24));
        press(&mut app, KeyCode::PageDown);
        screen(&mut app, 80, 24);
        if app.help == top {
            break;
        }
    }
    let flat = text.replace(['│', '\n', '║', '█'], " ").split_whitespace().collect::<Vec<_>>().join(" ");
    for context in Context::ALL {
        assert!(flat.contains(context.title()), "{}", context.title());
    }
    for binding in BINDINGS {
        let start: String = binding.what.chars().take(40).collect();
        let line = format!("{} {}", binding.shown(), start.trim());
        assert!(flat.contains(&line), "{line}");
    }
    assert!(flat.contains("endpoints Routes and other places"));
    press(&mut app, KeyCode::Esc);
    assert!(app.help.is_none() && !app.should_quit);
}

#[test]
fn a_question_mark_after_text_is_text() {
    let mut app = app_in(Context::Repl);
    press(&mut app, KeyCode::Char('?'));
    assert!(app.help.is_some());
    press(&mut app, KeyCode::Char('?'));
    assert!(app.help.is_none());
    for c in "why?".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    assert_eq!(app.repl.text(), "why?");
    assert!(app.help.is_none());
}

#[test]
fn escape_goes_one_step_back_before_it_quits() {
    let mut app = with_findings();
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Right);
    assert_eq!(app.findings.pane, Pane::Code);
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Esc);
    assert_eq!((app.findings.pane, app.should_quit), (Pane::List, false));
    press(&mut app, KeyCode::Char('j'));
    assert_eq!(app.selected_finding().unwrap().title, "Two");
    press(&mut app, KeyCode::Char('p'));
    assert_eq!(app.findings.places.selected, 1);
    press(&mut app, KeyCode::Esc);
    assert!(app.should_quit);
}

#[test]
fn decisions_are_kept_and_seen_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = with_findings();
    let all = std::mem::take(&mut app.findings.all);
    let mut found = crate::agent::finding::FindingSet::default();
    all.into_iter().for_each(|f| drop(found.add(f)));
    let root = dir.path().to_str().unwrap();
    crate::agent::triage::apply(&mut found, &[], Some(root));
    app.open_findings(dir.path(), found.findings);
    let saved = || {
        // A new scan of the same code applies what was decided.
        let decisions = Decisions::load(dir.path()).unwrap();
        let mut again = app_findings(&found_again(root));
        decisions.show_in(&mut again);
        again.into_iter().map(|f| f.triage.map(|t| t.words())).collect::<Vec<_>>()
    };

    press(&mut app, KeyCode::Char('a'));
    assert_eq!(saved(), [Some("accepted".into()), None]);
    let text = screen(&mut app, 80, 24);
    assert!(text.contains("Findings (2)") && text.contains("1 source  accepted"), "{text}");

    // The letters of a reason are text, also those that are keys elsewhere.
    press(&mut app, KeyCode::Char('x'));
    press(&mut app, KeyCode::Enter);
    assert!(app.status.contains("a reason is needed") && app.findings.asking.is_some());
    for c in "quite fine?\u{1b}x".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    press(&mut app, KeyCode::Backspace);
    let text = screen(&mut app, 80, 24);
    assert!(text.contains("Why is it dismissed?") && text.contains("quite fine?_"), "{text}");
    press(&mut app, KeyCode::Backspace);
    press(&mut app, KeyCode::Enter);
    assert!(!app.should_quit && app.findings.asking.is_none());
    assert_eq!(saved(), [Some("dismissed: quite fine?".into()), None]);
    let text = screen(&mut app, 80, 24);
    assert!(text.contains("Findings (1)") && text.contains("1 set aside"), "{text}");
    assert_eq!(app.selected_finding().unwrap().title, "Two", "the next open finding is chosen");
    assert_eq!(app.findings.all[1].title, "One");

    press(&mut app, KeyCode::Char('z'));
    let until = chrono::Local::now().date_naive() + chrono::Days::new(30);
    assert_eq!(saved()[1], Some(format!("postponed until {until}")));
    let text = screen(&mut app, 80, 24);
    assert!(text.contains("Findings (0)") && text.contains("Set aside by a decision"), "{text}");

    // Taking a decision back puts the finding where it was.
    app.findings.list.selected = app.findings.all.iter().position(|f| f.title == "One").unwrap();
    press(&mut app, KeyCode::Char('u'));
    assert_eq!(app.selected_finding().unwrap().title, "One");
    assert_eq!((app.findings.open_count(), saved()[0].clone()), (1, None));
    press(&mut app, KeyCode::Char('u'));
    assert!(app.status.contains("no decision of yours"), "{}", app.status);
    press(&mut app, KeyCode::Char('x'));
    press(&mut app, KeyCode::Char('n'));
    press(&mut app, KeyCode::Esc);
    assert!(app.findings.asking.is_none() && saved()[0].is_none() && !app.should_quit);
}

fn found_again(root: &str) -> crate::agent::finding::FindingSet {
    let mut found = crate::agent::finding::FindingSet::default();
    with_findings().findings.all.into_iter().for_each(|f| drop(found.add(f)));
    crate::agent::triage::apply(&mut found, &[], Some(root));
    found
}

fn app_findings(found: &crate::agent::finding::FindingSet) -> Vec<crate::agent::finding::Finding> {
    found.findings.clone()
}

#[test]
fn a_decision_that_cannot_be_kept_changes_nothing() {
    // The digest of the code is missing, as in a report of an older version.
    let dir = tempfile::tempdir().unwrap();
    let mut app = with_findings();
    let all = std::mem::take(&mut app.findings.all);
    app.open_findings(dir.path(), all);
    press(&mut app, KeyCode::Char('a'));
    assert!(app.status.starts_with("not recorded:"), "{}", app.status);
    assert!(app.findings.all.iter().all(|f| f.triage.is_none()));
    // Decisions that came with the project are neither used nor replaced.
    app.open_findings(dir.path(), found_again(dir.path().to_str().unwrap()).findings);
    std::fs::create_dir(dir.path().join(".chen")).unwrap();
    let file = dir.path().join(".chen/triage.json");
    std::fs::write(&file, "{}").unwrap();
    press(&mut app, KeyCode::Char('z'));
    let shown = Path::new(".chen").join("triage.json");
    let expected = format!("not recorded: {} was not written by chennai", shown.display());
    assert!(app.status.contains(&expected), "{}", app.status);
    assert_eq!(std::fs::read_to_string(file).unwrap(), "{}");
}

#[test]
fn a_finding_is_told_in_words() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.go"), "in()\nmid()\nout(\"\u{1b}[2J\u{202e}\")\n").unwrap();
    let mut app = with_findings();
    let all = std::mem::take(&mut app.findings.all);
    app.open_findings(dir.path(), all);
    press(&mut app, KeyCode::Char('e'));
    let text = screen(&mut app, 80, 40);
    for part in ["In words (e closes)", "How the value gets there", "input enters", "A shell reads characters"] {
        assert!(text.contains(part), "no {part:?} in\n{text}");
    }
    assert!(!text.chars().any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'), "{text:?}");
    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::PageDown);
    press(&mut app, KeyCode::PageDown);
    press(&mut app, KeyCode::PageDown);
    press(&mut app, KeyCode::PageDown);
    let end = screen(&mut app, 80, 24);
    assert!(end.contains("x dismisses it") && !end.contains("chennai triage"), "{end}");
    press(&mut app, KeyCode::Esc);
    assert!(screen(&mut app, 80, 24).contains("Path (3/3)") && !app.should_quit);
    press(&mut app, KeyCode::Char('e'));
    press(&mut app, KeyCode::Char('e'));
    assert_eq!(app.findings.pane, Pane::List);
}

#[test]
fn v_goes_through_all_views_and_back_to_the_findings() {
    let mut app = with_findings();
    app.backend = Some(Box::new(golem()));
    let mut titles = Vec::new();
    for _ in crate::views::View::ALL {
        press(&mut app, KeyCode::Char('v'));
        assert!(!app.showing_findings());
        titles.push(app.output.as_ref().map(|t| t.title.clone()).unwrap_or("flows".into()));
    }
    assert_eq!(titles[..4], ["Summary", "flows", "Call graph", "Endpoints"]);
    press(&mut app, KeyCode::Char('v'));
    assert!(app.showing_findings());
    press(&mut app, KeyCode::Char('V'));
    assert_eq!(app.view, Some(crate::views::View::Signals));
    press(&mut app, KeyCode::Char('d'));
    assert_eq!(app.view, Some(crate::views::View::Flows));
    assert_eq!(app.flows.as_ref().unwrap().flows.len(), 2);
}

#[test]
fn filters_sorting_and_flow_switches_still_work() {
    let mut app = app_in(Context::Table);
    press(&mut app, KeyCode::Char('1'));
    assert_eq!(app.table_visible, [1, 0]);
    press(&mut app, KeyCode::Char('/'));
    for c in "b?".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    assert_eq!((app.table_filter.as_str(), app.help), ("b?", None));
    press(&mut app, KeyCode::Backspace);
    press(&mut app, KeyCode::Enter);
    assert_eq!((app.table_visible.as_slice(), app.table_filter_edit), ([0].as_slice(), false));
    app.output = None;
    app.flows = Some(FlowSet::default());
    press(&mut app, KeyCode::Char('s'));
    press(&mut app, KeyCode::Char('m'));
    assert!(app.show_subflows && app.hide_mitigated);
}

#[test]
fn the_palette_opens_everywhere_and_runs_an_entry() {
    for context in Context::ALL.into_iter().filter(|c| !matches!(c, Context::Palette | Context::Help)) {
        let mut app = app_in(context);
        app.backend = Some(Box::new(golem()));
        press_ctrl(&mut app, 'p');
        assert!(app.palette.is_some(), "{context:?}");
        for c in "endpoints".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        assert!(app.palette.is_none());
        assert_eq!(app.output.as_ref().unwrap().title, "Endpoints", "{context:?}");
        assert_eq!(app.focus, Panel::Output);
    }
}

#[test]
fn the_words_of_the_views_work_in_the_repl() {
    let mut app = app_in(Context::Repl);
    app.backend = Some(Box::new(golem()));
    for word in ["endpoints", "findings", "packages"] {
        app.focus = Panel::Repl;
        for c in word.chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.focus, Panel::Output, "{word}");
        assert!(app.repl.entries.last().unwrap().ok);
    }
    assert_eq!(app.output.as_ref().unwrap().title, "Packages in use");
}
