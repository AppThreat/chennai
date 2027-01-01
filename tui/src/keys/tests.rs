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
    app.findings.relist();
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
            app.output = Some(table().into());
            app.recompute_table_view();
            app.table_filter_edit = context == Context::Filter;
            if matches!(context, Context::Detail | Context::InsideDetail) {
                app.detail = Some(NodeDetail::default());
                app.detail_focused = context == Context::InsideDetail;
            }
        }
        Context::Components => {
            app = crate::app::components::tests::with_bom(true);
            app.execute("bom");
        }
        Context::Tree | Context::TreeDetail => {
            app = crate::app::components::tests::with_bom(true);
            app.execute("bom tree");
            if context == Context::TreeDetail {
                app.tree_key(Action::Words);
            }
        }
        Context::Flows | Context::FlowSteps => {
            app.flows = Some(FlowSet::default());
            app.flow_pane = if context == Context::Flows { FlowPane::List } else { FlowPane::Steps };
        }
        Context::FlowWords => {
            app = crate::ui::flows_app();
            app.toggle_flow_words();
        }
        Context::Agent => app.chat.transcript.push(AgentEntry::Text("answer".into())),
        Context::Failure => app.failure = Some(crate::app::Failure { what: String::new(), message: "no".into(), scroll: 0 }),
        Context::Repl | Context::EmptyRepl => app.focus = Panel::Repl,
        Context::Completion => {
            app.focus = Panel::Repl;
            app.repl.open_completion(vec!["one".into(), "two".into()], 0);
        }
        Context::Palette => app.palette = Some(Palette::new(&app)),
        Context::Help => app.help = Some(0),
        Context::Triage | Context::TriageEnd => {
            app = with_findings();
            app.start_triage();
            if context == Context::TriageEnd {
                app.triage_skip();
                app.triage_leave();
            }
        }
        Context::Fix => app.fix = Some(Box::new(crate::fix::Page::of("a.go:3 One", Default::default()))),
        Context::Compare => {
            let report = crate::agent::report::Report::of_findings(Vec::new());
            app.compare = Some(Box::new(crate::compare::Page::of(crate::agent::diff::diff(&report, &report))));
        }
        Context::Fuzz | Context::FuzzAsk => {
            let mut open = crate::app::fuzz_tests::page("it");
            if context == Context::FuzzAsk {
                crate::app::fuzz_tests::ask(&mut open, 2);
            }
            app.fuzz = Some(Box::new(open));
        }
        Context::Review | Context::ReviewWords | Context::ReviewPost => {
            app.review = Some(Box::new(crate::app::review::tests::page(Path::new("/nonexistent"))));
            match context {
                Context::ReviewWords => app.review_key(Action::Words),
                Context::ReviewPost => app.review_key(Action::Post),
                _ => {}
            }
        }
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
                let mut modifiers = if key.1 { KeyModifiers::CONTROL } else { KeyModifiers::NONE };
                if key.2 {
                    modifiers |= KeyModifiers::ALT;
                }
                let event = KeyEvent::new(key.0, modifiers);
                let found = find(&app, &event);
                assert_eq!(found, Some((context, binding.action)), "{} in {context:?}", key.name());
            }
        }
    }
}

#[test]
fn a_key_that_is_not_in_the_table_does_nothing_outside_of_text() {
    let texts = [Context::ReviewWords, Context::Filter, Context::Reason, Context::Repl, Context::EmptyRepl, Context::Completion, Context::Palette];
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
fn the_explanation_of_a_flow_leads_to_related_flows_and_back() {
    let mut app = app_in(Context::Flows);
    app.flows = crate::ui::flows_app().flows;
    app.new_flows();
    app.show_subflows = false;
    app.recompute_flow_visible();
    assert_eq!(app.flow_visible, [0]);
    press(&mut app, KeyCode::Char('e'));
    assert!(contexts(&app).contains(&Context::FlowWords));
    // The part of the flow is hidden until it is gone to.
    press(&mut app, KeyCode::Enter);
    assert_eq!((app.flow_visible.len(), app.flow_state.selected), (2, 1));
    assert!(app.status.contains("Parts of longer flows are listed now"), "{}", app.status);
    assert!(screen(&mut app, 140, 40).contains("The longer flow that this one is a part of"));
    press(&mut app, KeyCode::Backspace);
    assert_eq!(app.flow_state.selected, 0);
    // The keys go back to the list, and the pane follows it.
    press(&mut app, KeyCode::Esc);
    assert!(app.flow_words.open && contexts(&app).contains(&Context::Flows));
    press(&mut app, KeyCode::Down);
    assert!(app.words_of_flow().unwrap().related.list[0].reason.starts_with("The longer flow"));
    press(&mut app, KeyCode::Char('e'));
    assert!(!app.flow_words.open);
}

#[test]
fn escape_goes_one_step_back_and_never_quits() {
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
    for _ in 0..3 {
        press(&mut app, KeyCode::Esc);
    }
    assert!(!app.should_quit);
    assert_eq!(app.status, "q leaves chennai");
    // From a table it goes back to the findings, and in the REPL it clears the line first.
    app.output = Some(table().into());
    app.recompute_table_view();
    press(&mut app, KeyCode::Esc);
    assert!(app.showing_findings());
    app.focus = Panel::Repl;
    press(&mut app, KeyCode::Char('a'));
    press(&mut app, KeyCode::Esc);
    assert_eq!((app.repl.text(), app.focus), (String::new(), Panel::Repl));
    press(&mut app, KeyCode::Esc);
    assert_eq!((app.focus, app.should_quit), (Panel::Output, false));
}

#[test]
fn q_asks_again_while_there_is_something_to_lose() {
    let mut app = with_findings();
    press(&mut app, KeyCode::Char('q'));
    assert!(!app.should_quit);
    assert_eq!(app.status, "press q again to quit");
    // Any other key takes the question back.
    press(&mut app, KeyCode::Char('j'));
    press(&mut app, KeyCode::Char('q'));
    assert!(!app.should_quit);
    press(&mut app, KeyCode::Char('q'));
    assert!(app.should_quit);
    let mut empty = plain();
    press(&mut empty, KeyCode::Char('q'));
    assert!(empty.should_quit);
}

#[test]
fn a_key_with_ctrl_or_alt_is_no_letter() {
    let held = |app: &mut App, c, modifiers| handle_key(app, KeyEvent::new(KeyCode::Char(c), modifiers), Path::new("."));
    let mut app = with_findings();
    for modifiers in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
        for c in ['a', 'x', 'z', 'u', 'q', 'w', 'o'] {
            held(&mut app, c, modifiers);
        }
    }
    assert!(app.findings.all.iter().all(|f| f.triage.is_none()));
    assert!(app.findings.asking.is_none() && !app.should_quit && !app.quit_asked);
    app.focus = Panel::Repl;
    held(&mut app, 'b', KeyModifiers::CONTROL);
    held(&mut app, 'b', KeyModifiers::ALT);
    assert_eq!(app.repl.text(), "");
    // AltGr writes characters on many keyboards.
    held(&mut app, '@', KeyModifiers::CONTROL | KeyModifiers::ALT);
    assert_eq!(app.repl.text(), "@");
    // Ctrl+C asks as q does, in the REPL and over an overlay too.
    held(&mut app, 'c', KeyModifiers::CONTROL);
    assert_eq!((app.repl.text().as_str(), app.status.as_str()), ("@", "press Ctrl+C again to quit"));
    app.help = Some(0);
    held(&mut app, 'c', KeyModifiers::CONTROL);
    assert!(app.should_quit);
}

#[test]
fn a_search_takes_every_letter_as_text() {
    let mut app = with_findings();
    press(&mut app, KeyCode::Char('/'));
    for c in "quxaz".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    assert_eq!(app.findings.filter, "quxaz");
    assert!(!app.should_quit && app.findings.all.iter().all(|f| f.triage.is_none()));
    press(&mut app, KeyCode::Esc);
    assert_eq!((app.findings.filter.as_str(), app.findings.filtering), ("", false));
    press(&mut app, KeyCode::Char('/'));
    press(&mut app, KeyCode::Char('T'));
    press(&mut app, KeyCode::Char('w'));
    press(&mut app, KeyCode::Enter);
    assert_eq!((app.findings.visible.len(), app.findings.filtering), (1, false));
    assert_eq!(app.status, "1 of 2 listed (Esc: all)");
    // The letters are commands again, and Esc lists all.
    press(&mut app, KeyCode::Char('w'));
    assert_eq!(app.findings.grouping, crate::findings::Grouping::Call);
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.findings.visible.len(), 2);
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
    assert!(text.contains("Findings 2") && text.contains("  accepted"), "{text}");
    assert_eq!(app.status, "accepted (u undoes): a.go:3 One");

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
    assert!(text.contains("Findings 1") && text.contains("1 set aside"), "{text}");
    assert_eq!(app.selected_finding().unwrap().title, "Two", "the next open finding is chosen");
    assert_eq!(app.findings.all[1].title, "One");

    press(&mut app, KeyCode::Char('z'));
    let until = chrono::Local::now().date_naive() + chrono::Days::new(30);
    assert_eq!(saved()[1], Some(format!("postponed until {until}")));
    let text = screen(&mut app, 80, 24);
    assert!(text.contains("Findings 0") && text.contains("Set aside by a decision"), "{text}");

    // The last decision is undone, wherever the choice is, and then the ones before it.
    press(&mut app, KeyCode::Char('u'));
    assert_eq!(app.selected_finding().unwrap().title, "Two");
    assert_eq!(app.status, "undone, open again: b.go:9 Two");
    assert_eq!((app.findings.open_count(), saved()[1].clone()), (1, None));
    press(&mut app, KeyCode::Char('u'));
    assert_eq!((app.findings.open_count(), saved()[0].clone()), (2, Some("accepted".into())));
    press(&mut app, KeyCode::Char('u'));
    assert_eq!(saved(), [None, None]);
    press(&mut app, KeyCode::Char('u'));
    assert!(app.status.contains("no decision of yours"), "{}", app.status);
    press(&mut app, KeyCode::Char('x'));
    press(&mut app, KeyCode::Char('n'));
    press(&mut app, KeyCode::Esc);
    assert!(app.findings.asking.is_none() && saved()[0].is_none() && !app.should_quit);
}

#[test]
fn a_decision_of_an_earlier_session_can_be_taken_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = with_findings();
    let root = dir.path().to_str().unwrap();
    app.open_findings(dir.path(), found_again(root).findings);
    press(&mut app, KeyCode::Char('a'));
    // A new scan knows the decision but not what there is to undo.
    let mut found = found_again(root).findings;
    Decisions::load(dir.path()).unwrap().show_in(&mut found);
    app.open_findings(dir.path(), found);
    assert_eq!(app.findings.undo_steps(), 0);
    press(&mut app, KeyCode::Char('u'));
    assert!(app.findings.all.iter().all(|f| f.triage.is_none()), "{}", app.status);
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
    assert_eq!(crate::findings::tests::chosen_tab(&mut app, 80, 40), "In words");
    for part in ["How the value gets there", "input enters", "A shell reads characters"] {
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
    assert!(screen(&mut app, 80, 24).contains("Path 3/3") && !app.should_quit);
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

#[test]
fn what_a_key_did_is_said_on_the_screen_at_every_size() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = with_findings();
    let found = found_again(dir.path().to_str().unwrap()).findings;
    app.open_findings(dir.path(), found);
    for (width, height) in [(80, 24), (120, 40), (200, 60)] {
        press(&mut app, KeyCode::Char('a'));
        assert!(screen(&mut app, width, height).contains("accepted (u undoes): "), "{}", app.status);
        press(&mut app, KeyCode::Char('u'));
        assert!(screen(&mut app, width, height).contains("undone, open again"), "{}", app.status);
        press(&mut app, KeyCode::Char('x'));
        assert!(screen(&mut app, width, height).contains("Why is it dismissed?"));
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('o'));
        assert!(screen(&mut app, width, height).contains("not in the project folder"), "{}", app.status);
        press(&mut app, KeyCode::Char('q'));
        assert!(screen(&mut app, width, height).contains("press q again to quit"));
        press(&mut app, KeyCode::Esc);
        assert!(!app.should_quit);
        press(&mut app, KeyCode::Char('?'));
        let mut help = String::new();
        for _ in 0..12 {
            help.push_str(&screen(&mut app, width, height));
            press(&mut app, KeyCode::PageDown);
        }
        for line in ["Search the findings by words", "Group the findings by", "Open the place in $VISUAL"] {
            assert!(help.contains(line), "{width}: no {line:?}");
        }
        press(&mut app, KeyCode::Esc);
    }
}

#[test]
fn ctrl_c_stops_what_runs_before_it_asks_to_quit() {
    let mut app = with_findings();
    app.chat.active = true;
    press_ctrl(&mut app, 'c');
    assert_eq!((app.status.as_str(), app.quit_asked, app.should_quit), ("agent cancelled", false, false));
    // The agent has stopped.
    app.chat.active = false;
    press_ctrl(&mut app, 'c');
    assert_eq!(app.status, "press Ctrl+C again to quit");
}

#[cfg(unix)]
#[test]
fn an_editor_that_fails_is_reported() {
    use crate::findings::editor::EditorCommand;
    let run = |program: &str| EditorCommand { program: program.into(), args: Vec::new(), in_terminal: true }.run();
    assert_eq!(run("/usr/bin/true"), Ok(()));
    assert!(run("/usr/bin/false").unwrap_err().contains("the editor ended with"));
    assert!(run("/nonexistent").unwrap_err().contains("did not start"));
}

#[test]
fn esc_in_the_repl_cancels_the_agent_and_a_cancelled_question_is_not_done() {
    let mut app = plain();
    app.enable_agent();
    app.focus = Panel::Repl;
    app.repl.record("reachables", "2 flows".into(), true);
    app.repl.record("why?", "asking".into(), true);
    app.chat.transcript.push(crate::app::AgentEntry::UserQuery("why?".into()));
    app.chat.active = true;
    press(&mut app, KeyCode::Esc);
    assert_eq!((app.status.as_str(), app.should_quit), ("agent cancelled", false));
    app.apply_agent_event(crate::agent::provider::AgentEvent::Done);
    assert_eq!(app.repl.entries.last().unwrap().status, "cancelled");
    let text = screen(&mut app, 80, 24);
    assert!(text.contains("cancelled") && !text.contains("done"), "{text}");
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Esc);
    assert!(!app.should_quit);
}

#[test]
fn a_question_without_a_line_of_its_own_changes_no_other() {
    let mut app = plain();
    app.repl.record("reachables", "2 flows".into(), true);
    app.chat.transcript.push(crate::app::AgentEntry::UserQuery("why?".into()));
    app.apply_agent_event(crate::agent::provider::AgentEvent::Done);
    assert_eq!(app.repl.entries.last().unwrap().status, "2 flows");
}

#[test]
fn a_table_says_how_many_rows_its_filter_lets_through() {
    let mut app = plain();
    app.output = Some(table().into());
    app.recompute_table_view();
    press(&mut app, KeyCode::Char('/'));
    press(&mut app, KeyCode::Char('a'));
    assert_eq!(app.status, "T: showing 1 of 2 row(s)");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.status, "these rows have no details");
}

#[test]
fn with_no_finding_the_last_line_names_keys_that_do_something() {
    let mut app = plain();
    app.findings.open = true;
    app.bg_progress.lock().unwrap().push(crate::app::BgTaskInfo { name: "atom".into(), status: crate::app::BgStatus::Done });
    for (width, height) in [(80, 24), (120, 40), (200, 60)] {
        let text = screen(&mut app, width, height);
        let last = text.lines().last().unwrap();
        let words = last.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(words.contains("v next view") && !words.contains("explain") && !words.contains("atom"), "{last}");
    }
}

/// Three flows, of which the first is the one of the finding `One`.
fn with_flows(root: &std::path::Path) -> App {
    let step = |file: &str, line, code: &str| crate::model::FlowStep { file: file.into(), line, code: code.into(), ..Default::default() };
    let flow = |id, steps| crate::model::Flow { id, source: "query".into(), sink: format!("sink{id}"), steps, length: 2, ..Default::default() };
    let flows = vec![
        flow(1, vec![step("a.go", 1, "in"), step("a.go", 3, "out")]),
        flow(2, vec![step("c.go", 1, "in"), step("c.go", 7, "log")]),
        flow(3, vec![step("c.go", 2, "in"), step("c.go", 9, "save")]),
    ];
    let mut app = with_findings();
    let mut found = crate::agent::finding::FindingSet::default();
    std::mem::take(&mut app.findings.all).into_iter().for_each(|f| drop(found.add(f)));
    crate::agent::triage::apply(&mut found, &[], root.to_str());
    app.open_findings(root, found.findings);
    app.settle(crate::app::Outcome::Flows(FlowSet { title: "Data flows".into(), total: 3, shown: 3, flows, ..Default::default() }));
    app.focus = Panel::Output;
    app
}

#[test]
fn several_flows_are_ticked_and_dismissed_and_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = with_flows(dir.path());
    let text = screen(&mut app, 120, 30);
    assert!(text.contains("Flows 3 ") && text.matches("[ ] ").count() == 3, "{text}");
    press(&mut app, KeyCode::Char(' '));
    press(&mut app, KeyCode::Char(' '));
    let text = screen(&mut app, 120, 30);
    assert!(text.contains("2 ticked") && text.matches("[x] ").count() == 2, "{text}");
    press(&mut app, KeyCode::Char('x'));
    for c in "tests u".chars() {
        press(&mut app, KeyCode::Char(c));
    }
    for (width, height) in [(180, 40), (120, 30), (80, 24)] {
        let text = screen(&mut app, width, height);
        for part in ["Dismiss 2 flows. Why?", "tests u_", "This dismisses 1 finding too"] {
            assert!(text.contains(part), "{part} at {width}\n{text}");
        }
    }
    press(&mut app, KeyCode::Enter);
    let text = screen(&mut app, 120, 30);
    assert!(text.contains("Flows 1 of 3") && text.contains("2 set aside") && text.contains("sink3"), "{text}");
    assert_eq!(app.status, "dismissed: 2 flows and 1 finding; u undoes");
    assert_eq!(app.findings.open_count(), 1);

    press(&mut app, KeyCode::Char('H'));
    let text = screen(&mut app, 120, 30);
    assert!(text.contains("2 set aside, listed") && text.matches("[ ] -   \u{25cf} query").count() == 2, "{text}");
    press(&mut app, KeyCode::Home);
    let text = screen(&mut app, 120, 30);
    assert!(text.contains("dismissed: tests u"), "{text}");
    // The chosen one alone is opened again, then that is undone, then all.
    press(&mut app, KeyCode::Char('u'));
    assert_eq!((app.status.as_str(), app.findings.open_count()), ("open again: 1 flow and 1 finding; u undoes", 2));
    press(&mut app, KeyCode::Char('u'));
    assert_eq!(app.findings.open_count(), 1);
    press(&mut app, KeyCode::Char('H'));
    press(&mut app, KeyCode::Char('u'));
    assert_eq!((app.flow_visible.len(), app.findings.open_count()), (3, 2), "{}", app.status);

    // Esc unticks, and a decision about the finding reaches the list.
    press(&mut app, KeyCode::Char('A'));
    assert_eq!(app.status, "3 ticked");
    press(&mut app, KeyCode::Esc);
    assert!(app.flow_work.work.ticked.is_empty() && app.screen() == Screen::Flows);
    let one = app.findings.all.iter().find(|f| f.title == "One").unwrap().id.clone();
    app.decide_findings(&[one], crate::findings::Choice::Dismiss("no".into()));
    assert!(app.follow_flow_decisions());
    assert_eq!(app.flow_visible, [1, 2]);
}

#[test]
fn ticked_flows_go_to_the_agent_as_one_task() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = with_flows(dir.path());
    press(&mut app, KeyCode::Char('A'));
    press(&mut app, KeyCode::Char('i'));
    assert!(app.status.contains("The agent has no model") && !app.chat.active, "{}", app.status);
    app.enable_agent();
    press(&mut app, KeyCode::Char('i'));
    assert!(app.chat.active && app.chat.query_text.contains("<project-text>") && app.chat.query_text.contains("c.go:9"));
    let shown = "Investigate 3 data flows together: a.go:1 to a.go:3, c.go:1 to c.go:7, c.go:2 to c.go:9.";
    assert!(matches!(app.chat.transcript.as_slice(), [AgentEntry::UserQuery(q)] if q == shown));
    app.chat.active = false;
    app.go_through_history(true);
    assert_eq!((app.screen(), app.flow_work.work.ticked.len()), (Screen::Flows, 3), "the ticks stay");
}
