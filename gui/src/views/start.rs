//! Before a project is open: the welcome page with the recent projects, the steps of a start and
//! why one failed.

use super::common;
use crate::bridge;
use crate::state::scrolls::Watched;
use crate::state::start::{Phase, StepState};
use crate::state::{State, command_key};
use chennai::agent::finding::Severity;
use chennai::agent::markdown::visible;
use chennai::projects::Project;
use chennai::startup::asking::{ATOM, OPENS, is_declined};
use std::path::Path;
use rune::{El, FileDialogOptions, FileDialogResult, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Kit, TextInput};

/// Open what a dialog answered.
fn take(s: &mut State, chosen: FileDialogResult, tx: &mut Tx) {
    match chosen {
        Ok(Some(path)) => {
            s.save_settings();
            bridge::open(s, path);
        }
        Ok(None) => {}
        Err(why) => {
            s.toast(format!("Nothing can be chosen here ({why}). Start the program with a path: chennai gui PATH"), tx);
        }
    }
}

/// Ask for a folder and open it.
pub fn choose_folder(tx: &mut Tx) {
    tx.open_folder(FileDialogOptions { title: "Open a project".into(), ..Default::default() }, take);
}

/// Ask for a package, a program or an atom and open it.
pub fn choose_file(tx: &mut Tx) {
    tx.open_file(FileDialogOptions { title: "Open a package, a program or an atom".into(), ..Default::default() }, take);
}

fn open_button(k: &Kit, variant: ButtonVariant) -> El {
    Button::new(format!("Open folder  {}", command_key("O")))
        .variant(variant)
        .on_press(|_: &mut State, tx: &mut Tx| choose_folder(tx))
        .build(k)
        .key("open-folder")
}

fn name_of(path: &Path) -> String {
    path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())
}

fn plain(label: impl Into<String>, k: &Kit, key: &str, press: impl Fn(&mut State, &mut Tx) + Send + Sync + 'static) -> El {
    Button::new(label.into()).variant(ButtonVariant::Outline).on_press(press).build(k).key(key.to_string())
}

/// Two columns: a few words, and what they mean.
fn meaning(k: &Kit, name: impl Into<String>, what: impl Into<String>) -> El {
    row()
        .w_full()
        .gap(12.0)
        .child(text(name.into()).font(k.ty.ui_medium).color(k.c.text_base).w(130.0))
        .child(text(what.into()).font(k.ty.ui).color(k.c.text_muted).grow(1.0).min_w(0.0).wrap())
}

fn heading(k: &Kit, words: &str) -> El {
    text(words.to_string()).font(k.ty.small_medium).color(k.c.text_muted).role("heading")
}

/// What can be opened and the keys, for whoever is here for the first time.
fn guide(k: &Kit) -> El {
    let keys = [
        (command_key("O"), "Open a folder"),
        (command_key("K"), "In a project: search everything that can be done"),
        ("?".to_string(), "In a project: all keys"),
    ];
    col()
        .key("guide")
        .w_full()
        .pt(12.0)
        .gap(6.0)
        .child(heading(k, "What can be opened"))
        .children(OPENS.into_iter().map(|(name, what)| meaning(k, name, what)))
        .child(heading(k, "Keys").pt(10.0))
        .children(keys.into_iter().map(|(key, what)| meaning(k, key, what)))
}

fn welcome(s: &State, k: &Kit) -> Vec<El> {
    let mut parts = vec![
        text("chennai").font(k.ty.body_medium).color(k.c.text_base),
        text("Find weaknesses in code and see the way that input takes to each of them, so that you can decide what is real.")
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .w_full()
            .wrap(),
        row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(open_button(k, ButtonVariant::Submit))
            .child(plain("Open file", k, "open-file", |_, tx| choose_file(tx)))
            .child(text("or drop one here").font(k.ty.ui).color(k.c.text_muted).grow(1.0))
            .child(plain(format!("Settings  {}", command_key(",")), k, "open-settings", |s, _| s.show_preferences())),
    ];
    let listed = s.listed_projects();
    if let Some(here) = s.known.here.clone().filter(|here| !listed.iter().any(|p| p.path == *here)) {
        let name = visible(&name_of(&here));
        parts.push(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(text("chennai was started in a project:").font(k.ty.ui).color(k.c.text_muted))
                .child(plain(format!("Open {name}"), k, "open-here", move |s, tx| open(s, here.clone(), tx))),
        );
    }
    // One project is as quickly chosen from the list below.
    if s.last_open.len() > 1 && s.hub.sessions().is_empty() {
        let names: Vec<String> = s.last_open.iter().map(|p| visible(&name_of(p))).collect();
        let paths = s.last_open.clone();
        parts.push(
            col()
                .w_full()
                .pt(12.0)
                .gap(6.0)
                .child(text("Open when chennai was last left").font(k.ty.small_medium).color(k.c.text_muted))
                .child(text(names.join(", ")).font(k.ty.ui).color(k.c.text_base).w_full().wrap().max_lines(3))
                .child(
                    row().child(
                        Button::new(format!("Open these {}", paths.len()))
                            .variant(ButtonVariant::Outline)
                            .on_press(move |s: &mut State, _: &mut Tx| bridge::open_all(s, paths.clone()))
                            .build(k)
                            .key("open-last"),
                    ),
                ),
        );
    }
    parts.extend(projects(s, k));
    parts.push(guide(k));
    parts
}

/// The counts of a project as words in the colour of their severity, or why there are none.
fn said(project: &Project, k: &Kit) -> El {
    let counts = project.scan.as_ref().filter(|_| !project.gone).and_then(|s| s.undecided);
    let Some(counts) = counts.filter(|c| c.total() > 0) else {
        let nothing = project.scan.as_ref().is_some_and(|s| s.undecided.is_none());
        let tone = match (&project.scan, nothing || project.gone || project.foreign || project.problem.is_some()) {
            (_, true) => k.c.warning.fg,
            (Some(_), false) => k.c.success.fg,
            (None, false) => k.c.text_muted,
        };
        return text(project.findings_words()).font(k.ty.small_medium).color(tone);
    };
    let named = [
        (counts.critical, "critical", Severity::Critical),
        (counts.high, "high", Severity::High),
        (counts.medium, "medium", Severity::Medium),
        (counts.low, "low", Severity::Low),
    ];
    let words = named.into_iter().filter(|(n, ..)| *n > 0).map(|(n, word, severity)| {
        text(format!("{n} {word}")).font(k.ty.small_medium).color(common::tone(k, &severity))
    });
    row().gap(10.0).children(words)
}

fn entry(at: usize, project: &Project, chosen: bool, k: &Kit) -> El {
    let whole = visible(&project.path.display().to_string());
    let name = visible(&project.name);
    let mut facts = project.facts();
    facts.truncate(4);
    let facts = visible(&facts.join(" \u{b7} "));
    let label = format!("Open {whole}, {}{}", project.findings_words(), match facts.as_str() {
        "" => String::new(),
        facts => format!(", {facts}"),
    });
    let path = project.path.clone();
    let mut out = col()
        .key(format!("recent-{at}"))
        .w_full()
        .px(10.0)
        .py(6.0)
        .gap(2.0)
        .radius(k.radius.md)
        .role("button")
        .label(label)
        .a11y_selected(chosen)
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| open(s, path.clone(), tx))
        .hover_fill(k.c.hover)
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_center()
                .child(text(name).font(k.ty.ui_medium).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
                .child(said(project, k)),
        )
        .child(text(common::tail(&whole, 70)).font(k.ty.small).color(k.c.text_muted).w_full().truncate());
    if !facts.is_empty() {
        let tone = if project.changed == Some(true) { k.c.warning.fg } else { k.c.text_muted };
        out = out.child(text(facts).font(k.ty.small).color(tone).w_full().wrap().max_lines(2));
    }
    // The chosen row is filled and framed, which is seen without color too.
    if chosen {
        out = out.fill(k.c.layer_02).border(1.0, k.c.border_base);
    }
    out
}

fn open(s: &mut State, path: std::path::PathBuf, tx: &mut Tx) {
    if !path.exists() {
        let shown = visible(&path.display().to_string());
        return s.toast(format!("{shown} is gone. chennai projects forget takes it off the list."), tx);
    }
    s.save_settings();
    bridge::open(s, path);
}

/// The search and the list of all projects.
fn projects(s: &State, k: &Kit) -> Vec<El> {
    let listed = s.listed_projects();
    if listed.is_empty() && s.known.search.text.is_empty() {
        return Vec::new();
    }
    let search = TextInput::new(&s.known.search)
        .label("Search projects")
        .placeholder("Search by name or path")
        .leading_icon(k.glyph.search)
        .clear_button()
        .on_edit(|s: &mut State| &mut s.known.search)
        .on_change(|s: &mut State, _| s.known.chosen = 0)
        .build(k)
        .key("project-search")
        .autofocus()
        .w_full();
    let heading = row()
        .w_full()
        .pt(12.0)
        .items_center()
        .gap(10.0)
        .child(text("Projects").font(k.ty.small_medium).color(k.c.text_muted).grow(1.0))
        .child(
            Button::new("Read again")
                .variant(ButtonVariant::Ghost)
                .on_press(|s: &mut State, _: &mut Tx| s.read_projects())
                .build(k)
                .key("read-projects"),
        );
    let mut out = vec![heading, search];
    if listed.is_empty() {
        out.push(text("No project fits.").key("no-project").font(k.ty.ui).color(k.c.text_muted));
    }
    let chosen = s.known.chosen.min(listed.len().saturating_sub(1));
    let rows = listed.iter().enumerate().map(|(i, p)| entry(i, p, i == chosen, k));
    out.push(col().w_full().gap(2.0).children(rows));
    out
}

/// The keys of the start page: the arrows choose a project and Enter opens it. Returns whether
/// the key was used.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.start.phase != Phase::Welcome || ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
        return false;
    }
    let count = s.listed_projects().len();
    match ev.key {
        Key::Up => s.known.chosen = s.known.chosen.saturating_sub(1),
        Key::Down => s.known.chosen = (s.known.chosen + 1).min(count.saturating_sub(1)),
        Key::Enter => {
            let Some(path) = s.listed_projects().get(s.known.chosen).map(|p| p.path.clone()) else { return false };
            open(s, path, tx);
            return true;
        }
        _ => return false,
    }
    tx.scroll_into_view(format!("recent-{}", s.known.chosen));
    true
}

fn steps(s: &State, k: &Kit) -> Vec<El> {
    let path = s.start.path.as_ref().map(|p| visible(&p.display().to_string())).unwrap_or_default();
    let name = s.start.path.as_deref().map(|p| visible(&name_of(p))).unwrap_or_default();
    let failure = match &s.start.phase {
        Phase::Failed(why) => Some(why.as_str()),
        _ => None,
    };
    let declined = failure.is_some_and(is_declined);
    let making = if failure.is_some() { s.start.atom_was_begun() } else { s.start.is_making_atom() };
    let title = match (failure, making) {
        _ if declined => format!("{name} is not analyzed"),
        _ if s.question().is_some() => "A question before the analysis".to_string(),
        (Some(_), true) => format!("{name} could not be analyzed"),
        (Some(_), false) => "The project was not opened".to_string(),
        (None, true) => format!("Making the atom of {name}"),
        (None, false) => "Opening the project".to_string(),
    };
    let mut parts = vec![
        text(title).key("start-title").font(k.ty.body_medium).color(k.c.text_base),
        text(common::tail(&path, 70)).font(k.ty.small).color(k.c.text_muted).w_full().truncate(),
    ];
    if failure.is_none() && making {
        let words = "This project is not analyzed yet. The findings come when the atom is made.";
        parts.push(text(words).key("being-made").font(k.ty.ui).color(k.c.text_muted).w_full().wrap());
    }
    let list = s.start.steps.iter().enumerate().map(|(i, step)| {
        let (word, tone, why) = match &step.state {
            StepState::Running => ("Now", k.c.text_accent, ""),
            StepState::Done => ("Done", k.c.success.fg, ""),
            StepState::Failed(why) => ("Failed", k.c.danger.fg, why.as_str()),
        };
        let mut out = col()
            .key(format!("step-{i}"))
            .w_full()
            .py(3.0)
            .label(format!("{}: {word}", step.title))
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .child(text(word).font(k.ty.small_medium).color(tone).w(48.0))
                    .child(text(visible(&step.title)).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).wrap()),
            );
        // The reason of the whole start says it again.
        if !why.is_empty() && !failure.is_some_and(|all| all.contains(why)) {
            out = out.child(text(visible(why)).font(k.ty.small).color(k.c.text_muted).pl(58.0).w_full().wrap().max_lines(6));
        }
        out
    });
    // To say no is not a failure of a step.
    if !declined {
        parts.push(col().w_full().py(6.0).children(list));
    }
    // The question stays with its project, and another one can be looked at meanwhile.
    if let Some(question) = s.question() {
        let answer = |yes: bool| move |s: &mut State, tx: &mut Tx| s.answer(yes, tx);
        parts.push(
            col()
                .key("question")
                .w_full()
                .padding(12.0)
                .gap(10.0)
                .radius(k.radius.md)
                .border(1.0, k.c.border_base)
                .role("group")
                .label("A question before going on")
                .child(text(visible(question)).font(k.ty.ui).color(k.c.text_base).w_full().wrap())
                .child(
                    row()
                        .gap(8.0)
                        .child(Button::new("Yes, do it").variant(ButtonVariant::Submit).on_press(answer(true)).build(k).key("answer-yes"))
                        .child(Button::new("No").variant(ButtonVariant::Outline).on_press(answer(false)).build(k).key("answer-no")),
                ),
        );
    }
    if let Some(why) = failure {
        parts.push(
            text(visible(why))
                .key("why")
                .font(k.ty.ui)
                .color(k.c.text_base)
                .w_full()
                .wrap()
                .max_lines(14)
                .selectable(true),
        );
        let more = match (declined, making) {
            (true, _) => Some(ATOM),
            (false, true) => Some("So nothing is known about its findings."),
            _ => None,
        };
        parts.extend(more.map(|words| text(words).key("no-analysis").font(k.ty.ui).color(k.c.text_base).w_full().wrap()));
        for (i, tip) in s.start.tips.iter().enumerate().filter(|_| !declined) {
            parts.push(
                text(format!("By hand: {}", visible(tip)))
                    .key(format!("tip-{i}"))
                    .font(k.ty.ui)
                    .color(k.c.text_muted)
                    .w_full()
                    .wrap()
                    .selectable(true),
            );
        }
        let again = s.start.path.clone();
        let mut buttons = row().gap(10.0);
        if let Some(path) = again {
            // Who has agreed to the atom is not asked about it again.
            let agreed = declined || making;
            buttons = buttons.child(
                Button::new(if declined { "Make the atom" } else { "Try again" })
                    .variant(ButtonVariant::Submit)
                    .on_press(move |s: &mut State, _: &mut Tx| match agreed {
                        true => bridge::open_and_analyze(s, path.clone()),
                        false => bridge::open(s, path.clone()),
                    })
                    .build(k)
                    .key("retry"),
            );
        }
        buttons = buttons.child(open_button(k, ButtonVariant::Outline)).child(
            Button::new("Back")
                .variant(ButtonVariant::Ghost)
                .on_press(|s: &mut State, tx: &mut Tx| s.shut(tx))
                .build(k)
                .key("start-back"),
        );
        parts.push(buttons);
    }
    parts
}

pub fn view(s: &State, k: &Kit) -> El {
    let (page, parts) = if s.start.phase == Phase::Welcome {
        ("welcome-page", welcome(s, k))
    } else {
        ("steps-page", steps(s, k))
    };
    col()
        .key("start")
        .w_full()
        .h_full()
        .min_h(0.0)
        .items_center()
        .pt(56.0)
        .pb(16.0)
        .on_key_preview(key)
        .scroll(ScrollSpec::default())
        .faded(&s.scrolls)
        .child(col().key(page).w(640.0).max_w_full().px(16.0).gap(12.0).children(parts))
}
