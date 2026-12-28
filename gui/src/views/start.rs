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
use std::path::Path;
use rune::{El, FileDialogOptions, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Kit, TextInput};

/// Ask for a folder and open it.
pub fn choose_folder(tx: &mut Tx) {
    let options = FileDialogOptions { title: "Open a project".into(), ..Default::default() };
    tx.open_folder(options, |s: &mut State, chosen, tx| match chosen {
        Ok(Some(path)) => {
            s.save_settings();
            bridge::open(s, path);
        }
        Ok(None) => {}
        Err(why) => {
            s.toast(format!("No folder can be chosen here ({why}). Start the program with one: chennai gui FOLDER"), tx);
        }
    });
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

fn welcome(s: &State, k: &Kit) -> Vec<El> {
    let mut parts = vec![
        text("chennai").font(k.ty.body_medium).color(k.c.text_base),
        text("Look for weaknesses in a project: its findings, the paths they take and its code.")
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap(),
        row()
            .gap(12.0)
            .items_center()
            .child(open_button(k, ButtonVariant::Submit))
            .child(text("or drop a folder here").font(k.ty.ui).color(k.c.text_muted)),
    ];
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
    let failed = matches!(s.start.phase, Phase::Failed(_));
    let title = if failed { "The project was not opened" } else { "Opening the project" };
    let mut parts = vec![
        text(title).key("start-title").font(k.ty.body_medium).color(k.c.text_base),
        text(common::tail(&path, 70)).font(k.ty.small).color(k.c.text_muted).w_full().truncate(),
    ];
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
        if !why.is_empty() {
            out = out.child(text(visible(why)).font(k.ty.small).color(k.c.text_muted).pl(58.0).w_full().wrap().max_lines(6));
        }
        out
    });
    parts.push(col().w_full().py(6.0).children(list));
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
    if let Phase::Failed(why) = &s.start.phase {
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
        for (i, tip) in s.start.tips.iter().enumerate() {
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
            buttons = buttons.child(
                Button::new("Try again")
                    .variant(ButtonVariant::Submit)
                    .on_press(move |s: &mut State, _: &mut Tx| bridge::open(s, path.clone()))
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
