//! The settings page: what `config.toml` says about chennai, and the theme and notifications of the window.

use super::common;
use crate::state::preferences::{AtOnce, CHOICES, EFFORTS, PROVIDERS, Read};
use crate::state::State;
use crate::state::settings::Notifications;
use chennai::agent::markdown::visible;
use chennai::config::MemoryStore;
use chennai::config::model::key_help;
use rune::{El, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Dialog, Kit, TextInput};

const NOW: &str = "Applies at once.";
/// Where the key comes from in a window that no shell started.
pub const FROM_THE_DESKTOP: &str = "Started from the Finder or the desktop, chennai takes the variable from your login shell.";
const RESTART: &str = "Applies after chennai is started again.";

fn heading(k: &Kit, words: &str) -> El {
    text(words.to_string()).font(k.ty.body_medium).color(k.c.text_base).role("heading").pt(8.0)
}

fn note(k: &Kit, words: impl Into<String>) -> El {
    text(words.into()).font(k.ty.small).color(k.c.text_muted).w_full().wrap()
}

/// A name with what is to be known about it, and the control at its right.
fn line(k: &Kit, key: &str, name: &str, about: impl Into<String>, control: El) -> El {
    row()
        .key(format!("{key}-line"))
        .w_full()
        .gap(12.0)
        .items_center()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .child(text(name.to_string()).font(k.ty.ui_medium).color(k.c.text_base))
                .child(note(k, about)),
        )
        .child(control)
}

fn small(k: &Kit, words: &str, key: String, label: String, disabled: bool, press: impl Fn(&mut State, &mut Tx) + Send + Sync + 'static) -> El {
    Button::new(words)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(disabled)
        .on_press(press)
        .build(k)
        .key(key)
        .label(label)
}

fn at_once(k: &Kit, read: &Read, what: AtOnce, name: &str, about: &str) -> El {
    let mut limits = read.limits;
    let number = *what.of(&mut limits);
    let key = format!("{what:?}").to_lowercase();
    let lower = name.to_lowercase();
    let off = read.broken.is_some();
    let steps = row()
        .gap(8.0)
        .items_center()
        .child(small(k, "-", format!("{key}-fewer"), format!("Fewer {lower}"), off || number <= 1, move |s, _| s.set_at_once(what, false)))
        .child(row().w(20.0).justify_center().child(text(number.to_string()).font(k.ty.ui_medium).color(k.c.text_base).label(format!("{number} {lower}"))))
        .child(small(k, "+", format!("{key}-more"), format!("More {lower}"), off, move |s, _| s.set_at_once(what, true)));
    line(k, &key, name, about, steps)
}

fn model_keys(s: &mut State, ev: &KeyEvent, _: &mut Tx) -> bool {
    if ev.key != Key::Enter {
        return false;
    }
    s.save_model();
    true
}

/// The theme of the window, which is kept with the settings of the window and not in the file.
fn theme_row(s: &State, k: &Kit) -> El {
    let open = |s: &mut State, tx: &mut Tx| s.open_theme_picker(tx);
    let choose = small(k, "Choose...", "settings-theme".into(), "Choose a theme".into(), false, open);
    line(k, "theme", "Theme", format!("{}. {NOW}", s.theme_name()), choose)
}

/// Whether the system tells what happens while the window is not in front.
fn notifications_row(s: &State, k: &Kit) -> El {
    let chosen = usize::from(s.settings.notifications == Notifications::Off);
    let tabs = common::tabs(k, "notifications", "Notifications", &["On", "Off"], chosen, |s, at, tx| {
        s.set_notifications(at == 0, tx);
    });
    let about = format!("When a run ends, the agent answers or the analysis fails while the window is not in front. {NOW}");
    line(k, "notifications", "Notifications", about, tabs)
}

/// The terminal that is opened, with what is on the machine and what wins over the file.
fn terminal_row(k: &Kit, read: &Read) -> El {
    let chosen = CHOICES.iter().position(|c| *c == read.terminal).unwrap_or(0);
    let tabs = common::tabs(k, "terminal", "Terminal", &["Auto", "Ghostty", "Rex", "tmux", "Off"], chosen, |s, at, _| s.set_terminal(at));
    line(k, "terminal", "For terminal editors and the terminal interface", format!("{} {NOW}", visible(&read.detected.about())), tabs)
}

/// Where the facts about projects are kept.
fn memory_row(k: &Kit, read: &Read) -> El {
    let chosen = MemoryStore::ALL.iter().position(|s| *s == read.memory).unwrap_or(0);
    let tabs = common::tabs(k, "memory", "Facts", &["Files", "Git notes"], chosen, |s, at, _| s.set_memory(at));
    let about = match read.memory_wins {
        Some(what) => format!("{what} is set and wins over the file."),
        None => format!("In .chen of the project, or in its git repository, where they can be shared. {NOW}"),
    };
    line(k, "memory", "Facts about a project", about, tabs)
}

/// Whether there is a key, and without one what is to be done.
fn key_row(k: &Kit, read: &Read) -> El {
    let there = read.chosen.key_is_there;
    let tone = if there { k.c.text_muted } else { k.c.warning.fg };
    col()
        .key("model-end")
        .w_full()
        .gap(2.0)
        .child(text(read.chosen.key.clone()).font(k.ty.small_medium).color(tone).w_full().wrap())
        .children((!there).then(|| note(k, key_help(&read.chosen.provider))))
        .children((!there && cfg!(unix)).then(|| note(k, FROM_THE_DESKTOP)))
}

fn settings_of_the_file(k: &Kit, read: &Read, typed: &rune::TextEdit) -> Vec<El> {
    let wins = |at: usize| match read.chosen.wins[at] {
        Some(what) => format!("{what} is set and wins over the file."),
        None => String::new(),
    };
    let about = |at: usize, words: &str| format!("{} {words}", wins(at)).trim().to_string();
    let provider = PROVIDERS.iter().position(|(_, p)| *p == read.chosen.provider).unwrap_or(0);
    let effort = EFFORTS.iter().position(|e| *e == read.chosen.effort).unwrap_or(usize::MAX);
    let field = TextInput::new(typed)
        .label("Model")
        .placeholder("The default of chennai")
        .on_edit(|s: &mut State| &mut s.preferences.get_or_insert_default().model)
        .on_key_preview(model_keys)
        .build(k)
        .key("model")
        .w(240.0);
    let unsaved = typed.text.trim() != read.chosen.model;
    let model = row()
        .gap(8.0)
        .items_center()
        .child(field)
        .child(small(k, "Save", "save-model".into(), "Save the model".into(), !unsaved || read.broken.is_some(), |s, _| s.save_model()));
    let keep = Checkbox::new(read.keep)
        .label("Keep them")
        .disabled(read.broken.is_some())
        .on_toggle(|s: &mut State| s.toggle_keep())
        .build(k)
        .key("keep-conversations");
    vec![
        heading(k, "At once"),
        at_once(k, read, AtOnce::Conversations, "Conversations at once", NOW),
        at_once(k, read, AtOnce::Workflows, "Workflows at once", NOW),
        at_once(k, read, AtOnce::ModelCalls, "Model calls at once", RESTART),
        at_once(k, read, AtOnce::Analyzers, "Analyzers at once", RESTART),
        heading(k, "Conversations"),
        line(k, "keep", "Conversations are kept", format!("Below .chen in the project, with secrets taken out. {NOW}"), keep),
        memory_row(k, read),
        heading(k, "Terminal"),
        terminal_row(k, read),
        heading(k, "Model"),
        note(
            k,
            "A change applies to projects that are opened and workflows that are started from now on. A project that is open keeps \
             its model until it is closed and opened again.",
        ),
        line(k, "provider", "Provider", about(0, ""), common::tabs(k, "provider", "Provider", &["Anthropic", "OpenAI"], provider, |s, at, _| s.set_provider(at))),
        line(k, "model", "Model", about(1, "Enter saves."), model),
        line(k, "effort", "Effort", about(2, ""), common::tabs(k, "effort", "Effort", &EFFORTS, effort, |s, at, _| s.set_effort(at))),
        key_row(k, read),
    ]
}

pub fn view(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(shown) = &s.preferences else { return };
    let file = s.config_file();
    let mut rows = Vec::new();
    match &shown.read {
        Some(read) => {
            if let Some(why) = &read.broken {
                let why = format!("chennai cannot read the file, so it is not changed here. {}", visible(why));
                rows.push(text(why).font(k.ty.mono).color(k.c.danger.fg).w_full().wrap().role("alert"));
            }
            rows.extend(settings_of_the_file(k, read, &shown.model));
        }
        None if file.is_some() => rows.push(note(k, "Reading the file")),
        None => rows.push(note(k, "Nothing is remembered in this window, so there is no file.")),
    }
    rows.push(heading(k, "Look"));
    rows.push(theme_row(s, k));
    rows.push(notifications_row(s, k));
    let height = (s.window.get().1 - 210.0).clamp(240.0, 560.0);
    let body = col().key("settings-body").w_full().h(height).gap(8.0).pr(8.0).scroll(ScrollSpec::default()).children(rows);
    let path = file.map(|f| visible(&f.display().to_string())).unwrap_or_default();
    let foot = row()
        .w_full()
        .pt(12.0)
        .gap(12.0)
        .items_center()
        .child(text(common::tail(&path, 60)).font(k.ty.small).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate())
        .child(small(k, "Open the file", "open-config".into(), "Open the file".into(), path.is_empty(), |s, _| s.open_config_file()));
    Dialog::new("settings", "Settings")
        .open(true)
        .width(600.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.preferences = None)
        .child(body)
        .child(foot)
        .build(k, layer);
}
