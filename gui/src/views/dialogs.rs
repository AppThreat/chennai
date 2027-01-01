//! What floats above the pages: the questions, the palette, the keys of the window and the
//! messages that go away by themselves.

use crate::state::palette::{Does, Own};
use crate::state::{Section, State};
use chennai::agent::markdown::visible;
use chennai::findings::Choice;
use chennai::keys::Action;
use crate::state::scrolls::Watched;
use rune::{El, Key, KeyEvent, ScrollSpec, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, Dialog, Kit, TextInput, Toast, ToastRegion};

fn reason_keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.key != Key::Enter {
        return false;
    }
    s.dismiss_with_reason(tx);
    true
}

fn reason(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(reason) = &s.findings.reason else { return };
    let count = reason.about.len();
    let hidden = s.app().map_or(0, |a| s.findings.hidden(a, &reason.about));
    let title = match (count, hidden) {
        (1, 0) => "Dismiss the finding".to_string(),
        (_, 0) => format!("Dismiss {count} findings"),
        _ => format!("Dismiss {count} findings, {hidden} hidden by the filter"),
    };
    let empty = reason.text.text.trim().is_empty();
    Dialog::new("dismiss", title)
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.findings.reason = None)
        .child(text("Why is it not a problem? Others read this to follow the decision.").font(k.ty.ui).color(k.c.text_muted).w_full().wrap())
        .child(
            TextInput::new(&reason.text)
                .label("Reason")
                .placeholder("Such as: only used by tests")
                .on_edit(|s: &mut State| &mut s.findings.reason.get_or_insert_default().text)
                .on_key_preview(reason_keys)
                .build(k)
                .key("reason")
                .w_full()
                .mt(10.0)
                .autofocus(),
        )
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| s.findings.reason = None)
                        .build(k)
                        .key("reason-cancel"),
                )
                .child(
                    Button::new("Dismiss")
                        .variant(ButtonVariant::Submit)
                        .disabled(empty)
                        .on_press(|s: &mut State, tx: &mut Tx| s.dismiss_with_reason(tx))
                        .build(k)
                        .key("reason-ok"),
                ),
        )
        .build(k, layer);
}

fn link(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(url) = &s.link else { return };
    let shown = visible(url);
    let open = url.clone();
    Dialog::new("link", "Open this address in the browser?")
        .open(true)
        .width(520.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.link = None)
        .child(text(shown).font(k.ty.mono).color(k.c.text_base).w_full().wrap().selectable(true))
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(Button::new("Cancel").variant(ButtonVariant::Outline).on_press(|s: &mut State, _: &mut Tx| s.link = None).build(k).key("link-cancel"))
                .child(
                    Button::new("Open")
                        .variant(ButtonVariant::Submit)
                        .on_press(move |s: &mut State, tx: &mut Tx| {
                            s.link = None;
                            if let Err(e) = tx.open_url(&open) {
                                s.toast(e.to_string(), tx);
                            }
                        })
                        .build(k)
                        .key("link-open"),
                ),
        )
        .build(k, layer);
}

fn keys(s: &State, k: &Kit, layer: &mut Vec<El>) {
    if !s.keys_shown {
        return;
    }
    let row_of = |line: &super::keys::Line| {
        row()
            .w_full()
            .py(3.0)
            .gap(12.0)
            .child(text(line.shown()).font(k.ty.mono).color(k.c.text_base).w(200.0))
            .child(text(line.what).font(k.ty.ui).color(k.c.text_muted).grow(1.0).min_w(0.0).wrap())
    };
    // The keys of the whole window, then those of the open section, then the others.
    let sections = [None, Some(s.section)].into_iter().chain(Section::ALL.into_iter().filter(|o| *o != s.section).map(Some));
    let part = |title: &'static str, section: Option<Section>, triage: bool| {
        let heading = text(title).font(k.ty.ui_medium).color(k.c.text_base).pt(8.0).pb(2.0).role("heading");
        let lines = super::keys::KEYS.iter().filter(|l| l.section == section && l.triage == triage);
        col().w_full().child(heading).children(lines.map(row_of))
    };
    let parts = sections.flat_map(|section| {
        let title = section.map_or("Everywhere", Section::title);
        let round = (section == Some(Section::Findings)).then(|| part("Triage", section, true));
        [Some(part(title, section, false)), round].into_iter().flatten()
    });
    let height = (s.window.get().1 - 200.0).max(240.0);
    let list = col().key("key-list").w_full().max_h(height).min_h(0.0).scroll(ScrollSpec::default()).faded(&s.scrolls).children(parts);
    Dialog::new("keys", "Keys")
        .open(true)
        .width(560.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.keys_shown = false)
        .child(list)
        .build(k, layer);
}

/// Run the entry of the palette at `at`.
pub fn run_item(s: &mut State, at: usize, tx: &mut Tx) {
    let Some(open) = s.palette.open.take() else { return };
    let Some(item) = open.items.get(at).cloned() else { return };
    match item.does {
        Does::Own(own) => match own {
            Own::OpenFolder => super::start::choose_folder(tx),
            Own::Close => s.shut(tx),
            Own::TerminalInterface => s.open_in_terminal_interface(),
            Own::Theme => s.open_theme_picker(tx),
            Own::Compare => {
                s.visit(Section::Workflows, tx);
                match s.chosen_workflow() {
                    Some(item) => s.compare_run(item, tx),
                    None => s.toast("Nothing has run yet", tx),
                }
            }
            Own::Review => {
                s.visit(Section::Workflows, tx);
                s.ask_review(tx);
            }
            Own::Fuzz => s.visit_fuzz(tx),
            Own::CodeSize(step) => s.size_code(step, tx),
            Own::Wrap => s.toggle_wrap(tx),
            Own::Keys => s.keys_shown = true,
            Own::Preferences => s.show_preferences(),
            Own::Sidebar => s.sidebar.toggle(),
            Own::Export => s.open_export(tx),
            Own::ShowExport => s.show_export(tx),
            Own::Go(section) => s.go(section),
            Own::NewTab => {
                if !s.has_tabs() {
                    s.go(crate::state::Section::Agent);
                }
                s.new_tab(tx);
            }
            Own::CloseTab => {
                if s.can_close_tab() {
                    s.close_tab(s.tab_at(), tx);
                } else {
                    s.toast("There is no tab to close here", tx);
                }
            }
            Own::NextTab => s.step_tab(1, tx),
            Own::PreviousTab => s.step_tab(-1, tx),
            Own::RenameTab => {
                s.go(crate::state::Section::Agent);
                s.rename_conversation(s.agent.tabs.at, tx);
            }
            Own::PinResult => {
                s.go(crate::state::Section::Explore);
                s.pin_result();
            }
            Own::ResultInTab => {
                s.go(crate::state::Section::Explore);
                s.result_in_new_tab(tx);
            }
            Own::Earlier => {
                s.go(crate::state::Section::Agent);
                s.list_conversations(tx);
            }
            Own::FileInTab => match s.files.file.clone() {
                Some(file) => s.file_in_new_tab(&file, tx),
                None => s.toast("No file is shown in Files", tx),
            },
            Own::Graph => s.palette_graph(tx),
            Own::FlowScope if s.graph().is_some() && s.explore.flows().is_some() => s.toggle_flow_scope(tx),
            Own::FlowScope => s.toast("Show data flows as a graph first, with g.", tx),
            Own::FlowDismiss | Own::FlowInvestigate | Own::FlowRestore | Own::FlowAside => {
                if s.explore.flows().is_none() {
                    return s.toast("Explore shows no data flows.", tx);
                }
                s.go(Section::Explore);
                match own {
                    Own::FlowDismiss => s.ask_flow_reason(tx),
                    Own::FlowInvestigate => s.investigate_flows(tx),
                    Own::FlowRestore => s.restore_flows(tx),
                    _ => s.toggle_aside(tx),
                }
            }
            Own::Tree if s.has_call_tree() => s.show_call_tree(tx),
            Own::Tree => s.toast("Choose a method that calls others, in a table of methods.", tx),
            Own::Code => s.toggle_graph_code(tx),
            Own::Explain => {
                s.go(crate::state::Section::Explore);
                match s.can_explain() {
                    true => s.toggle_explainer(tx),
                    false => s.toast("Explore shows no data flow and no graph.", tx),
                }
            }
            Own::Fit => s.fit_graph(tx),
            Own::Find => {
                if let Some(shown) = s.graph_shown_mut() {
                    shown.find.focused = true;
                    tx.focus("graph-find", false);
                }
            }
        },
        Does::File(file) => s.open_code(&file, None),
        Does::Core(index) => {
            let Some(entry) = open.entry(index) else { return };
            if let Some(id) = entry.finding().map(String::from) {
                s.show_finding(&id, tx);
                return;
            }
            // The core knows only the chosen finding, and the window has ticked ones too.
            match entry.action() {
                Some(Action::Accept) => return s.decide(Choice::Accept, tx),
                Some(Action::Dismiss) => return s.ask_reason(tx),
                Some(Action::Postpone) => return s.decide(Choice::Postpone, tx),
                Some(Action::Undo) => return s.undo(tx),
                _ => {}
            }
            let findings = entry.name.starts_with("Findings (");
            let Some(reports) = s.driver().map(|d| d.reports_dir().to_path_buf()) else { return };
            s.command(tx, |app| entry.run(app, &reports));
            if findings {
                s.go(crate::state::Section::Findings);
            }
        }
    }
}

fn palette_keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let Some(open) = &mut s.palette.open else { return false };
    let last = open.items.len().saturating_sub(1);
    match ev.key {
        Key::Down => open.at = (open.at + 1).min(last),
        Key::Up => open.at = open.at.saturating_sub(1),
        Key::PageDown => open.at = (open.at + 8).min(last),
        Key::PageUp => open.at = open.at.saturating_sub(8),
        // What Enter is meant for may be a file that is not listed yet.
        Key::Enter if open.items.is_empty() && open.searching => {}
        Key::Enter => {
            let at = open.at;
            run_item(s, at, tx);
            return true;
        }
        _ => return false,
    }
    tx.scroll_into_view_in("palette-list", format!("item-{}", open.at));
    true
}

fn palette(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(open) = &s.palette.open else { return };
    let query = TextInput::new(&open.query)
        .label("Search actions, findings and files")
        .placeholder("Search actions, findings and files")
        .leading_icon(k.glyph.search)
        .on_edit(|s: &mut State| match &mut s.palette.open {
            Some(open) => &mut open.query,
            // The field is only drawn while the palette is open.
            None => &mut s.findings.filter,
        })
        .on_change(|s: &mut State, tx| {
            s.search_palette();
            tx.scroll_to_instant("palette-list", 0.0, 0.0);
        })
        .on_key_preview(palette_keys)
        .build(k)
        .key("palette-query")
        .w_full()
        .autofocus();
    let rows = open.items.iter().take(60).enumerate().map(|(i, item)| {
        let mut out = col()
            .key(format!("item-{i}"))
            .w_full()
            .px(10.0)
            .py(5.0)
            .gap(1.0)
            .radius(k.radius.md)
            .role("option")
            .a11y_selected(i == open.at)
            .label(format!("{}. {}", item.name, item.what))
            .on_press(move |s: &mut State, tx: &mut Tx| run_item(s, i, tx))
            .hover_fill(k.c.hover)
            .child(text(item.name.clone()).font(k.ty.ui_medium).color(k.c.text_base).w_full().truncate())
            .child(text(item.what.clone()).font(k.ty.small).color(k.c.text_muted).w_full().truncate());
        if i == open.at {
            out = out.fill(k.selection());
        }
        out
    });
    let mut list = col()
        .key("palette-list")
        .role("listbox")
        .label("Results")
        .w_full()
        .h(360.0)
        .mt(8.0)
        .gap(1.0)
        .scroll(ScrollSpec::default())
        .faded(&s.scrolls)
        .children(rows);
    if open.items.is_empty() && !open.searching {
        list = list.child(text("Nothing fits these words.").font(k.ty.ui).color(k.c.text_muted).px(10.0));
    }
    Dialog::new("palette", "Command palette")
        .open(true)
        .header(false)
        .width(560.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.palette.open = None)
        .child(query)
        .child(list)
        .build(k, layer);
}

/// The messages that go away by themselves. They take no keys.
pub fn toasts(s: &State, k: &Kit, layer: &mut Vec<El>) {
    if s.toasts.is_empty() {
        return;
    }
    let region = s.toasts.iter().fold(ToastRegion::new(), |region, toast| {
        let id = toast.id;
        let mut shown = Toast::new(format!("toast-{id}"), toast.text.clone())
            .wrap_title(true)
            .on_close(move |s: &mut State| s.toasts.retain(|t| t.id != id));
        if toast.file {
            shown = shown.action(k, "Show in folder", false, State::show_export);
        }
        if toast.model {
            shown = shown.action(k, "Model settings", false, State::open_model_settings);
        }
        region.toast(shown.build(k))
    });
    layer.push(region.build(k));
}

fn close_conversation(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(app) = s.app() else { return };
    let Some(at) = s.agent.closing.and_then(|id| s.agent.tabs.index_of(id)) else { return };
    let title = s.agent.title(app, at);
    let kept = match app.keeps_conversations() {
        true => "what has arrived of the answer is kept with the conversation",
        false => "what has arrived of the answer is not kept",
    };
    Dialog::new("close-conversation", "Stop and close this conversation?")
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.agent.closing = None)
        .child(text(format!("\"{title}\" is not answered yet. Closing it stops the run, and {kept}.")).font(k.ty.ui).color(k.c.text_base).w_full().wrap())
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(Button::new("Keep it open").variant(ButtonVariant::Outline).on_press(|s: &mut State, _: &mut Tx| s.agent.closing = None).build(k).key("close-keep"))
                .child(
                    Button::new("Stop and close")
                        .variant(ButtonVariant::Submit)
                        .on_press(|s: &mut State, tx: &mut Tx| s.close_asked_conversation(tx))
                        .build(k)
                        .key("close-stop"),
                ),
        )
        .build(k, layer);
}

fn kept_keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let Some(list) = &mut s.agent.kept_list else { return false };
    let last = list.listed().len().saturating_sub(1);
    match ev.key {
        Key::Down => list.at = (list.at + 1).min(last),
        Key::Up => list.at = list.at.saturating_sub(1),
        Key::Enter => {
            let at = list.at;
            s.open_kept(at, tx);
            return true;
        }
        _ => return false,
    }
    tx.scroll_into_view_in("kept-list", format!("kept-{}", list.at));
    true
}

/// When a conversation was begun, on the clock of the user.
fn when(millis: u64) -> String {
    let utc = chrono::DateTime::from_timestamp_millis(millis as i64).unwrap_or_default();
    utc.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()
}

fn kept_conversations(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(kept) = &s.agent.kept_list else { return };
    let filter = TextInput::new(&kept.filter)
        .label("Filter the conversations")
        .placeholder("Filter by words of the first question")
        .leading_icon(k.glyph.search)
        .on_edit(|s: &mut State| &mut s.agent.kept_list.get_or_insert_default().filter)
        .on_change(|s: &mut State, _| {
            if let Some(list) = &mut s.agent.kept_list {
                list.at = 0;
            }
        })
        .on_key_preview(kept_keys)
        .build(k)
        .key("kept-filter")
        .w_full()
        .autofocus();
    let listed = kept.listed();
    let rows = listed.iter().take(100).enumerate().map(|(i, saved)| {
        let question = visible(&saved.first_question.split_whitespace().collect::<Vec<_>>().join(" "));
        let count = saved.questions;
        let about = format!("{}, {count} question{}", when(saved.begun), if count == 1 { "" } else { "s" });
        let mut out = col()
            .key(format!("kept-{i}"))
            .w_full()
            .px(10.0)
            .py(5.0)
            .gap(1.0)
            .radius(k.radius.md)
            .role("option")
            .a11y_selected(i == kept.at)
            .label(format!("{question}. {about}"))
            .on_press(move |s: &mut State, tx: &mut Tx| s.open_kept(i, tx))
            .hover_fill(k.c.hover)
            .child(text(question).font(k.ty.ui_medium).color(k.c.text_base).w_full().truncate())
            .child(text(about).font(k.ty.small).color(k.c.text_muted));
        if i == kept.at {
            out = out.fill(k.selection());
        }
        out
    });
    let mut list = col()
        .key("kept-list")
        .role("listbox")
        .label("Earlier conversations")
        .w_full()
        .h(320.0)
        .mt(8.0)
        .gap(1.0)
        .scroll(ScrollSpec::default())
        .children(rows);
    if listed.is_empty() {
        let why = match &kept.all {
            None => "Reading them",
            Some(all) if all.is_empty() => "No conversation is kept for this project.",
            Some(_) => "Nothing fits these words.",
        };
        list = list.child(text(why).font(k.ty.ui).color(k.c.text_muted).px(10.0));
    }
    Dialog::new("kept", "Earlier conversations")
        .open(true)
        .width(560.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.agent.kept_list = None)
        .child(filter)
        .child(list)
        .build(k, layer);
}

/// Something that floats above the page and takes the keys for itself while it is open.
struct Floating {
    open: fn(&State) -> bool,
    draw: fn(&State, &Kit, &mut Vec<El>),
}

/// Everything that is modal, the last one on top. What is above the page is drawn from here only,
/// so what the keys are told about is what is seen. [`super::view`] checks that in debug builds.
const FLOATING: [Floating; 20] = [
    Floating { open: more_open, draw: |s, k, layer| super::detail::more_menu(s).build_overlay(k, layer) },
    Floating { open: super::export::menu_open, draw: |s, k, layer| super::export::menu(s).build_overlay(k, layer) },
    Floating { open: |s| s.export.again.is_some(), draw: super::export::again },
    Floating { open: |s| s.findings.reason.is_some(), draw: reason },
    Floating { open: |s| s.explore.flow_reason.is_some(), draw: super::explore::flow_reason },
    Floating { open: |s| s.link.is_some(), draw: link },
    Floating { open: |s| s.keys_shown, draw: keys },
    Floating { open: |s| s.palette.open.is_some(), draw: palette },
    Floating { open: |s| s.compare, draw: super::compare::view },
    Floating { open: |s| s.patching.is_some(), draw: super::compare::confirm },
    Floating { open: |s| s.workflows.ask.is_some(), draw: super::workflows::ask },
    Floating { open: |s| s.workflows.ask_review.is_some(), draw: super::review::ask },
    Floating { open: super::review::confirming, draw: super::review::confirm },
    Floating { open: super::fuzz::asking, draw: super::fuzz::confirm },
    Floating { open: super::comparison::picking, draw: super::comparison::picker },
    Floating { open: |s| s.closing.is_some(), draw: super::projects::close_question },
    Floating { open: |s| s.agent.closing.is_some(), draw: close_conversation },
    Floating { open: |s| s.agent.kept_list.is_some(), draw: kept_conversations },
    Floating { open: |s| s.preferences.is_some(), draw: super::settings::view },
    // Settings opens it, so it is above them.
    Floating { open: |s| s.themes.picker.is_some(), draw: super::themes::view },
];

/// The menu of further actions belongs to a finding that is on screen.
fn more_open(s: &State) -> bool {
    s.findings.more && s.section == Section::Findings && s.ready()
}

impl State {
    /// Whether a dialog or a menu of the page is open. No key acts on what is behind it.
    pub fn dialog_open(&self) -> bool {
        FLOATING.iter().any(|f| (f.open)(self))
    }

    /// [`State::dialog_open`], or a menu of the menu bar that the window draws.
    pub fn modal(&self) -> bool {
        self.dialog_open() || self.menubar.is_open()
    }
}

/// A soft blur over the window behind a dialog. A menu blurs only what is behind itself.
fn blur(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let (width, height) = s.window.get();
    let backdrop = el().key("backdrop").absolute(0.0, 0.0).size(width, height).backdrop_blur(5.0);
    layer.push(backdrop.token_motion(k.motion.overlay).a11y_hidden());
}

pub fn view(s: &State, k: &Kit, layer: &mut Vec<El>) {
    // The first two of the floating things are menus.
    if s.effects.get() && FLOATING[2..].iter().any(|f| (f.open)(s)) {
        blur(s, k, layer);
    }
    for floating in FLOATING.iter().filter(|f| (f.open)(s)) {
        (floating.draw)(s, k, layer);
    }
}
