//! The strip of tabs at the top of Agent, Explore and Files.

use super::explore::button;
use crate::state::{Section, State, command_key};
use crate::state::agent::Mark;
use chennai::agent::markdown::visible;
use rune::{Cx, El, Icon, Key, KeyEvent, Tx, col, icon, row};
use rune_kit::shell::{TabItem, TabOrientation, TabOverflow, TabReorder, TabStrip};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextInput};

const KEY: &str = "tabs";

const fn glyph(name: &'static str, body: &'static str) -> Icon {
    Icon { name, view: 16.0, body }
}

static CONVERSATION: Icon = glyph(
    "chennai-conversation",
    r#"<path d="M2.5 3.5h11v7h-6l-3 2.5v-2.5h-2z" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/>"#,
);
static RESULT: Icon = glyph(
    "chennai-result",
    r#"<path d="M2.5 3.5h11v9h-11zM2.5 6.5h11M6.5 6.5v6" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/>"#,
);
static PINNED: Icon = glyph(
    "chennai-pinned",
    r#"<path d="M6 2.5h4l-.5 4 2 2.5h-7l2-2.5zM8 9v4.5" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" stroke-linecap="round"/>"#,
);
static RUNNING: Icon = glyph("chennai-running", r#"<path d="M5 3.5l8 4.5-8 4.5z" fill="currentColor"/>"#);
static WAITING: Icon = glyph(
    "chennai-waiting",
    r#"<path d="M8 2.5a5.5 5.5 0 1 0 0 11a5.5 5.5 0 1 0 0-11M8 5v3.5h2.5" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
);
static FAILED: Icon = glyph(
    "chennai-failed",
    r#"<path d="M4 4l8 8M12 4l-8 8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>"#,
);
static NEW: Icon = glyph("chennai-new", r#"<path d="M8 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8z" fill="currentColor"/>"#);
static FILE: Icon = glyph(
    "chennai-file",
    r#"<path d="M4 2.5h5l3 3v8h-8zM9 2.5v3h3" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/>"#,
);

/// The mark of a conversation in the place of its icon: a shape of its own for each, and a
/// colour.
fn mark_icon(mark: Option<Mark>, k: &Kit) -> El {
    let (shape, color) = match mark {
        Some(Mark::Running) => (&RUNNING, k.c.text_accent),
        Some(Mark::Waiting) => (&WAITING, k.c.warning.fg),
        Some(Mark::Failed) => (&FAILED, k.c.danger.fg),
        Some(Mark::New) => (&NEW, k.c.text_accent),
        None => (&CONVERSATION, k.c.icon_muted),
    };
    icon(shape, 16.0).color(color)
}

fn name_keys(s: &mut State, ev: &KeyEvent, _: &mut Tx) -> bool {
    match ev.key {
        Key::Enter => s.finish_rename(),
        Key::Escape => s.agent.renaming = None,
        _ => return false,
    }
    true
}

fn conversations(s: &State, k: &Kit) -> Vec<TabItem<'static, State>> {
    let Some(app) = s.app() else { return Vec::new() };
    let tabs = &s.agent.tabs;
    let items = (0..tabs.list.len()).map(|at| {
        let mark = s.agent.mark(app, at);
        let title = s.agent.title(app, at);
        // The mark is said in words to those who do not see it.
        let mut item = TabItem::new(tabs.list[at].id.to_string(), title).avatar(mark_icon(mark, k));
        item = match mark {
            Some(mark) => item.description(mark.word()).help_detail(format!("{}. F2 renames", mark.word())),
            None => item.help_detail("F2 renames"),
        };
        if let Some(name) = s.agent.renaming.as_ref().filter(|_| at == tabs.at) {
            let field = TextInput::new(name)
                .label("Name of the conversation")
                .on_edit(|s: &mut State| s.agent.renaming.get_or_insert_default())
                .on_key_preview(name_keys)
                .build(k)
                .key("tab-name")
                .w_full();
            item = item.editor(field);
        }
        item
    });
    items.collect()
}

fn results(s: &State) -> Vec<TabItem<'static, State>> {
    let explore = &s.explore;
    let items = explore.tabs.list.iter().enumerate().map(|(at, tab)| {
        let (result, restored, line, pinned) = match at == explore.tabs.at {
            true => (explore.shown_result(), &explore.restored, &explore.line, explore.pinned),
            false => (tab.kept.results.get(tab.kept.at), &tab.kept.restored, &tab.kept.line, tab.kept.pinned),
        };
        let asked = result.map(|r| r.asked.as_str()).or(restored.as_ref().map(|r| r.asked.as_str())).or(Some(line.text.as_str()).filter(|t| !t.trim().is_empty()));
        let mut title = visible(asked.unwrap_or("New query"));
        if pinned {
            title = format!("Pinned: {title}");
        }
        TabItem::new(tab.id.to_string(), title).icon(if pinned { &PINNED } else { &RESULT })
    });
    items.collect()
}

fn files(s: &State) -> Vec<TabItem<'static, State>> {
    let files = &s.files;
    let items = files.tabs.list.iter().enumerate().map(|(at, tab)| {
        let file = if at == files.tabs.at { &files.file } else { &tab.kept.file };
        let path = file.as_deref().map(visible);
        let name = path.as_deref().map(|p| p.rsplit('/').next().unwrap_or(p).to_string());
        let item = TabItem::new(tab.id.to_string(), name.unwrap_or_else(|| "No file".into())).icon(&FILE);
        match path {
            Some(path) => item.help(path),
            None => item,
        }
    });
    items.collect()
}

/// What can be done with the tab of results on screen.
fn result_actions(s: &State, k: &Kit) -> [El; 2] {
    let pin = if s.explore.pinned { "Unpin  p" } else { "Pin  p" };
    [
        button(pin, |s, _| s.pin_result()).help("A pinned tab keeps its result: the next one comes in another tab").build(k).key("pin"),
        button("Open in a new tab  o", State::result_in_new_tab).help("Open this result in a tab of its own").build(k).key("result-in-tab"),
    ]
}

/// The strip of the section on screen, with the button for a new tab.
pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    let (items, id, drag, label) = match s.section {
        Section::Explore => (results(s), s.explore.tabs.current(), &s.explore.tabs.drag, "Results"),
        Section::Files => (files(s), s.files.tabs.current(), &s.files.tabs.drag, "Files"),
        _ => (conversations(s, k), s.agent.tabs.current(), &s.agent.tabs.drag, "Conversations"),
    };
    let active = id.to_string();
    let strip_key = format!("{KEY}-{}", label.to_lowercase());
    let width = cx.layout_size(&strip_key).map(|size| size[0]);
    let mut strip = TabStrip::new(strip_key, TabOrientation::Horizontal)
        .label(label)
        .tabs(items)
        .active(Some(&active))
        .overflow(TabOverflow::ShrinkThenScroll { min_width: 180.0, max_width: 240.0, pinned_width: 36.0, fade_width: 24.0 })
        // The page behind the strip, so that the close button and the scroll buttons stand on it.
        .fill(k.c.bg_base)
        .drag_state(drag, |s: &mut State| s.tab_drag())
        .on_select(|s: &mut State, id: &str, tx: &mut Tx| {
            if let Some(at) = s.tab_index(id) {
                s.select_tab(at, tx);
            }
        })
        .on_close(|s: &mut State, id: &str, tx: &mut Tx| {
            if let Some(at) = s.tab_index(id) {
                s.close_tab(at, tx);
            }
        })
        .on_reorder(|s: &mut State, moved: TabReorder, _: &mut Tx| s.reorder_tab(&moved.id, moved.to))
        .trailing_action(
            Button::new("+")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .help(format!("New tab  {}", command_key("T")))
                .on_press(|s: &mut State, tx: &mut Tx| s.new_tab(tx))
                .build(k)
                .key("new-tab")
                .label("New tab"),
        );
    if s.section == Section::Agent {
        strip = strip.on_double_click(|s: &mut State, id: &str, tx: &mut Tx| {
            if let Some(at) = s.tab_index(id) {
                s.rename_conversation(at, tx);
            }
        });
    }
    if let Some(width) = width {
        strip = strip.viewport_width(Some(width));
    }
    let conversations = s.section == Section::Agent;
    let mut out = row().key("tab-row").w_full().h(28.0).gap(6.0).child(col().grow(1.0).min_w(0.0).child(strip.build(k)));
    if s.section == Section::Explore && !s.explore.results.is_empty() {
        out = out.child(row().h(28.0).gap(6.0).items_center().children(result_actions(s, k)));
    }
    if conversations {
        let earlier = button("Earlier  h", State::list_conversations).help("Open a conversation that is kept").build(k).key("earlier-conversations");
        out = out.child(row().h(28.0).items_center().child(earlier));
    }
    out
}
