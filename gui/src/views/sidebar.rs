//! The open projects, and the sections of the one on screen with what there is in each.

use super::projects;
use crate::state::scrolls::Watched;
use crate::state::{Section, State, command_key};
use chennai::findings::Progress;
use chennai::hub::Status;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use rune_kit::shell::{Sidebar, SidebarRow, SidebarSection};

fn count(s: &State, section: Section) -> Option<String> {
    let app = s.app()?;
    match section {
        // Without a result a count of none would say that nothing was found.
        Section::Findings => {
            let more = app.findings.looking.is_some();
            let done = matches!(app.findings.progress, Progress::Done) && !(more && app.findings.open_count() == 0);
            done.then(|| app.findings.open_count().to_string())
        }
        Section::Components => app.bom_store.as_ref().filter(|b| b.loaded).map(|b| b.total_components.to_string()),
        Section::Agent => app.any_running().then(|| "working".to_string()),
        Section::Workflows => {
            let running = s.workflows_here().filter(|w| matches!(w.status, Status::Running | Status::Stopping)).count();
            (running > 0).then(|| format!("{running} running"))
        }
        _ => None,
    }
}

fn item(s: &State, k: &Kit, section: Section) -> El {
    let mut row = SidebarRow::new(section.title())
        .height(28.0)
        .selected(s.section == section)
        .on_select(move |s: &mut State, tx: &mut Tx| s.visit(section, tx));
    if let Some(detail) = count(s, section) {
        row = row.detail(detail);
    }
    row.build(k).key(format!("nav-{}", section.title().to_lowercase()))
}

/// The start of a name in `most` characters.
fn head(name: &str, most: usize) -> String {
    match name.char_indices().nth(most) {
        Some(_) => format!("{}\u{2026}", name.chars().take(most - 1).collect::<String>()),
        None => name.to_string(),
    }
}

/// Back and forward, the palette, the theme and the settings.
fn footer(s: &State, k: &Kit, short: bool) -> El {
    let small = |label: String| Button::new(label).variant(ButtonVariant::Ghost).control_size(ControlSize::Small);
    let travel = |label: &str, key: &str, forward: bool| {
        small(label.to_string())
            .disabled(!s.can_go(forward))
            .help(command_key(key))
            .on_press(move |s: &mut State, tx: &mut Tx| s.travel(forward, tx))
            .build(k)
            .key(label.to_lowercase())
    };
    col()
        .w_full()
        .gap(4.0)
        .children(s.ready().then(|| row().key("travel").gap(2.0).child(travel("Back", "[", false)).child(travel("Forward", "]", true))))
        .child(
            row()
                .key("search-row")
                .gap(2.0)
                .child(
                    small(format!("Search  {}", command_key("K")))
                        .on_press(|s: &mut State, _: &mut Tx| s.open_palette())
                        .build(k)
                        .key("search"),
                )
                .child(
                    small("Settings".to_string())
                        .help(command_key(","))
                        .on_press(|s: &mut State, _: &mut Tx| s.show_preferences())
                        .build(k)
                        .key("open-settings"),
                ),
        )
        .child(
            row().key("theme-button").child(
                small(format!("Theme: {}", head(&s.theme_name(), 20)))
                    .help(s.theme_name())
                    .on_press(|s: &mut State, tx: &mut Tx| s.open_theme_picker(tx))
                    .build(k)
                    .key("theme"),
            ),
        )
        .children((!short).then(|| text("? shows the keys").key("keys-hint").font(k.ty.small).color(k.c.text_faint).px(8.0)))
}

/// What the sidebar has beside the rows of the projects when there is room: the space above it,
/// the heading and the button of the projects, the two groups of sections and the footer.
const FIXED: f32 = 502.0;
/// The same when there is none: the sections are one group without headings.
const SHORT_FIXED: f32 = 434.0;

/// The height that is left for the rows of the projects, when they do not all fit with two lines
/// each. The sections are never given up for them.
pub fn short_list(s: &State) -> Option<f32> {
    let height = s.window.get().1;
    let sections = if s.ready() { 0.0 } else { 260.0 };
    let full = s.hub.sessions().len() as f32 * (projects::ROW + 2.0);
    (height > 0.0 && full > height - FIXED + sections).then(|| (height - SHORT_FIXED + sections).max(2.0 * projects::SHORT_ROW))
}

pub fn view(s: &State, k: &Kit) -> El {
    let rows = |sections: &[Section]| sections.iter().map(|section| item(s, k, *section)).collect::<Vec<_>>();
    let short = short_list(s);
    let mut open = projects::rows(s, k, short.is_some());
    if let Some(height) = short {
        let list = col().key("project-list").w_full().gap(2.0).max_h(height).scroll(ScrollSpec::default()).faded(&s.scrolls).children(open);
        open = vec![list];
    }
    let button = Button::new(format!("Open another  {}", command_key("O")))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(|_: &mut State, tx: &mut Tx| super::start::choose_folder(tx))
        .build(k)
        .key("open-project");
    open.push(row().key("open-another").child(button));
    let mut sidebar = Sidebar::new().label("Projects and sections").section(SidebarSection::new("Projects").rows(open));
    if s.ready() {
        sidebar = match short {
            Some(_) => sidebar.child(col().key("sections").w_full().pt(8.0).gap(2.0).children(rows(&Section::ALL))),
            None => sidebar
                .section(SidebarSection::new("Look").rows(rows(&Section::ALL[..5])))
                .section(SidebarSection::new("Work").rows(rows(&Section::ALL[5..]))),
        };
    }
    sidebar.footer(footer(s, k, short.is_some())).build(k)
}
