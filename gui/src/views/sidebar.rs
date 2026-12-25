//! The open projects, and the sections of the one on screen with what there is in each.

use super::projects;
use crate::state::{Section, State, command_key};
use chennai::findings::Progress;
use chennai::hub::Status;
use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use rune_kit::shell::{Sidebar, SidebarRow, SidebarSection};

fn count(s: &State, section: Section) -> Option<String> {
    let app = s.app()?;
    match section {
        // Without a result a count of none would say that nothing was found.
        Section::Findings => matches!(app.findings.progress, Progress::Done).then(|| app.findings.open_count().to_string()),
        Section::Components => app.bom_store.as_ref().filter(|b| b.loaded).map(|b| b.total_components.to_string()),
        Section::Agent => app.agent_active.then(|| "working".to_string()),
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
        .on_select(move |s: &mut State, _| s.go(section));
    if let Some(detail) = count(s, section) {
        row = row.detail(detail);
    }
    row.build(k).key(format!("nav-{}", section.title().to_lowercase()))
}

/// Back and forward, the palette and the theme.
fn footer(s: &State, k: &Kit) -> El {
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
                .key("search-and-theme")
                .gap(2.0)
                .child(
                    small(format!("Search  {}", command_key("K")))
                        .on_press(|s: &mut State, _: &mut Tx| s.open_palette())
                        .build(k)
                        .key("search"),
                )
                .child(
                    small(format!("Theme: {}", s.settings.theme.words()))
                        .on_press(|s: &mut State, tx: &mut Tx| s.next_theme(tx))
                        .build(k)
                        .key("theme"),
                ),
        )
        .child(text("? shows the keys").key("keys-hint").font(k.ty.small).color(k.c.text_faint).px(8.0))
}

pub fn view(s: &State, k: &Kit) -> El {
    let rows = |sections: &[Section]| sections.iter().map(|section| item(s, k, *section)).collect::<Vec<_>>();
    let mut open = projects::rows(s, k);
    let button = Button::new(format!("Open another  {}", command_key("O")))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(|_: &mut State, tx: &mut Tx| super::start::choose_folder(tx))
        .build(k)
        .key("open-project");
    open.push(row().child(button));
    let mut sidebar = Sidebar::new().label("Projects and sections").section(SidebarSection::new("Projects").rows(open));
    if s.ready() {
        sidebar = sidebar
            .section(SidebarSection::new("Look").rows(rows(&Section::ALL[..5])))
            .section(SidebarSection::new("Work").rows(rows(&Section::ALL[5..])));
    }
    sidebar.footer(footer(s, k)).build(k)
}
