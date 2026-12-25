//! The sections, with what there is in each.

use crate::state::{Section, State, command_key};
use chennai::findings::Progress;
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
        _ => None,
    }
}

fn item(s: &State, k: &Kit, section: Section) -> El {
    let mut row = SidebarRow::new(section.title())
        .height(30.0)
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
        .child(row().gap(2.0).child(travel("Back", "[", false)).child(travel("Forward", "]", true)))
        .child(row().child(
            small(format!("Search  {}", command_key("K")))
                .on_press(|s: &mut State, _: &mut Tx| s.open_palette())
                .build(k)
                .key("search"),
        ))
        .child(row().child(
            small(format!("Theme: {}", s.settings.theme.words()))
                .on_press(|s: &mut State, tx: &mut Tx| s.next_theme(tx))
                .build(k)
                .key("theme"),
        ))
        .child(text("? shows the keys").font(k.ty.small).color(k.c.text_faint).px(8.0))
}

pub fn view(s: &State, k: &Kit) -> El {
    let name = s.project.as_ref().map_or("chennai", |p| p.name.as_str());
    let name = chennai::agent::markdown::visible(name);
    let rows = |sections: &[Section]| sections.iter().map(|section| item(s, k, *section)).collect::<Vec<_>>();
    Sidebar::new()
        .label("Sections")
        .section(SidebarSection::new(name).rows(rows(&Section::ALL[..5])))
        .section(SidebarSection::new("Assistant").rows(rows(&Section::ALL[5..])))
        .footer(footer(s, k))
        .build(k)
}
