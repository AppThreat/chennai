//! The sections, with what there is in each.

use crate::state::{Section, State};
use rune::El;
use rune_kit::Kit;
use rune_kit::shell::{Sidebar, SidebarRow, SidebarSection};

fn count(s: &State, section: Section) -> Option<String> {
    let app = s.app()?;
    match section {
        Section::Findings => Some(app.findings.open_count().to_string()),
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

pub fn view(s: &State, k: &Kit) -> El {
    let name = s.project.as_ref().map_or("chennai", |p| p.name.as_str()).to_string();
    let rows = |sections: &[Section]| sections.iter().map(|section| item(s, k, *section)).collect::<Vec<_>>();
    Sidebar::new()
        .label("Sections")
        .section(SidebarSection::new(name).rows(rows(&Section::ALL[..5])))
        .section(SidebarSection::new("Assistant").rows(rows(&Section::ALL[5..])))
        .build(k)
}
