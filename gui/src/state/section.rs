//! The sections of a project and the words for the chords that reach them.

/// The pages that the sidebar lists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Section {
    Overview,
    #[default]
    Findings,
    Files,
    Explore,
    Components,
    Workflows,
    Agent,
}

impl Section {
    pub const ALL: [Section; 7] = [
        Section::Overview,
        Section::Findings,
        Section::Files,
        Section::Explore,
        Section::Components,
        Section::Workflows,
        Section::Agent,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Section::Overview => "Overview",
            Section::Findings => "Findings",
            Section::Files => "Files",
            Section::Explore => "Explore",
            Section::Components => "Components",
            Section::Workflows => "Workflows",
            Section::Agent => "Agent",
        }
    }
}

/// How the chord of the section at `number`, from one, is written.
pub fn section_key(number: usize) -> String {
    match cfg!(target_os = "macos") {
        true => format!("\u{2325}\u{2318}{number}"),
        false => format!("Alt+{number}"),
    }
}

/// How a chord with the command key is written on this system.
pub fn command_key(key: &str) -> String {
    if cfg!(target_os = "macos") { format!("\u{2318}{key}") } else { format!("Ctrl+{key}") }
}
