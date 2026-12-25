//! The state of the Files section.

use super::SectionState;

/// The tree of the project and the file that is open.
#[derive(Default)]
pub struct FilesState {
    /// The file, relative to the project, and the line that another section asked for.
    pub wanted: Option<(String, Option<u32>)>,
}

impl FilesState {
    /// Show `file` at `line`, for an answer of the agent or a row of a table. The section is
    /// switched to afterwards, which calls [`SectionState::shown`].
    pub fn show(&mut self, file: &str, line: Option<u32>) {
        self.wanted = Some((file.to_string(), line));
    }
}

impl SectionState for FilesState {}
