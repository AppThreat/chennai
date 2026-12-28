//! The folders of the workspace, the documents that the editor holds, and which belongs where.

use super::project::Project;
use super::wire::path_of;
use super::Server;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;

/// The most folders of a workspace, documents that are kept and bytes of their text.
const MAX_ROOTS: usize = 16;
const MAX_DOCUMENTS: usize = 500;
/// The most documents that are known to be open, with their text or without it.
const MAX_OPEN: usize = 100_000;
const MAX_TEXT: usize = 64 * 1024 * 1024;
/// A larger file is not read for its findings, on the disk or from the editor.
const MAX_DOCUMENT: usize = 4 * 1024 * 1024;

pub(super) struct Document {
    /// The file, with its links followed.
    path: Option<PathBuf>,
    /// `None` where it is not kept, as it is too large or too many are open.
    pub(super) text: Option<String>,
    pub(super) version: i64,
}

impl<W: Write> Server<W> {
    pub(super) fn keep(&mut self, uri: String, text: Option<&str>, version: Option<i64>) {
        if !self.documents.contains_key(&uri) {
            if self.documents.len() >= MAX_OPEN {
                return;
            }
            // Its diagnostics are sent again, also when they are as before or none any more.
            if let Some(sent) = self.published.get_mut(&uri) {
                *sent = serde_json::Value::Null;
            }
        }
        let others = self.documents.iter().filter(|(u, _)| **u != uri).filter_map(|(_, d)| d.text.as_ref());
        let (count, size) = others.fold((0, 0), |(count, size), text| (count + 1, size + text.len()));
        let fits = |t: &&str| t.len() <= MAX_DOCUMENT && size + t.len() <= MAX_TEXT && count < MAX_DOCUMENTS;
        let text = text.filter(fits).map(str::to_string);
        let path = path_of(&uri).map(|p| crate::shared::places::resolved(&p));
        self.documents.insert(uri, Document { path, text, version: version.unwrap_or(0) });
        self.stale = true;
    }

    pub(super) fn open(&mut self, uri: &str) {
        let Some(project) = path_of(uri).and_then(|path| Project::new(uri, &path)) else { return };
        if self.projects.len() < MAX_ROOTS && !self.projects.iter().any(|p| p.root == project.root) {
            self.projects.push(project);
        }
    }

    /// The folder and the part below it that a URI names. Of folders in one another the inner one.
    pub(super) fn locate(&self, uri: &str) -> Option<(usize, String)> {
        let path = path_of(uri)?;
        let found = self.projects.iter().enumerate();
        let found = found.filter_map(|(at, p)| Some((at, p.relative(&path)?)));
        found.min_by_key(|(_, relative)| relative.len())
    }

    /// The documents of one folder by the part below it.
    pub(super) fn open_in(&self, at: usize) -> HashMap<String, (&str, &Document)> {
        let documents = self.documents.iter();
        let here = documents.filter_map(|(uri, document)| {
            let path = document.path.as_deref()?;
            let found = self.projects.iter().enumerate();
            let found = found.filter_map(|(of, p)| Some((of, p.relative_resolved(path)?)));
            let (of, relative) = found.min_by_key(|(_, relative)| relative.len())?;
            (of == at).then_some((relative, (uri.as_str(), document)))
        });
        here.collect()
    }
}

/// The text of the documents below the folder `at`, by the part below it. A document whose text is
/// not kept is as good as empty, since its lines are not those of the disk.
pub(super) fn overlay<'a>(documents: &'a HashMap<String, Document>, projects: &[Project], at: usize) -> HashMap<String, &'a str> {
    let here = documents.values().filter_map(|document| {
        let relative = projects[at].relative_resolved(document.path.as_deref()?)?;
        Some((relative, document.text.as_deref().unwrap_or_default()))
    });
    here.collect()
}
