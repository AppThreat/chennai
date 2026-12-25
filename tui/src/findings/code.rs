//! The places of a finding and the code of the files they are in.

use super::{Code, Findings, Place};
use crate::agent::finding::{Finding, Location};
use crate::agent::shell::confine_path;
use crate::app::{App, ListState};
use crate::views::one_line;
use std::io::Read;
use std::path::Path;

/// Larger files are not shown.
pub(super) const MAX_FILE: u64 = 2 * 1024 * 1024;
/// The most characters of a line of code.
pub(super) const MAX_LINE: usize = 400;

impl Findings {
    /// Where the path of the chosen finding goes, and where else input comes from.
    pub fn places_of_selected(&self) -> Vec<Place> {
        self.selected().map(places).unwrap_or_default()
    }

    /// The chosen place of the path.
    pub fn place(&self) -> Option<Place> {
        self.places_of_selected().into_iter().nth(self.places.selected)
    }

    /// Start at the dangerous call when another finding was chosen.
    pub(super) fn follow(&mut self) {
        let chosen = self.visible.get(self.list.selected).copied();
        if self.chosen != chosen {
            let places = self.places_of_selected();
            let end = places.iter().position(|p| p.role == "sink").unwrap_or(0);
            self.places = ListState { selected: end, visible: self.places.visible, ..Default::default() };
            self.chosen = chosen;
            self.code_offset = 0;
            self.code_column = 0;
        }
    }

    /// Bring the path and the code in line with what is chosen, which reads the file of the chosen
    /// step. Call it after every change of the selection, so that drawing reads nothing.
    pub fn sync(&mut self) {
        self.follow();
        let Some(place) = self.place() else { return };
        if !self.code_elsewhere && self.code.as_ref().is_none_or(|c| c.file != place.file) {
            let lines = match &self.root {
                Some(root) => read_code(root, &place.file),
                None => Err("The folder with the source code is not known. Give it with --source.".into()),
            };
            self.code = Some(Code { file: place.file, lines });
        }
    }
}

impl App {
    /// See [`Findings::sync`].
    pub fn sync_findings(&mut self) {
        self.findings.sync();
    }
}

/// Whether the finding goes from one place to another. Others are about a single call, or a record
/// of the analyzer.
pub fn has_path(finding: &Finding) -> bool {
    let steps = finding.proof.witness.as_ref().map_or(0, |w| w.steps.len());
    let ends = (&finding.source.file, finding.source.line) != (&finding.sink.file, finding.sink.line);
    steps > 1 || ends
}

fn places(finding: &Finding) -> Vec<Place> {
    let at = |role, l: &Location| Place {
        role,
        file: l.file.clone(),
        line: l.line,
        method: String::new(),
        code: l.tag.clone().unwrap_or_default(),
    };
    let steps = finding.proof.witness.as_ref().map(|w| w.steps.as_slice()).unwrap_or_default();
    let mut places: Vec<Place> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| Place {
            role: match i {
                i if i + 1 == steps.len() => "sink",
                0 => "source",
                _ => "step",
            },
            file: s.file.clone(),
            line: s.line,
            method: s.method.clone(),
            code: s.code.clone(),
        })
        .collect();
    if !has_path(finding) {
        // The whole weakness is at one place.
        let code = finding.proof.witness.as_ref().and_then(|w| w.steps.last()).map(|s| s.code.clone());
        places = vec![Place { code: code.unwrap_or_default(), ..at("place", &finding.sink) }];
    } else if places.is_empty() {
        places = vec![at("source", &finding.source), at("sink", &finding.sink)];
    }
    places.extend(finding.other_sources.iter().map(|s| at("also from", s)));
    places
}

/// The lines of a file inside `root`, without control characters, or why it is not shown. Large
/// files and files outside of `root` are not read.
pub fn read_code(root: &Path, file: &str) -> Result<Vec<String>, String> {
    if file.is_empty() {
        return Err("The analyzer names no file for this step.".into());
    }
    if !root.join(file).exists() {
        return Err("The file is not in the project folder.".into());
    }
    let path = confine_path(root, file)
        .map_err(|_| "The file is outside the project folder, so it is not read.".to_string())?;
    let cannot = |e: std::io::Error| format!("The file could not be read: {e}.");
    let metadata = path.metadata().map_err(cannot)?;
    if !metadata.is_file() {
        return Err("This is not a file.".into());
    }
    if metadata.len() > MAX_FILE {
        return Err(format!("The file is larger than {} MiB, so it is not shown.", MAX_FILE / 1024 / 1024));
    }
    let mut bytes = Vec::new();
    // The file may grow after its size was asked for.
    std::fs::File::open(&path).and_then(|f| f.take(MAX_FILE).read_to_end(&mut bytes)).map_err(cannot)?;
    Ok(String::from_utf8_lossy(&bytes).split('\n').map(code_line).collect())
}

fn code_line(line: &str) -> String {
    let cut = line.trim_end_matches('\r').char_indices().nth(MAX_LINE).map_or(line.len(), |(at, _)| at);
    one_line(&line[..cut].trim_end_matches('\r').replace('\t', "    "))
}

