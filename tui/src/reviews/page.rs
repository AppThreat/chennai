//! A review as a page that both interfaces draw: the diff, file by file, with each remark below its
//! line. A person chooses which remarks are posted, changes their words and adds remarks.

use super::patch::{self, File, Place, Side};
use super::{By, Posted, Remark, Review, name};
use crate::agent::finding::Severity;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// A row of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    /// The name of a file, which opens and closes it.
    File(usize),
    /// The place of a piece of the diff.
    Hunk { file: usize, hunk: usize },
    Code { file: usize, hunk: usize, line: usize },
    /// A remark, by its place in [`Review::remarks`].
    Remark(usize),
}

pub struct Page {
    /// Where the review is kept.
    pub folder: PathBuf,
    review: Review,
    files: Vec<File>,
    open: BTreeSet<usize>,
    rows: Vec<Row>,
    /// The chosen row.
    at: usize,
}

impl Page {
    pub fn new(folder: &Path, review: Review) -> Page {
        let mut files = patch::parse(&review.patch);
        // A review of all of the code has no diff, only files with remarks.
        for remark in &review.remarks {
            if !files.iter().any(|f| f.name == remark.place.file) {
                files.push(File { name: remark.place.file.clone(), ..File::default() });
            }
        }
        let open = (0..files.len()).filter(|&i| review.remarks.iter().any(|r| r.place.file == files[i].name)).collect();
        let mut page = Page { folder: folder.to_path_buf(), review, files, open, rows: Vec::new(), at: 0 };
        page.layout();
        page.next_remark(true);
        page
    }

    /// The review that a run left in `folder`.
    pub fn load(folder: &Path) -> Result<Page, String> {
        Ok(Page::new(folder, Review::load(folder)?))
    }

    pub fn review(&self) -> &Review {
        &self.review
    }

    pub fn files(&self) -> &[File] {
        &self.files
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn at(&self) -> usize {
        self.at
    }

    pub fn is_open(&self, file: usize) -> bool {
        self.open.contains(&file)
    }

    /// How many remarks a file has.
    pub fn remarks_of(&self, file: usize) -> usize {
        self.review.remarks.iter().filter(|r| r.place.file == self.files[file].name).count()
    }

    fn layout(&mut self) {
        let mut rows = Vec::new();
        for (f, file) in self.files.iter().enumerate() {
            rows.push(Row::File(f));
            if !self.open.contains(&f) {
                continue;
            }
            let mut left: Vec<usize> =
                (0..self.review.remarks.len()).filter(|&i| self.review.remarks[i].place.file == file.name).collect();
            let first = rows.len();
            for (h, hunk) in file.hunks.iter().enumerate() {
                rows.push(Row::Hunk { file: f, hunk: h });
                for (l, line) in hunk.lines.iter().enumerate() {
                    rows.push(Row::Code { file: f, hunk: h, line: l });
                    left.retain(|&i| {
                        let place = &self.review.remarks[i].place;
                        let here = line.number(place.side) == Some(place.end_line);
                        if here {
                            rows.push(Row::Remark(i));
                        }
                        !here
                    });
                }
            }
            // One without a line in the diff stands below the name of its file.
            rows.splice(first..first, left.into_iter().map(Row::Remark));
        }
        self.rows = rows;
        self.at = self.at.min(self.rows.len().saturating_sub(1));
    }

    pub fn choose(&mut self, row: usize) {
        self.at = row.min(self.rows.len().saturating_sub(1));
    }

    pub fn step(&mut self, down: bool, times: usize) {
        self.choose(if down { self.at.saturating_add(times) } else { self.at.saturating_sub(times) });
    }

    /// Go to the next remark, or the one before. Returns whether there is one.
    pub fn next_remark(&mut self, down: bool) -> bool {
        let is = |row: &usize| matches!(self.rows[*row], Row::Remark(_));
        let found = match down {
            true => (self.at + 1..self.rows.len()).find(is),
            false => (0..self.at).rev().find(is),
        };
        self.at = found.unwrap_or(self.at);
        found.is_some()
    }

    /// The remark of the chosen row.
    pub fn remark(&self) -> Option<usize> {
        match self.rows.get(self.at)? {
            Row::Remark(at) => Some(*at),
            _ => None,
        }
    }

    pub fn toggle_file(&mut self, file: usize) {
        if !self.open.remove(&file) {
            self.open.insert(file);
        }
        let on = self.rows.get(self.at).copied();
        self.layout();
        // The row that was chosen can be gone with its file.
        let row = |rows: &[Row], wanted: Row| rows.iter().position(|r| *r == wanted);
        self.at = on.and_then(|on| row(&self.rows, on)).or_else(|| row(&self.rows, Row::File(file))).unwrap_or(0);
    }

    /// Choose the remark for posting, or not. One that is posted stays as it is.
    pub fn toggle(&mut self, remark: usize) -> Result<(), String> {
        let Some(found) = self.review.remarks.get_mut(remark) else { return Ok(()) };
        if found.posted {
            return Err("it is posted already".into());
        }
        found.chosen = !found.chosen;
        self.save()
    }

    /// The file of the chosen row.
    pub fn file(&self) -> Option<usize> {
        match *self.rows.get(self.at)? {
            Row::File(file) | Row::Hunk { file, .. } | Row::Code { file, .. } => Some(file),
            Row::Remark(at) => self.files.iter().position(|f| f.name == self.review.remarks[at].place.file),
        }
    }

    /// The place that a new remark at the chosen row is about.
    pub fn place(&self) -> Option<Place> {
        let Row::Code { file, hunk, line } = *self.rows.get(self.at)? else { return None };
        let line = self.files.get(file)?.hunks.get(hunk)?.lines.get(line)?;
        let (side, number) = line.new.map(|n| (Side::New, n)).or_else(|| line.old.map(|n| (Side::Old, n)))?;
        Some(Place { file: self.files[file].name.clone(), side, line: number, end_line: number, columns: None })
    }

    /// Add a remark of the reader at `place`. The first code between backticks in `words` that is in
    /// the line says which columns are meant.
    pub fn add(&mut self, mut place: Place, words: &str) -> Result<(), String> {
        let words = words.trim();
        if words.is_empty() {
            return Err("nothing was written".into());
        }
        let file = self.files.iter().find(|f| f.name == place.file).ok_or("the file is not in the change")?;
        let code = file.text(&place).ok_or("the line is not in the change")?;
        if place.line == place.end_line {
            place.columns = words.split('`').skip(1).step_by(2).find_map(|quote| patch::columns(&code, quote));
        }
        self.review.remarks.push(Remark::new(place.clone(), code, Severity::Medium, words.into(), By::You));
        self.renamed(&place, words);
        self.save()
    }

    /// Keep the remarks in the order of their places, name them and go to the one at `place`.
    fn renamed(&mut self, place: &Place, words: &str) {
        self.review.remarks.sort_by(|a, b| (&a.place.file, a.place.line).cmp(&(&b.place.file, b.place.line)));
        name(&mut self.review.remarks, &self.files);
        self.layout();
        let is = |r: &Row| matches!(r, Row::Remark(i) if self.review.remarks[*i].place == *place && self.review.remarks[*i].words == words);
        self.at = self.rows.iter().position(is).unwrap_or(self.at);
    }

    /// Give a remark the words of the reader. Empty words take away one that the reader wrote.
    pub fn reword(&mut self, remark: usize, words: &str) -> Result<(), String> {
        let Some(found) = self.review.remarks.get_mut(remark) else { return Ok(()) };
        if found.posted {
            return Err("it is posted already".into());
        }
        match (words.trim(), found.by) {
            ("", By::You) => {
                self.review.remarks.remove(remark);
                self.layout();
            }
            ("", _) => return Err("a remark needs words; leave it out with Space".into()),
            (words, _) if words != found.words => (found.words, found.own_words) = (words.into(), true),
            _ => {}
        }
        self.save()
    }

    pub fn was_posted(&mut self, posted: &Posted) {
        self.review.was_posted(posted);
        // What is on GitHub is there, whether or not it can be noted here.
        let _ = self.save();
    }

    fn save(&self) -> Result<(), String> {
        self.review.save(&self.folder).map(drop)
    }

    /// The text of a line as it is drawn, with the columns that a remark marks in it.
    pub fn drawn(&self, file: usize, hunk: usize, line: usize) -> (String, Vec<(usize, usize)>) {
        let (file, found) = (&self.files[file], &self.files[file].hunks[hunk].lines[line]);
        let marks = self.review.remarks.iter().flat_map(|r| std::iter::once(&r.place).chain(&r.also));
        let marks = marks.filter(|p| p.file == file.name && found.number(p.side) == Some(p.line));
        let marks = marks.filter_map(|p| super::show::expanded(&found.text, Some(p.columns?)).1).collect();
        (super::show::expanded(&found.text, None).0, marks)
    }

    /// The lines of a remark whose place the diff does not have, with the columns that it marks, as
    /// they are drawn. Those of any other remark are in the diff above it.
    pub fn code(&self, remark: usize) -> Vec<(String, Option<(usize, usize)>)> {
        let Some(remark) = self.review.remarks.get(remark) else { return Vec::new() };
        let place = &remark.place;
        let shown = |f: &&File| f.name == place.file && f.line(place.side, place.end_line).is_some();
        if self.files.iter().any(|f| shown(&f)) {
            return Vec::new();
        }
        let lines: Vec<&str> = remark.code.lines().collect();
        let columns = place.columns.filter(|_| lines.len() == 1);
        lines.iter().map(|line| super::show::expanded(line, columns)).collect()
    }
}
