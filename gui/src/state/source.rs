//! A source file as the code view shows it: read inside the project, its control characters
//! made visible and coloured as a whole. Loading is for a job, not for the UI thread.

use super::{Jobs, State};
use crate::views::code::columns;
use crate::views::look::SIZES;
use chennai::findings::read_code;
use rune::Tx;
use rune_kit::syntax::{Highlighter, Paint};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The most bytes that are coloured at once. A block comment that crosses a piece loses its
/// colour after it.
const PIECE: usize = 120 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub text: String,
    /// The coloured ranges of `text`, in order.
    pub paints: Vec<(Range<usize>, Paint)>,
    /// The columns of white space that it begins with; an empty line has those of the lines
    /// around it.
    pub indent: u16,
}

#[derive(Debug, Clone)]
pub struct Doc {
    /// Relative to the project.
    pub file: String,
    /// Or why the file is not shown.
    pub lines: Result<Vec<Line>, String>,
    /// The columns of the longest line.
    pub widest: usize,
    /// The columns of one level of indentation.
    pub unit: usize,
}

/// The columns that a tab goes to the next multiple of, as the text is drawn.
pub const TAB: usize = 4;

/// The lines around a step that its indentation is taken from.
const NEAR: usize = 8;

impl Doc {
    /// The white space that all lines near `line` begin with, in bytes.
    pub fn indentation_around(&self, line: Option<u32>) -> usize {
        let (Ok(lines), Some(line)) = (&self.lines, line) else { return 0 };
        let at = (line as usize).saturating_sub(1).min(lines.len());
        let near = &lines[at.saturating_sub(NEAR)..(at + NEAR).min(lines.len())];
        let written = near.iter().filter(|l| !l.text.trim().is_empty());
        written.map(|l| l.text.len() - l.text.trim_start_matches([' ', '\t']).len()).min().unwrap_or(0)
    }
}

impl Line {
    /// The line without the white space that it begins with, up to `most` bytes of it, and the
    /// colours of what is left.
    pub fn shifted(&self, most: usize) -> (&str, Vec<(Range<usize>, Paint)>) {
        let cut = (self.text.len() - self.text.trim_start_matches([' ', '\t']).len()).min(most);
        let paints = self.paints.iter().filter(|(range, _)| range.end > cut);
        let paints = paints.map(|(range, paint)| (range.start.saturating_sub(cut)..range.end - cut, *paint));
        (&self.text[cut..], paints.collect())
    }
}

/// Read and colour `file` of the project in `root`.
pub fn load(root: Option<&Path>, file: &str) -> Doc {
    let lines = match root {
        Some(root) => read_code(root, file),
        None => Err("The folder with the source code is not known. Give it with --source.".into()),
    };
    let widest = lines.as_ref().map_or(0, |l| l.iter().map(|l| columns(l)).max().unwrap_or(0));
    let mut lines = lines.map(|lines| colour(file, lines));
    let unit = lines.as_mut().map_or(TAB, |lines| indent(lines));
    Doc { file: file.to_string(), lines, widest, unit }
}

/// Note how far each line is indented, and return the columns of one level.
fn indent(lines: &mut [Line]) -> usize {
    let mut unit = usize::MAX;
    let (mut before, mut empty) = (0, 0);
    for at in 0..lines.len() {
        let text = &lines[at].text;
        let written = text.trim_start_matches([' ', '\t']);
        if written.is_empty() {
            empty += 1;
            continue;
        }
        let indent = columns(&text[..text.len() - written.len()]).min(usize::from(u16::MAX));
        // The `*` of a block comment is not a level.
        if indent > 1 && !written.starts_with('*') {
            unit = unit.min(indent);
        }
        for blank in &mut lines[at - empty..at] {
            blank.indent = indent.min(before) as u16;
        }
        lines[at].indent = indent as u16;
        (before, empty) = (indent, 0);
    }
    if unit == usize::MAX { TAB } else { unit.clamp(2, 8) }
}

pub(crate) fn colour(file: &str, lines: Vec<String>) -> Vec<Line> {
    let language = Path::new(file).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    let highlighter = Highlighter::builtin();
    let mut out: Vec<Line> = lines.into_iter().map(|text| Line { text, paints: Vec::new(), indent: 0 }).collect();
    let mut first = 0;
    while first < out.len() {
        let (mut end, mut piece) = (first, String::new());
        while end < out.len() && (end == first || piece.len() + out[end].text.len() < PIECE) {
            piece.push_str(&out[end].text);
            piece.push('\n');
            end += 1;
        }
        let mut paints = highlighter.highlight(language.as_deref(), &piece).to_vec();
        paints.sort_by_key(|(range, _)| range.start);
        let (mut at, mut start) = (first, 0);
        for (range, paint) in paints {
            // A range can cover several lines, such as a block comment.
            while at < end && range.start > start + out[at].text.len() {
                start += out[at].text.len() + 1;
                at += 1;
            }
            let (mut line, mut line_start) = (at, start);
            while line < end && range.end > line_start {
                let length = out[line].text.len();
                let from = range.start.saturating_sub(line_start).min(length);
                let to = (range.end - line_start).min(length);
                let text = &out[line].text;
                if from < to && text.is_char_boundary(from) && text.is_char_boundary(to) {
                    out[line].paints.push((from..to, paint));
                }
                line_start += length + 1;
                line += 1;
            }
        }
        first = end;
    }
    out
}

impl State {
    /// Make the text of code a step larger or smaller, or of the usual size.
    pub fn size_code(&mut self, step: i8, tx: &mut Tx) {
        let size = match self.settings.code_size > 0.0 {
            true => self.settings.code_size,
            false => SIZES.1,
        };
        self.settings.code_size = if step == 0 { 0.0 } else { (size + f32::from(step)).clamp(SIZES.0, SIZES.2) };
        self.save_settings();
        let said = if step == 0 { SIZES.1 } else { self.settings.code_size };
        self.toast(format!("Code text: {said} points"), tx);
        self.say_unsaved(tx);
    }

    pub fn toggle_wrap(&mut self, tx: &mut Tx) {
        self.settings.wrap = !self.settings.wrap;
        self.save_settings();
        self.toast(if self.settings.wrap { "Long lines are wrapped" } else { "Long lines scroll sideways" }, tx);
        self.say_unsaved(tx);
    }
}

/// The file of code that is shown beside a list, a tree or a table: read on a thread, and
/// scrolled to a line once it has been laid out. It is its document where one is asked for.
#[derive(Default)]
pub struct CodePane {
    doc: Option<Arc<Doc>>,
    /// The file that is being read.
    reading: Option<String>,
    /// When to scroll.
    recenter: Option<f64>,
}

impl std::ops::Deref for CodePane {
    type Target = Option<Arc<Doc>>;

    fn deref(&self) -> &Self::Target {
        &self.doc
    }
}

impl CodePane {
    /// Have `file` read, unless it is shown or being read. `pane` finds this pane again when the
    /// file has arrived.
    pub fn read(&mut self, file: &str, root: Option<PathBuf>, jobs: &Jobs, pane: fn(&mut State) -> &mut CodePane) {
        if self.doc.as_ref().is_some_and(|d| d.file == file) || self.reading.as_deref() == Some(file) {
            return;
        }
        self.doc = None;
        self.reading = Some(file.to_string());
        let file = file.to_string();
        jobs.run(
            move || load(root.as_deref(), &file),
            move |s, doc, tx| {
                let pane = pane(s);
                // Another file may have been asked for meanwhile.
                if pane.reading.as_deref() == Some(&doc.file) {
                    pane.reading = None;
                    pane.doc = Some(Arc::new(doc));
                    pane.center(tx);
                }
            },
        );
    }

    /// Read again what was asked for while the pane was not the one that answers went to.
    pub fn resume(&mut self, root: Option<PathBuf>, jobs: &Jobs, pane: fn(&mut State) -> &mut CodePane) {
        if let Some(file) = self.reading.take() {
            self.read(&file, root, jobs, pane);
        }
    }

    /// A pane of a file that [`CodePane::resume`] is still to read.
    pub fn of(file: &str) -> Self {
        CodePane { reading: Some(file.to_string()), ..Default::default() }
    }

    /// Forget what was read, so that [`CodePane::resume`] reads it again.
    pub fn stale(&mut self) {
        if let Some(doc) = self.doc.take() {
            self.reading = Some(doc.file.clone());
        }
    }

    /// Ask for a scroll. It is done when the code has been laid out, a frame from now.
    pub fn center(&mut self, tx: &mut Tx) {
        let at = tx.clock() + 0.03;
        self.recenter = Some(at);
        tx.wake_at(at);
    }

    /// The pane is on screen again. A scroll that was asked for while it was not is done when the
    /// code has been laid out, and not before.
    pub fn back(&mut self, tx: &mut Tx) {
        if self.recenter.is_some() {
            self.center(tx);
        }
    }

    /// Whether it is time for the scroll that was asked for.
    pub fn due(&self, now: f64) -> bool {
        self.recenter.is_some_and(|at| now >= at)
    }

    pub fn scrolled(&mut self) {
        self.recenter = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_indentation_near_a_line_can_be_left_out() {
        let lines = ["class A {", "    void a() {", "", "        go(\"x\");", "    }"].map(String::from).to_vec();
        let doc = Doc { file: "A.java".into(), lines: Ok(colour("A.java", lines[1..].to_vec())), widest: 0, unit: TAB };
        assert_eq!(doc.indentation_around(Some(3)), 4);
        let line = &doc.lines.as_ref().unwrap()[2];
        let (text, paints) = line.shifted(4);
        assert_eq!(text, "    go(\"x\");");
        assert!(paints.iter().all(|(range, _)| text.get(range.clone()).is_some()));
        assert!(paints.iter().any(|(range, _)| &text[range.clone()] == "\"x\""));
    }

    #[test]
    fn each_line_knows_how_far_it_is_inside() {
        let lines = ["a {", "  /*", "   * b", "", "  c {", "\td", "", "}"].map(String::from).to_vec();
        let mut coloured = colour("A.java", lines);
        assert_eq!(indent(&mut coloured), 2);
        let indents: Vec<u16> = coloured.iter().map(|l| l.indent).collect();
        assert_eq!(indents, [0, 2, 3, 2, 2, 4, 0, 0]);
        assert_eq!((columns("\tx"), columns("ab\tx")), (5, 5));
    }

    #[test]
    fn a_block_comment_is_coloured_on_every_line_of_it() {
        let lines = ["int a;", "/* one", "   two", "*/ int b;"].map(String::from).to_vec();
        let coloured = colour("A.java", lines);
        let comment = coloured[1].paints.first().expect("a colour").1;
        assert_eq!(coloured[2].paints.first().map(|p| p.1), Some(comment));
        assert_eq!(coloured[2].paints.first().map(|p| p.0.clone()), Some(0..6));
    }
}
