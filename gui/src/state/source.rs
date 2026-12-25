//! A source file as the code view shows it: read inside the project, its control characters
//! made visible and coloured as a whole. Loading is for a job, not for the UI thread.

use chennai::findings::read_code;
use rune_kit::syntax::{Highlighter, Paint};
use std::ops::Range;
use std::path::Path;

/// The most bytes that are coloured at once. A block comment that crosses a piece loses its
/// colour after it.
const PIECE: usize = 120 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub text: String,
    /// The coloured ranges of `text`, in order.
    pub paints: Vec<(Range<usize>, Paint)>,
}

#[derive(Debug, Clone)]
pub struct Doc {
    /// Relative to the project.
    pub file: String,
    /// Or why the file is not shown.
    pub lines: Result<Vec<Line>, String>,
    /// The characters of the longest line.
    pub widest: usize,
}

/// Read and colour `file` of the project in `root`.
pub fn load(root: Option<&Path>, file: &str) -> Doc {
    let lines = match root {
        Some(root) => read_code(root, file),
        None => Err("The folder with the source code is not known. Give it with --source.".into()),
    };
    let widest = lines.as_ref().map_or(0, |l| l.iter().map(|l| l.chars().count()).max().unwrap_or(0));
    Doc { file: file.to_string(), lines: lines.map(|lines| colour(file, lines)), widest }
}

fn colour(file: &str, lines: Vec<String>) -> Vec<Line> {
    let language = Path::new(file).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    let highlighter = Highlighter::builtin();
    let mut out: Vec<Line> = lines.into_iter().map(|text| Line { text, paints: Vec::new() }).collect();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_comment_is_coloured_on_every_line_of_it() {
        let lines = ["int a;", "/* one", "   two", "*/ int b;"].map(String::from).to_vec();
        let coloured = colour("A.java", lines);
        let comment = coloured[1].paints.first().expect("a colour").1;
        assert_eq!(coloured[2].paints.first().map(|p| p.1), Some(comment));
        assert_eq!(coloured[2].paints.first().map(|p| p.0.clone()), Some(0..6));
    }
}
