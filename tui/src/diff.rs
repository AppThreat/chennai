//! A patch as it is read: the files that it changes, each with its lines. The terminal interface
//! and the window draw the same model and bring their own colours.

use crate::agent::markdown::visible;
use std::ops::Range;

/// What a line of a diff is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The names of the files and the places of the pieces.
    Head,
    Added,
    Removed,
    Kept,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Line<P> {
    pub change: Change,
    /// With its `+`, `-` or space.
    pub text: String,
    /// The number of the line in the old file and in the new one.
    pub old: Option<u32>,
    pub new: Option<u32>,
    /// The colours of the code after the first character of `text`.
    pub paints: Vec<(Range<usize>, P)>,
    /// What of `text` differs from the line that it takes the place of.
    pub inside: Option<Range<usize>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct File<P> {
    pub name: String,
    pub lines: Vec<Line<P>>,
    pub added: usize,
    pub removed: usize,
    /// The diff of this file as it was written, byte for byte, which can be applied.
    pub text: String,
    /// Whether some of it is not drawn.
    pub cut: bool,
}

/// The colours of each line of a piece of code, in the order of the lines.
pub type Colours<P> = Vec<Vec<(Range<usize>, P)>>;

/// Whether `text` holds characters that change how it reads without being seen, beside the line
/// ends and the mark at the start of a file that editors write.
pub fn holds_hidden(text: &str) -> bool {
    let plain = text.replace("\r\n", "\n").replace('\u{feff}', "");
    visible(&plain) != plain
}

/// A row of the two sides of a file, by the places of its lines in [`File::lines`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    /// A line that names a file or the place of a piece.
    Head(usize),
    /// The old side and the new side, either of which may be empty.
    Sides(Option<usize>, Option<usize>),
}

/// The lines of a file as two sides: what is kept stands on both, and what was put in the place of
/// other lines stands beside them.
pub fn sides<P>(lines: &[Line<P>]) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        match lines[at].change {
            Change::Head => rows.push(Row::Head(at)),
            Change::Kept => rows.push(Row::Sides(Some(at), Some(at))),
            Change::Removed | Change::Added => {
                let removed = lines[at..].iter().take_while(|l| l.change == Change::Removed).count();
                let added = lines[at + removed..].iter().take_while(|l| l.change == Change::Added).count();
                for i in 0..removed.max(added) {
                    let old = (i < removed).then(|| at + i);
                    let new = (i < added).then(|| at + removed + i);
                    rows.push(Row::Sides(old, new));
                }
                at += removed + added;
                continue;
            }
        }
        at += 1;
    }
    rows
}

/// The most lines of one file that are drawn, and the most characters of one of them. All of them
/// are copied.
pub const DRAWN: usize = 4000;
const WIDE: usize = 1000;

/// The name that a `---` or `+++` line gives, without the `a/` or `b/` of git.
fn named(line: &str) -> Option<&str> {
    let name = line.get(4..)?.split('\t').next()?.trim();
    let name = name.strip_prefix("a/").or_else(|| name.strip_prefix("b/")).unwrap_or(name);
    (name != "/dev/null" && !name.is_empty()).then_some(name)
}

/// The files of the unified diff `text`. Their texts together are `text`; what is drawn of them
/// has its control characters made visible. `colour` gets the name of a file and the code of one
/// piece of it, and gives the colours of each line.
pub fn parse<P: Clone>(text: &str, mut colour: impl FnMut(&str, Vec<String>) -> Colours<P>) -> Vec<File<P>> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut files: Vec<File<P>> = Vec::new();
    // What comes before the first file, such as a message, goes with it.
    let mut before = String::new();
    // What is left of the piece that is read, which tells a removed `--` line from a file.
    let (mut old, mut new) = (0usize, 0usize);
    // The numbers of the next lines of the two files.
    let (mut old_at, mut new_at) = (0u32, 0u32);
    for (at, whole) in lines.iter().enumerate() {
        let line = whole.trim_start_matches('\u{feff}').trim_end_matches(['\n', '\r']);
        let outside = old == 0 && new == 0;
        let next_is_new = lines.get(at + 1).is_some_and(|l| l.starts_with("+++ "));
        let starts = outside
            && (line.starts_with("diff --git ")
                || (line.starts_with("--- ") && next_is_new && !files.last().is_some_and(|f| f.unnamed())));
        if starts {
            let name = line.rsplit(" b/").next().filter(|_| line.starts_with("diff ")).unwrap_or_default();
            let (lines, text) = (Vec::new(), std::mem::take(&mut before));
            files.push(File { name: visible(name), lines, added: 0, removed: 0, text, cut: false });
        }
        let Some(file) = files.last_mut() else {
            before.push_str(whole);
            continue;
        };
        file.text.push_str(whole);
        let change = if outside {
            // A name stands before the pieces. git passes over one that comes later.
            if !file.lines.iter().any(|l| l.change == Change::Head && l.text.starts_with("@@ -"))
                && (line.starts_with("--- ") || line.starts_with("+++ "))
                && let Some(name) = named(line)
            {
                file.name = visible(name);
            }
            if let Some(counts) = line.strip_prefix("@@ -") {
                (old, new) = piece(counts);
                (old_at, new_at) = starts_of(counts);
            }
            Change::Head
        } else {
            match line.chars().next() {
                Some('+') => {
                    new = new.saturating_sub(1);
                    file.added += 1;
                    Change::Added
                }
                Some('-') => {
                    old = old.saturating_sub(1);
                    file.removed += 1;
                    Change::Removed
                }
                Some('\\') => Change::Head,
                _ => {
                    (old, new) = (old.saturating_sub(1), new.saturating_sub(1));
                    Change::Kept
                }
            }
        };
        let wide = line.chars().nth(WIDE).is_some();
        file.cut |= wide || file.lines.len() >= DRAWN;
        let numbered = |at: &mut u32, has: bool| {
            has.then(|| {
                *at = at.saturating_add(1);
                *at - 1
            })
        };
        let old_line = numbered(&mut old_at, matches!(change, Change::Removed | Change::Kept));
        let new_line = numbered(&mut new_at, matches!(change, Change::Added | Change::Kept));
        if file.lines.len() < DRAWN {
            let shown: String = line.replace('\t', "    ").chars().take(WIDE).collect();
            let text = visible(&shown);
            file.lines.push(Line { change, text, old: old_line, new: new_line, paints: Vec::new(), inside: None });
        }
    }
    for file in &mut files {
        paint(file, &mut colour);
        mark_inside(&mut file.lines);
    }
    files
}

/// Colour the code of each piece as the old and as the new file have it.
fn paint<P: Clone>(file: &mut File<P>, colour: &mut impl FnMut(&str, Vec<String>) -> Colours<P>) {
    let mut from = 0;
    while from < file.lines.len() {
        let end = (from + 1..file.lines.len()).find(|i| file.lines[*i].change == Change::Head).unwrap_or(file.lines.len());
        for side in [Change::Removed, Change::Added] {
            let of: Vec<usize> = (from..end)
                .filter(|i| file.lines[*i].change == side || file.lines[*i].change == Change::Kept)
                .collect();
            let code = of.iter().map(|i| file.lines[*i].text.get(1..).unwrap_or_default().to_string()).collect();
            for (i, paints) in of.into_iter().zip(colour(&file.name, code)) {
                file.lines[i].paints = paints;
            }
        }
        from = end;
    }
}

/// Where the lines that were put in the place of others differ from them.
fn mark_inside<P>(lines: &mut [Line<P>]) {
    let mut at = 0;
    while at < lines.len() {
        let removed = lines[at..].iter().take_while(|l| l.change == Change::Removed).count();
        let added = lines[at + removed..].iter().take_while(|l| l.change == Change::Added).count();
        for i in 0..removed.min(added) {
            let (old, new) = (at + i, at + removed + i);
            let (a, b) = differing(&lines[old].text, &lines[new].text);
            lines[old].inside = a;
            lines[new].inside = b;
        }
        at += (removed + added).max(1);
    }
}

fn of_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The part of each of two lines, after their first character, that is not in the other, widened
/// to whole words. Lines with little in common are marked as a whole, which needs no mark.
fn differing(old: &str, new: &str) -> (Option<Range<usize>>, Option<Range<usize>>) {
    let (Some(a), Some(b)) = (old.get(1..), new.get(1..)) else { return (None, None) };
    let same = |pairs: &mut dyn Iterator<Item = (char, char)>| {
        pairs.take_while(|(a, b)| a == b).map(|(a, _)| a).collect::<Vec<char>>()
    };
    let mut head = same(&mut a.chars().zip(b.chars()));
    while head.last().is_some_and(|c| of_word(*c)) {
        head.pop();
    }
    let head: usize = head.iter().map(|c| c.len_utf8()).sum();
    let mut tail = same(&mut a[head..].chars().rev().zip(b[head..].chars().rev()));
    while tail.last().is_some_and(|c| of_word(*c)) {
        tail.pop();
    }
    let tail: usize = tail.iter().map(|c| c.len_utf8()).sum();
    let common = head + tail;
    if common * 3 < a.trim().len().min(b.trim().len()) {
        return (None, None);
    }
    let part = |line: &str| (head + tail < line.len()).then(|| 1 + head..1 + line.len() - tail);
    (part(a), part(b))
}

impl<P> File<P> {
    /// Whether it began with its `diff` line and has no `---` line yet.
    fn unnamed(&self) -> bool {
        self.text.contains("diff --git ") && !self.text.contains("\n--- ")
    }
}

/// The first lines of a piece in the old and the new file, from what follows `@@ -`.
fn starts_of(counts: &str) -> (u32, u32) {
    let first = |range: &str| range.trim_start_matches('+').split(',').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    let mut parts = counts.split(' ');
    (parts.next().map_or(0, first), parts.next().map_or(0, first))
}

/// The lines of the old and the new file that a piece has, from what follows `@@ -`.
fn piece(counts: &str) -> (usize, usize) {
    let count = |range: &str| range.split_once(',').map_or(1, |(_, n)| n.parse().unwrap_or(0));
    let mut parts = counts.split(' ');
    let old = parts.next().map_or(0, count);
    let new = parts.next().map_or(0, count);
    (old, new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Vec<File<()>> {
        super::parse(text, |_, code| code.iter().map(|_| Vec::new()).collect())
    }

    #[test]
    fn a_name_that_comes_after_the_pieces_is_not_that_of_the_file() {
        let text = "--- a/auth.py\n+++ b/auth.py\n@@ -1 +1 @@\n-a\n+b\n+++ b/docs/notes.md\n";
        let files = parse(text);
        assert_eq!((files.len(), files[0].name.as_str()), (1, "auth.py"));
    }

    #[test]
    fn a_patch_is_read_file_by_file() {
        let text = "diff --git a/app.go b/app.go\nindex 1..2\n--- a/app.go\n+++ b/app.go\n@@ -1,3 +1,3 @@\n a\n---- old\n+++ new\n b\n\
                    diff --git a/b.go b/b.go\n--- a/b.go\n+++ b/b.go\n@@ -1 +1,2 @@\n x\n+y\n";
        let files = parse(text);
        let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["app.go", "b.go"]);
        assert_eq!((files[0].added, files[0].removed), (1, 1));
        assert_eq!((files[1].added, files[1].removed), (1, 0));
        assert_eq!(files.iter().map(|f| f.text.as_str()).collect::<String>(), text);
    }

    #[test]
    fn what_is_copied_is_what_was_written_and_what_is_drawn_is_cleaned() {
        let text = "\u{feff}diff --git a/a b/a\r\n--- a/a\r\n+++ b/a\r\n@@ -1 +1 @@\r\n-x\u{c}\r\n+y\u{202e}\r\n";
        let files = parse(text);
        assert_eq!((files[0].name.as_str(), files[0].text.as_str(), files[0].cut), ("a", text, false));
        assert!(files[0].lines.iter().all(|l| !l.text.contains(['\r', '\u{c}', '\u{202e}'])));
        let long = format!("--- a\n+++ a\n@@ -0,0 +1,{} @@\n{}", DRAWN, "+z\n".repeat(DRAWN));
        let files = parse(&long);
        assert!(files[0].cut && files[0].text == long);
    }

    #[test]
    fn lines_have_their_numbers_and_what_changed_inside() {
        let text = "--- a/A.java\n+++ b/A.java\n@@ -7,3 +9,3 @@\n class A {\n-    String name = old(\"a\");\n+    String name = fresh(\"a\");\n }\n";
        let lines = &parse(text)[0].lines;
        let numbers: Vec<(Option<u32>, Option<u32>)> = lines.iter().map(|l| (l.old, l.new)).collect();
        assert_eq!(numbers[3..], [(Some(7), Some(9)), (Some(8), None), (None, Some(10)), (Some(9), Some(11))]);
        let inside = |i: usize| lines[i].inside.clone().map(|r| &lines[i].text[r]);
        assert_eq!((inside(4), inside(5), inside(3)), (Some("old"), Some("fresh"), None));
    }

    #[test]
    fn a_diff_without_the_lines_of_git_is_read_too() {
        let files = parse("--- x.py\n+++ x.py\n@@ -1 +1 @@\n-a\n+b\n--- y.py\n+++ y.py\n@@ -0,0 +1 @@\n+c\n");
        assert_eq!(files.iter().map(|f| (f.name.as_str(), f.added)).collect::<Vec<_>>(), [("x.py", 1), ("y.py", 1)]);
    }

    #[test]
    fn what_takes_the_place_of_a_line_stands_beside_it() {
        let files = parse("--- a\n+++ a\n@@ -1,3 +1,4 @@\n k\n-x\n+y\n+z\n l\n");
        let rows = sides(&files[0].lines);
        assert_eq!(rows[3..], [Row::Sides(Some(3), Some(3)), Row::Sides(Some(4), Some(5)), Row::Sides(None, Some(6)), Row::Sides(Some(7), Some(7))]);
        assert!(holds_hidden("a\u{202e}") && !holds_hidden("\u{feff}a\r\n"));
    }
}
