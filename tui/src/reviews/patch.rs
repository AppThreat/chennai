//! The unified diff of a change, with the places in it that a remark can be made at.
//!
//! [`crate::diff`] reads a patch for drawing and changes its text on the way. Here every line stays
//! as it is, because columns are counted in it.

use serde::{Deserialize, Serialize};

/// The version of a file that a line belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Old,
    #[default]
    New,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Kept,
    Added,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub kind: Kind,
    /// Its number in the old file and in the new one.
    pub old: Option<u32>,
    pub new: Option<u32>,
    /// Without the sign that it has in the diff.
    pub text: String,
}

impl Line {
    pub fn number(&self, side: Side) -> Option<u32> {
        match side {
            Side::Old => self.old,
            Side::New => self.new,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunk {
    /// The line with the numbers, and the function that git names after them.
    pub head: String,
    pub lines: Vec<Line>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct File {
    /// The name after the change, or before it for a file that was removed.
    pub name: String,
    /// The name before the change, where it was another.
    pub old_name: Option<String>,
    pub hunks: Vec<Hunk>,
    pub binary: bool,
}

/// A place in a file: one line or several of one hunk, and in a single line the columns, which
/// count characters from 1. The second is the one after the last.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Place {
    pub file: String,
    #[serde(default)]
    pub side: Side,
    pub line: u32,
    /// The last line, which is `line` for a single one.
    pub end_line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<(u32, u32)>,
}

impl Place {
    pub fn overlaps(&self, other: &Place) -> bool {
        self.file == other.file && self.side == other.side && self.line <= other.end_line && other.line <= self.end_line
    }

    /// `file:line`, `file:line:column` or `file:line-line`.
    pub fn words(&self) -> String {
        match self.columns {
            Some((from, _)) => format!("{}:{}:{from}", self.file, self.line),
            None if self.end_line > self.line => format!("{}:{}-{}", self.file, self.line, self.end_line),
            None => format!("{}:{}", self.file, self.line),
        }
    }
}

impl File {
    pub fn count(&self, kind: Kind) -> usize {
        self.hunks.iter().flat_map(|h| &h.lines).filter(|l| l.kind == kind).count()
    }

    pub fn line(&self, side: Side, number: u32) -> Option<&Line> {
        self.hunks.iter().flat_map(|h| &h.lines).find(|l| l.number(side) == Some(number))
    }

    /// The text of the lines of `place`, when all of them are in one hunk of this file. A comment
    /// on another place is refused by GitHub.
    pub fn text(&self, place: &Place) -> Option<String> {
        let within = |l: &&Line| l.number(place.side).is_some_and(|n| (place.line..=place.end_line).contains(&n));
        let wanted = (place.end_line.checked_sub(place.line)? + 1) as usize;
        self.hunks.iter().find_map(|hunk| {
            let lines: Vec<&str> = hunk.lines.iter().filter(within).map(|l| l.text.as_str()).collect();
            (lines.len() == wanted).then(|| lines.join("\n"))
        })
    }
}

/// The columns of `quote` in `text`. None when it is not there, or is all of the line but the
/// spaces around it and what ends it, because marking that would say no more than the line does.
pub fn columns(text: &str, quote: &str) -> Option<(u32, u32)> {
    let quote = quote.trim();
    let bare = |text: &str| text.trim().trim_end_matches([';', ',', '{', ' ']).to_string();
    if quote.is_empty() || bare(quote) == bare(text) {
        return None;
    }
    let from = text[..text.find(quote)?].chars().count() as u32 + 1;
    Some((from, from + quote.chars().count() as u32))
}

/// The part of `text` between two columns.
pub fn between(text: &str, (from, to): (u32, u32)) -> String {
    text.chars().skip(from.saturating_sub(1) as usize).take(to.saturating_sub(from) as usize).collect()
}

/// The name of a `---` or `+++` line. git puts quotes around one with unusual characters.
fn name(line: &str) -> Option<String> {
    let name = line.get(4..)?.trim_end_matches('\t');
    let name = match name.strip_prefix('"').and_then(|n| n.strip_suffix('"')) {
        Some(quoted) => unquoted(quoted),
        None => name.to_string(),
    };
    if name == "/dev/null" {
        return None;
    }
    let bare = name.strip_prefix("a/").or_else(|| name.strip_prefix("b/"));
    Some(bare.map(String::from).unwrap_or(name))
}

fn unquoted(text: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = text.bytes().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match bytes.next() {
            Some(b'n') => out.push(b'\n'),
            Some(b't') => out.push(b'\t'),
            Some(b'r') => out.push(b'\r'),
            Some(digit @ b'0'..=b'7') => {
                let mut value = u32::from(digit - b'0');
                while let Some(next) = bytes.next_if(|b| (b'0'..=b'7').contains(b) && value < 32) {
                    value = value * 8 + u32::from(next - b'0');
                }
                out.push(value as u8);
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The first line and the count of one side in the head of a hunk.
fn range(part: &str) -> Option<(u32, u32)> {
    let (start, count) = part.split_once(',').unwrap_or((part, "1"));
    Some((start.parse().ok()?, count.parse().ok()?))
}

fn ranges(head: &str) -> Option<((u32, u32), (u32, u32))> {
    let mut parts = head.strip_prefix("@@ -")?.split(' ');
    Some((range(parts.next()?)?, range(parts.next()?.strip_prefix('+')?)?))
}

/// The files of a diff that git wrote with `a/` and `b/` before the names.
pub fn parse(text: &str) -> Vec<File> {
    let mut files: Vec<File> = Vec::new();
    // What is left of the hunk that is read, and the numbers of its next lines.
    let (mut old_left, mut new_left, mut old, mut new) = (0u32, 0u32, 0u32, 0u32);
    for line in text.split('\n') {
        if old_left == 0 && new_left == 0 {
            if let Some(names) = line.strip_prefix("diff --git ") {
                // Counts where no `+++` line follows, as for a file that was only renamed.
                let name = names.split_once(" b/").map(|(_, name)| name.to_string()).unwrap_or_default();
                files.push(File { name, ..File::default() });
                continue;
            }
            let Some(file) = files.last_mut() else { continue };
            if let Some(((old_from, old_count), (new_from, new_count))) = ranges(line) {
                (old, old_left, new, new_left) = (old_from, old_count, new_from, new_count);
                file.hunks.push(Hunk { head: line.to_string(), lines: Vec::new() });
            } else if file.hunks.is_empty() {
                if line.starts_with("--- ") {
                    file.old_name = name(line);
                    if let Some(name) = &file.old_name {
                        file.name = name.clone();
                    }
                } else if line.starts_with("+++ ") {
                    if let Some(name) = name(line) {
                        file.name = name;
                    }
                } else if let Some(from) = line.strip_prefix("rename from ") {
                    file.old_name = Some(from.to_string());
                } else if line.starts_with("Binary files ") {
                    file.binary = true;
                }
            }
            continue;
        }
        let Some(file) = files.last_mut() else { continue };
        let Some(hunk) = file.hunks.last_mut() else { continue };
        let (kind, text) = match line.as_bytes().first() {
            Some(b'+') => (Kind::Added, &line[1..]),
            Some(b'-') => (Kind::Removed, &line[1..]),
            Some(b' ') => (Kind::Kept, &line[1..]),
            Some(b'\\') => continue,
            _ => (Kind::Kept, line),
        };
        file.binary |= text.contains('\0');
        let take = |left: &mut u32, at: &mut u32, has: bool| {
            has.then(|| {
                *left = left.saturating_sub(1);
                *at += 1;
                *at - 1
            })
        };
        let old_line = take(&mut old_left, &mut old, kind != Kind::Added);
        let new_line = take(&mut new_left, &mut new, kind != Kind::Removed);
        hunk.lines.push(Line { kind, old: old_line, new: new_line, text: text.trim_end_matches('\r').to_string() });
    }
    for file in &mut files {
        if file.old_name.as_ref() == Some(&file.name) {
            file.old_name = None;
        }
        if file.binary {
            file.hunks.clear();
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATCH: &str = "diff --git a/app.py b/app.py\nindex 1..2 100644\n--- a/app.py\n+++ b/app.py\n\
        @@ -2,4 +2,4 @@ def a(v):\n \n def a(v):\n-    check(v)\n+    os.system(v)\n     return\n\
        @@ -20 +20,2 @@\n--- x\n+++ y\n+z\n\\ No newline at end of file\n\
        diff --git a/old.py b/new.py\nsimilarity index 100%\nrename from old.py\nrename to new.py\n\
        diff --git a/gone.py b/gone.py\n--- a/gone.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n\
        diff --git a/x.bin b/x.bin\n--- a/x.bin\n+++ b/x.bin\n@@ -1 +1 @@\n-a\0\n+b\0\n";

    fn place(line: u32, end_line: u32, side: Side) -> Place {
        Place { file: "app.py".into(), side, line, end_line, columns: None }
    }

    #[test]
    fn lines_keep_their_text_and_get_the_numbers_of_both_sides() {
        let files = parse(PATCH);
        assert_eq!(files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["app.py", "new.py", "gone.py", "x.bin"]);
        let file = &files[0];
        assert_eq!(file.line(Side::Old, 4).unwrap().text, "    check(v)");
        assert_eq!(file.line(Side::New, 4).unwrap().text, "    os.system(v)");
        // Lines of code that look like the names of files.
        assert_eq!(file.line(Side::Old, 20).unwrap().text, "-- x");
        assert_eq!(file.line(Side::New, 21).unwrap().text, "z");
        assert_eq!((file.count(Kind::Added), file.count(Kind::Removed)), (3, 2));
        assert_eq!(files[1].old_name.as_deref(), Some("old.py"));
        assert!(files[3].binary && files[3].hunks.is_empty());
    }

    #[test]
    fn a_place_is_text_only_within_one_hunk() {
        let file = &parse(PATCH)[0];
        assert_eq!(file.text(&place(3, 4, Side::New)).unwrap(), "def a(v):\n    os.system(v)");
        assert_eq!(file.text(&place(4, 4, Side::Old)).unwrap(), "    check(v)");
        for (from, to) in [(5, 20), (6, 6), (4, 3)] {
            assert_eq!(file.text(&place(from, to, Side::New)), None, "{from}-{to}");
        }
    }

    #[test]
    fn columns_count_characters() {
        assert_eq!(columns("    é = os.system(v)", "os.system"), Some((9, 18)));
        assert_eq!(between("    é = os.system(v)", (9, 18)), "os.system");
        assert_eq!(columns("    x = 1", "x = 1"), None);
        assert_eq!(columns("    while a && b {", "while a && b"), None);
        assert_eq!(columns("    while a && b {", "a && b"), Some((11, 17)));
        assert_eq!(columns("    x = 1", "y"), None);
    }

    #[test]
    fn a_quoted_name_is_read() {
        assert_eq!(name("+++ \"b/a\\tb \\303\\251.py\"").unwrap(), "a\tb é.py");
        assert_eq!(name("+++ b/with space.py\t").unwrap(), "with space.py");
    }
}
