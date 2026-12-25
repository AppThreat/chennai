//! A patch as it is read: the files that it changes, each with its lines.

/// What a line of a diff is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The names of the files and the places of the pieces.
    Head,
    Added,
    Removed,
    Kept,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub name: String,
    pub lines: Vec<(Change, String)>,
    pub added: usize,
    pub removed: usize,
    /// The diff of this file as it was written, which can be applied.
    pub text: String,
}

/// The most lines of one file that are drawn. All of them are copied.
pub const DRAWN: usize = 4000;

/// The name that a `---` or `+++` line gives, without the `a/` or `b/` of git.
fn named(line: &str) -> Option<&str> {
    let name = line.get(4..)?.split('\t').next()?.trim();
    let name = name.strip_prefix("a/").or_else(|| name.strip_prefix("b/")).unwrap_or(name);
    (name != "/dev/null" && !name.is_empty()).then_some(name)
}

/// The files of the unified diff `text`, whose control characters were made visible.
pub fn parse(text: &str) -> Vec<File> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut files: Vec<File> = Vec::new();
    // What is left of the piece that is read, which tells a removed `--` line from a file.
    let (mut old, mut new) = (0usize, 0usize);
    for (at, whole) in lines.iter().enumerate() {
        let line = whole.trim_end_matches(['\n', '\r']);
        let outside = old == 0 && new == 0;
        let next_is_new = lines.get(at + 1).is_some_and(|l| l.starts_with("+++ "));
        let starts = outside
            && (line.starts_with("diff --git ")
                || (line.starts_with("--- ") && next_is_new && !files.last().is_some_and(|f| f.unnamed())));
        if starts {
            let name = line.rsplit(" b/").next().filter(|_| line.starts_with("diff ")).unwrap_or_default();
            files.push(File { name: name.into(), lines: Vec::new(), added: 0, removed: 0, text: String::new() });
        }
        let Some(file) = files.last_mut() else { continue };
        file.text.push_str(whole);
        let change = if outside {
            if (line.starts_with("--- ") || line.starts_with("+++ "))
                && let Some(name) = named(line)
            {
                file.name = name.into();
            }
            if let Some(counts) = line.strip_prefix("@@ -") {
                (old, new) = piece(counts);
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
        if file.lines.len() < DRAWN {
            let shown: String = line.replace('\t', "    ").chars().take(1000).collect();
            file.lines.push((change, shown));
        }
    }
    files
}

impl File {
    /// Whether it began with its `diff` line and has no `---` line yet.
    fn unnamed(&self) -> bool {
        self.text.starts_with("diff --git ") && !self.text.contains("\n--- ")
    }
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
    fn a_diff_without_the_lines_of_git_is_read_too() {
        let files = parse("--- x.py\n+++ x.py\n@@ -1 +1 @@\n-a\n+b\n--- y.py\n+++ y.py\n@@ -0,0 +1 @@\n+c\n");
        assert_eq!(files.iter().map(|f| (f.name.as_str(), f.added)).collect::<Vec<_>>(), [("x.py", 1), ("y.py", 1)]);
    }
}
