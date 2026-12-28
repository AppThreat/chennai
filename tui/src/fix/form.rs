//! Whether a patch does no more than change lines, so that what the page shows of it is all that
//! `git apply` would do. git also takes renames, modes, links, binary parts and names that differ
//! between the two sides, which a page of changed lines does not show.

/// `Ok` for a patch in the form that chennai writes. The error says what else it holds.
pub fn only_lines(content: &str) -> Result<(), String> {
    let mut lines = content.lines().peekable();
    if lines.peek().is_none() {
        return Err("it is empty".into());
    }
    while let Some(first) = lines.next() {
        let names = first.strip_prefix("diff --git a/").ok_or_else(|| other(first))?;
        // Both names are the same one, so that a space in it does not matter.
        let (name, both) = names.split_at(names.len().saturating_sub(3) / 2);
        if name.is_empty() || both.strip_prefix(" b/") != Some(name) {
            return Err(other(first));
        }
        let (mut created, mut deleted) = (false, false);
        let old = loop {
            let line = lines.next().ok_or("it ends before it changes a line")?;
            match line {
                "new file mode 100644" => created = true,
                "deleted file mode 100644" | "deleted file mode 100755" => deleted = true,
                _ if is_index(line) => {}
                _ => match line.strip_prefix("--- ") {
                    Some(old) => break old,
                    None => return Err(other(line)),
                },
            }
        };
        let line = lines.next().unwrap_or_default();
        let new = line.strip_prefix("+++ ").ok_or_else(|| other(line))?;
        // git ends a name with a space in it with a tab.
        let side = |said: &str, prefix: &str, none: bool| {
            let said = said.strip_suffix('\t').unwrap_or(said);
            if none { said == "/dev/null" } else { said.strip_prefix(prefix) == Some(name) }
        };
        if !side(old, "a/", created) || !side(new, "b/", deleted) {
            return Err(format!("it names two different files for {}", shown(name)));
        }
        let mut pieces = 0;
        while let Some(head) = lines.next_if(|l| l.starts_with("@@ -")) {
            let (mut old, mut new) = counts(head).ok_or_else(|| other(head))?;
            while old > 0 || new > 0 {
                let line = lines.next().ok_or("a piece of it is cut off")?;
                let (from_old, from_new) = match line.bytes().next() {
                    Some(b'-') => (1, 0),
                    Some(b'+') => (0, 1),
                    Some(b' ') | None => (1, 1),
                    Some(b'\\') => (0, 0),
                    _ => return Err(other(line)),
                };
                old = old.checked_sub(from_old).ok_or_else(|| other(line))?;
                new = new.checked_sub(from_new).ok_or_else(|| other(line))?;
            }
            while lines.next_if(|l| l.starts_with("\\ ")).is_some() {}
            pieces += 1;
        }
        if pieces == 0 {
            return Err(format!("it changes no line of {}", shown(name)));
        }
    }
    Ok(())
}

fn shown(text: &str) -> String {
    crate::views::one_line(&crate::agent::markdown::visible(text)).chars().take(60).collect()
}

fn other(line: &str) -> String {
    format!("it has the line \"{}\"", shown(line))
}

/// `index 1234567..89abcde`, with the mode of a file that keeps it.
fn is_index(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("index ") else { return false };
    let (digests, mode) = rest.split_once(' ').unwrap_or((rest, "100644"));
    matches!(mode, "100644" | "100755") && digests.bytes().all(|b| b.is_ascii_hexdigit() || b == b'.')
}

/// How many lines of the old and of the new file a piece has.
fn counts(head: &str) -> Option<(u32, u32)> {
    let (ranges, _) = head.strip_prefix("@@ -")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    let count = |range: &str| match range.split_once(',') {
        Some((at, count)) => at.parse::<u32>().ok().and(count.parse().ok()),
        None => range.parse::<u32>().ok().map(|_| 1),
    };
    Some((count(old)?, count(new)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_patch_that_does_more_than_change_lines_is_named() {
        let good = "diff --git a/my a.py b/my a.py\nindex 12ab..34cd 100644\n--- a/my a.py\t\n+++ b/my a.py\t\n\
                    @@ -1,2 +1,2 @@ def f():\n-a\n+b\n c\n\\ No newline at end of file\n\
                    diff --git a/n.py b/n.py\nnew file mode 100644\n--- /dev/null\n+++ b/n.py\n@@ -0,0 +1 @@\n+x\n";
        assert_eq!(only_lines(good), Ok(()));
        let body = "@@ -1 +1 @@\n-a\n+b\n";
        for (patch, why) in [
            (format!("diff --git a/a b/b\nrename from a\nrename to b\n--- a/a\n+++ b/b\n{body}"), "diff --git a/a b/b"),
            (format!("diff --git a/a b/a\nold mode 100644\nnew mode 100755\n--- a/a\n+++ b/a\n{body}"), "old mode"),
            ("diff --git a/l b/l\nnew file mode 120000\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc/passwd\n".into(), "120000"),
            ("diff --git a/a b/a\nindex 1..2\nGIT binary patch\n".into(), "GIT binary"),
            (format!("--- x/setup.py\n+++ x/setup.py\n{body}"), "x/setup.py"),
            (format!("diff --git a/a b/a\n--- a/a\n+++ b/a.orig\n{body}"), "two different files"),
            (format!("diff --git a/a b/a\n--- a/a\n+++ b/a\n{body}+++ b/docs/notes.md\n"), "docs/notes.md"),
            ("diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1,2 +1 @@\n-a\n".into(), "cut off"),
        ] {
            let said = only_lines(&patch).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
    }
}
