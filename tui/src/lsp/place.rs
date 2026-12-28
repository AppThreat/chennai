//! Where the places of a finding are now.
//!
//! A report names lines of the code as it was scanned. The digest that chennai keeps of a finding
//! covers the statements at those places and no line numbers, so a set of lines is right exactly
//! when the statements there give the same digest again. Lines are looked for by the text that was
//! on them, and where that was never seen, by moving a file's places together. A finding for which
//! neither gives the digest is not shown.

use crate::agent::finding::Finding;
use crate::agent::triage;
use crate::scan::source::Sources;

/// How far from its place a line is looked for, where its text is not known yet.
const NEARBY: i64 = 200;

#[cfg(test)]
thread_local! {
    /// How often this thread searched for moved lines.
    pub(super) static SEARCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The line that a place was on, as text.
#[derive(Debug, Clone)]
pub struct Anchor {
    file: String,
    /// The line that the report names, and the one where it was last found.
    at: u32,
    text: String,
    /// Which of the lines with that text it was, and how many there were.
    number: usize,
    count: usize,
    around: [String; 2],
}

/// Every place of a finding, with the file and the line.
fn places(finding: &Finding) -> Vec<(&str, Option<u32>)> {
    let steps = finding.proof.witness.iter().flat_map(|w| &w.steps).map(|s| (s.file.as_str(), s.line));
    let ends = [&finding.source, &finding.sink].into_iter().chain(&finding.other_sources);
    let ends = ends.map(|l| (l.file.as_str(), l.line));
    let sinks = finding.other_sinks.iter().map(|l| (l.file.as_str(), l.line));
    steps.chain(ends).chain(sinks).collect()
}

/// The finding with its places on `lines`, in the order of [`places`].
fn moved(finding: &Finding, lines: &[Option<u32>]) -> Finding {
    let mut moved = finding.clone();
    let mut lines = lines.iter().copied();
    let mut next = |line: &mut Option<u32>| *line = lines.next().flatten();
    moved.proof.witness.iter_mut().flat_map(|w| &mut w.steps).for_each(|s| next(&mut s.line));
    next(&mut moved.source.line);
    next(&mut moved.sink.line);
    moved.other_sources.iter_mut().for_each(|l| next(&mut l.line));
    moved.other_sinks.iter_mut().for_each(|l| next(&mut l.line));
    moved
}

fn plain(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The lines that differ from `text` in no more than their spaces.
fn lines_like(lines: &[String], text: &str) -> Vec<usize> {
    (0..lines.len()).filter(|i| lines[*i].split_whitespace().eq(text.split(' ').filter(|w| !w.is_empty()))).collect()
}

fn around(lines: &[String], at: usize) -> [String; 2] {
    let near = |range: &mut dyn Iterator<Item = usize>| {
        range.map(|i| plain(&lines[i])).find(|l| !l.is_empty()).unwrap_or_default()
    };
    [near(&mut (0..at).rev()), near(&mut (at + 1..lines.len()))]
}

fn anchor(sources: &mut Sources, file: &str, at: u32, now: u32) -> Option<Anchor> {
    let lines = sources.lines(file);
    let index = (now as usize).checked_sub(1).filter(|i| *i < lines.len())?;
    let text = plain(&lines[index]);
    let same = lines_like(&lines, &text);
    Some(Anchor {
        file: file.to_string(),
        at,
        number: same.iter().position(|i| *i == index)?,
        count: same.len(),
        around: around(&lines, index),
        text,
    })
}

/// The line that has the text of `anchor` now.
fn find(sources: &mut Sources, anchor: &Anchor) -> Option<u32> {
    let lines = sources.lines(&anchor.file);
    let same = lines_like(&lines, &anchor.text);
    let index = if same.len() == anchor.count {
        same.get(anchor.number).copied()?
    } else {
        // Lines with this text came or went, so only the neighbors can tell which one it is.
        let mut fitting = same.into_iter().filter(|i| around(&lines, *i) == anchor.around);
        fitting.next().filter(|_| fitting.next().is_none())?
    };
    u32::try_from(index + 1).ok()
}

/// `finding` with its places on `lines`, where those give the digest of the code that was scanned.
fn fits(finding: &Finding, lines: &[Option<u32>], sources: &mut Sources) -> Option<Finding> {
    for ((file, _), line) in places(finding).into_iter().zip(lines) {
        let Some(line) = line else { continue };
        let all = sources.lines(file);
        // A line that is gone would be read as the code that the report kept of it.
        (*line as usize).checked_sub(1).and_then(|i| all.get(i)).filter(|l| !l.trim().is_empty())?;
    }
    let moved = moved(finding, lines);
    (triage::code_digest(&moved, sources) == *finding.code_digest.as_ref()?).then_some(moved)
}

/// The lines where the text that `anchors` has seen is now.
fn by_text(finding: &Finding, anchors: &[Anchor], sources: &mut Sources) -> Option<Finding> {
    let lines = places(finding).into_iter().map(|(file, line)| match line {
        Some(at) => find(sources, anchors.iter().find(|a| a.file == file && a.at == at)?).map(Some),
        None => Some(None),
    });
    let lines = lines.collect::<Option<Vec<_>>>()?;
    fits(finding, &lines, sources)
}

/// The lines after all places of one file moved by the same number of lines, which is what an edit
/// above them does. None when two moves of the same distance fit, since either could be wrong.
fn by_shift(finding: &Finding, sources: &mut Sources) -> Option<Finding> {
    #[cfg(test)]
    SEARCHES.with(|n| n.set(n.get() + 1));
    let places = places(finding);
    let mut files: Vec<&str> = places.iter().map(|(file, _)| *file).collect();
    files.sort_unstable();
    files.dedup();
    for distance in 1..=NEARBY {
        let mut found = None;
        for (file, by) in files.iter().flat_map(|file| [(*file, -distance), (*file, distance)]) {
            let lines: Vec<Option<u32>> = places
                .iter()
                .map(|(of, line)| match line {
                    Some(l) if *of == file => u32::try_from(i64::from(*l) + by).ok().or(Some(0)),
                    line => *line,
                })
                .collect();
            if let Some(moved) = fits(finding, &lines, sources) {
                if found.is_some() {
                    return None;
                }
                found = Some(moved);
            }
        }
        if found.is_some() {
            return found;
        }
    }
    None
}

/// The finding with the lines of its places as they are in `sources`, where its code is the code
/// that was scanned. `anchors` is what an earlier call saw, and is brought up to date.
///
/// Moving lines until they fit is costly, so it is done once: `lost` is set where nothing fits, and
/// keeps a later call from trying again.
pub fn now(finding: &Finding, anchors: &mut Vec<Anchor>, lost: &mut bool, sources: &mut Sources) -> Option<Finding> {
    let lines: Vec<Option<u32>> = places(finding).iter().map(|(_, line)| *line).collect();
    let found = if anchors.is_empty() {
        let found = fits(finding, &lines, sources);
        let found = found.or_else(|| if *lost { None } else { by_shift(finding, sources) });
        *lost = found.is_none();
        found?
    } else {
        // What was seen once says more than a line number does, which another line can have now.
        by_text(finding, anchors, sources).or_else(|| fits(finding, &lines, sources))?
    };
    let seen = places(finding).into_iter().zip(places(&found));
    let seen = seen.filter_map(|((file, at), (_, now))| anchor(sources, file, at?, now?));
    *anchors = seen.collect();
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::finding::Severity;
    use crate::findings::tests::finding;

    const CODE: &str = "def f(a):\n    x = a\n    run(x)\n\ndef g(a):\n    run(x)\n";

    fn scanned() -> Finding {
        let steps = [("a.py", 2, "x = a"), ("a.py", 3, "run(x)")];
        let mut finding = finding("Input", ("a.py", 3), Severity::High, &steps);
        (finding.source.line, finding.source.file) = (Some(2), "a.py".into());
        let mut sources = Sources::new(None);
        sources.set_text("a.py", CODE);
        finding.code_digest = Some(triage::code_digest(&finding, &mut sources));
        finding
    }

    fn line_in(finding: &Finding, anchors: &mut Vec<Anchor>, text: &str) -> Option<u32> {
        let mut sources = Sources::new(None);
        sources.set_text("a.py", text);
        now(finding, anchors, &mut false, &mut sources).and_then(|f| f.sink.line)
    }

    #[test]
    fn a_finding_moves_with_its_lines_and_is_hidden_when_they_change() {
        let finding = scanned();
        let mut seen = Vec::new();
        assert_eq!(line_in(&finding, &mut seen, CODE), Some(3));
        assert_eq!(line_in(&finding, &mut seen, &format!("# one\n# two\n{CODE}")), Some(5));
        // Between the two places of the path.
        assert_eq!(line_in(&finding, &mut seen, &CODE.replacen("x = a\n", "x = a\n    log()\n", 1)), Some(4));
        assert_eq!(line_in(&finding, &mut seen, &CODE.replacen("run(x)", "run(quote(x))", 1)), None);
        assert_eq!(line_in(&finding, &mut seen, ""), None);
        assert_eq!(line_in(&finding, &mut seen, CODE), Some(3), "back when the change is taken back");
    }

    #[test]
    fn without_having_seen_the_code_only_a_move_as_a_whole_is_followed() {
        let finding = scanned();
        let at = |text: &str| line_in(&finding, &mut Vec::new(), text);
        assert_eq!(at(&format!("import os\n\n{CODE}")), Some(5));
        assert_eq!(at(&CODE.replacen("x = a\n", "x = a\n    log()\n", 1)), None);
        assert_eq!(at("def f(a):\n    x = b\n    run(x)\n"), None);
    }

    #[test]
    fn the_same_call_elsewhere_is_not_taken_for_the_one_that_is_gone() {
        let finding = scanned();
        let mut seen = Vec::new();
        line_in(&finding, &mut seen, CODE);
        assert_eq!(line_in(&finding, &mut seen, &CODE.replacen("    run(x)\n", "", 1)), None);
    }
}
