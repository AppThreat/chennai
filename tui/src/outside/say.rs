//! The places in what a command prints for a person, such as a scan, as links. Only where
//! standard output is a terminal that takes them; a pipe gets the text as it was.

use super::places::look;
use super::{Links, Settings, Terminal, uri};
use crate::agent::finding::Finding;
use crate::agent::markdown::{inline, visible};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

/// A place as the reports name it.
pub type Place<'a> = (&'a str, Option<u32>);

/// Every place that a finding names.
pub fn places_of(findings: &[Finding]) -> impl Iterator<Item = Place<'_>> {
    findings.iter().flat_map(|f| {
        let ends = [&f.source, &f.sink].into_iter().chain(&f.other_sources);
        let ends = ends.map(|l| (l.file.as_str(), l.line));
        let sinks = f.other_sinks.iter().map(|l| (l.file.as_str(), l.line));
        let steps = f.proof.witness.iter().flat_map(|w| &w.steps).map(|s| (s.file.as_str(), s.line));
        ends.chain(sinks).chain(steps)
    })
}

/// `text` with the places of files of the project at `root` as links, when it is printed to a
/// terminal that takes links and `links` is not off.
pub fn printed<'a>(text: &str, places: impl Iterator<Item = Place<'a>>, root: &Path) -> String {
    let shows = root.is_dir()
        && std::io::stdout().is_terminal()
        && Terminal::here().links
        && Settings::load().links;
    match shows {
        true => linked(text, places, root, &Links::here()),
        false => text.to_string(),
    }
}

/// The forms in which a report names `file`, before the line: as it is, as code and escaped for
/// Markdown.
fn forms(file: &str) -> [String; 3] {
    let plain = visible(file);
    [format!("`{plain}`"), plain, inline(file)]
}

/// The files of one line by their forms, and the lengths of these, the longest first.
type Named<'a> = (HashMap<String, &'a str>, BTreeSet<Reverse<usize>>);

/// One pass over `text`: where it has `:` and a number, what stands before is looked up among the
/// files that have a place at that line.
fn linked<'a>(text: &str, places: impl Iterator<Item = Place<'a>>, root: &Path, links: &Links) -> String {
    let mut at_line: HashMap<u32, Named> = HashMap::new();
    let places: BTreeSet<Place> = places.filter(|(file, _)| !file.is_empty()).collect();
    for (file, line) in places {
        let Some(line) = line else { continue };
        let (files, lengths) = at_line.entry(line).or_default();
        for form in forms(file) {
            lengths.insert(Reverse(form.len()));
            files.insert(form, file);
        }
    }
    let mut looked: BTreeMap<&str, Option<(PathBuf, bool)>> = BTreeMap::new();
    let part_of_a_name = |c: char| c.is_alphanumeric() || "_-./\\".contains(c);
    let (mut out, mut done) = (String::with_capacity(text.len()), 0);
    for (colon, _) in text.match_indices(':') {
        let digits = text[colon + 1..].bytes().take_while(u8::is_ascii_digit).count();
        let end = colon + 1 + digits;
        // As it is printed, which is without a zero in front.
        let Ok(line) = text[colon + 1..end].parse::<u32>() else { continue };
        if text[colon + 1..].starts_with('0') {
            continue;
        }
        let Some((files, lengths)) = at_line.get(&line) else { continue };
        let named = lengths.iter().find_map(|&Reverse(length)| {
            let from = colon.checked_sub(length)?;
            Some((from, *files.get(text.get(from..colon)?)?))
        });
        let Some((from, file)) = named else { continue };
        if from < done || text[..from].ends_with(part_of_a_name) {
            continue;
        }
        let found = looked.entry(file).or_insert_with(|| look(root, file));
        let Some((path, folder)) = found else { continue };
        let Some(target) = links.target(path, Some(line), *folder) else { continue };
        out += &text[done..from];
        out += &uri::open(&target);
        out += &text[from..end];
        out += uri::CLOSE;
        done = end;
    }
    out + &text[done..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_place_of_the_project_is_a_link_and_the_text_stays() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        for file in ["app.py", "src/app.py", "my_db.py"] {
            std::fs::write(dir.path().join(file), "").unwrap();
        }
        let links = Links::of(|_| None, "host".into());
        let text = "- `src/app.py`:3 and app.py:1, app.py:12, gone.py:2, my\\_db.py:4";
        let places = [("app.py", Some(1)), ("src/app.py", Some(3)), ("gone.py", Some(2)), ("my_db.py", Some(4))];
        let out = linked(text, places.into_iter(), dir.path(), &links);
        let mut plain = out.clone();
        let mut shown = Vec::new();
        while let Some(at) = plain.find("\x1b]8;id=") {
            let start = at + plain[at..].find("\x1b\\").unwrap() + 2;
            let end = start + plain[start..].find(uri::CLOSE).unwrap();
            shown.push(plain[start..end].to_string());
            plain.replace_range(end..end + uri::CLOSE.len(), "");
            plain.replace_range(at..start, "");
        }
        assert_eq!(plain, text);
        assert_eq!(shown, ["`src/app.py`:3", "app.py:1", "my\\_db.py:4"]);
        assert!(out.contains("/src/app.py\x1b\\") && !out.contains("gone.py\x1b"));
    }

    #[test]
    fn a_large_report_is_linked_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let files: Vec<String> = (0..2000).map(|i| format!("src/part{i}/file.py")).collect();
        let text: String = files.iter().map(|f| format!("- {f}:7 is a place like many others\n")).collect();
        let places = (0..8).flat_map(|line| files.iter().map(move |f| (f.as_str(), Some(line + 1))));
        let start = std::time::Instant::now();
        assert_eq!(linked(&text, places, dir.path(), &Links::of(|_| None, "host".into())), text);
        // Windows takes far longer to look for a file.
        let most = if cfg!(windows) { 20 } else { 2 };
        assert!(start.elapsed().as_secs() < most, "{:?}", start.elapsed());
    }
}
