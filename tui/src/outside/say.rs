//! The places in what a command prints for a person, such as a scan, as links. Only where
//! standard output is a terminal that takes them; a pipe gets the text as it was.

use super::places::look;
use super::{Links, Settings, Terminal, uri};
use crate::agent::finding::Finding;
use crate::agent::markdown::{inline, visible};
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;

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

/// The forms in which a report names `file` at `line`: as it is, as code and escaped for Markdown.
fn forms(file: &str, line: u32) -> impl Iterator<Item = String> {
    let plain = visible(file);
    [format!("{plain}:{line}"), format!("`{plain}`:{line}"), format!("{}:{line}", inline(file))].into_iter()
}

fn linked<'a>(text: &str, places: impl Iterator<Item = Place<'a>>, root: &Path, links: &Links) -> String {
    let mut targets = BTreeMap::new();
    for (file, line) in places {
        let Some(line) = line else { continue };
        if forms(file, line).all(|form| !text.contains(&form)) {
            continue;
        }
        let Some((path, folder)) = look(root, file) else { continue };
        let Some(target) = links.target(&path, Some(line), folder) else { continue };
        for form in forms(file, line) {
            targets.insert(form, target.clone());
        }
    }
    // Where each form stands, the longest first at one start, and none inside another.
    let mut found: Vec<(usize, usize, &String)> = targets
        .iter()
        .flat_map(|(form, target)| text.match_indices(form.as_str()).map(move |(at, _)| (at, form.len(), target)))
        .collect();
    found.sort_by_key(|&(at, length, _)| (at, usize::MAX - length));
    let part_of_a_name = |c: char| c.is_alphanumeric() || "_-./\\".contains(c);
    let (mut out, mut done) = (String::with_capacity(text.len()), 0);
    for (at, length, target) in found {
        let end = at + length;
        let inside = text[..at].ends_with(part_of_a_name) || text[end..].starts_with(|c: char| c.is_ascii_digit());
        if at < done || inside {
            continue;
        }
        out += &text[done..at];
        out += &uri::open(target);
        out += &text[at..end];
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
}
