//! A review as text: for a person in a terminal, and as annotations of a GitHub workflow.

use super::patch::{Side, between};
use super::{Remark, Review};
use crate::agent::finding::Severity;
use crate::agent::markdown::visible;
use crate::views::wrap;

const WIDTH: usize = 96;
/// The most lines of code of one remark.
const LINES: usize = 6;

/// `text` with its tabs as spaces, and the columns in it moved along.
pub(super) fn expanded(text: &str, columns: Option<(u32, u32)>) -> (String, Option<(usize, usize)>) {
    let wide = |c: char| if c == '\t' { 4 } else { visible(&c.to_string()).chars().count() };
    let at = |column: u32| text.chars().take(column.saturating_sub(1) as usize).map(wide).sum::<usize>();
    (visible(&text.replace('\t', "    ")), columns.map(|(from, to)| (at(from), at(to))))
}

fn code(remark: &Remark, out: &mut String) {
    let lines: Vec<&str> = remark.code.lines().collect();
    for line in lines.iter().take(LINES) {
        let (text, columns) = expanded(line, remark.place.columns.filter(|_| lines.len() == 1));
        let indent = text.len() - text.trim_start().len();
        out.push_str(&format!("     {}\n", text.trim_start()));
        if let Some((from, to)) = columns {
            let from = from.saturating_sub(indent);
            out.push_str(&format!("     {}{}\n", " ".repeat(from), "^".repeat(to.saturating_sub(indent + from).max(1))));
        }
    }
    if lines.len() > LINES {
        out.push_str(&format!("     ({} more lines)\n", lines.len() - LINES));
    }
}

/// The review for a terminal, with a number before each remark.
pub fn printed(review: &Review) -> String {
    let subject = &review.subject;
    let title = if subject.title.is_empty() { String::new() } else { format!(": {}", visible(&subject.title)) };
    let mut out = format!("{}{title}\n", subject.words);
    for (number, remark) in (1..).zip(&review.remarks) {
        let removed = if remark.place.side == Side::Old { " (removed)" } else { "" };
        let posted = if remark.posted { ", posted" } else { "" };
        let severity = format!("{:?}", remark.severity).to_lowercase();
        out.push_str(&format!("\n{number:>3}. {}{removed}  {severity}{posted}\n", visible(&remark.place.words())));
        code(remark, &mut out);
        for line in wrap(&visible(&remark.words), WIDTH - 5) {
            out.push_str(&format!("     {line}\n"));
        }
        if !remark.also.is_empty() {
            let places: Vec<String> = remark.also.iter().map(|p| visible(&p.words())).collect();
            out.push_str(&format!("     Also at {}.\n", places.join(", ")));
        }
        if let Some(suggestion) = &remark.suggestion {
            out.push_str("     Suggested instead:\n");
            suggestion.lines().for_each(|line| out.push_str(&format!("     + {}\n", visible(line))));
        }
    }
    let count = match review.remarks.len() {
        0 => "Nothing to remark on".to_string(),
        1 => "1 remark".to_string(),
        n => format!("{n} remarks"),
    };
    let files = if review.files > 0 { format!(" in {} changed file(s)", review.files) } else { String::new() };
    let left_out = match review.left_out.len() {
        0 => String::new(),
        n => format!(" {n} more were left out; --json says which and why."),
    };
    out.push_str(&format!("\n{count}{files}.{left_out}\n"));
    review.notes.iter().for_each(|note| out.push_str(&format!("{}\n", visible(note))));
    out
}

fn escaped(text: &str, property: bool) -> String {
    let text = visible(text).replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    if property { text.replace(':', "%3A").replace(',', "%2C") } else { text }
}

/// The remarks as commands that a GitHub workflow turns into annotations, which can mark columns.
pub fn annotations(review: &Review) -> String {
    let mut out = String::new();
    for remark in &review.remarks {
        let place = &remark.place;
        let level = if remark.severity <= Severity::High { "warning" } else { "notice" };
        let mut at = format!("file={}", escaped(&place.file, true));
        let mut said = remark.words.clone();
        if place.side == Side::New {
            at.push_str(&format!(",line={},endLine={}", place.line, place.end_line));
            if let Some((from, to)) = place.columns {
                at.push_str(&format!(",col={from},endColumn={to}"));
            }
        } else {
            // The numbers of removed lines mean nothing in the file as it is now.
            let code = place.columns.map_or_else(|| remark.code.trim().to_string(), |c| between(&remark.code, c));
            said = format!("Removed `{code}`: {said}");
        }
        if !remark.also.is_empty() {
            let places: Vec<String> = remark.also.iter().map(|p| p.words()).collect();
            said.push_str(&format!(" Also at {}.", places.join(", ")));
        }
        out.push_str(&format!("::{level} {at},title=chennai::{}\n", escaped(&said, false)));
    }
    out
}
