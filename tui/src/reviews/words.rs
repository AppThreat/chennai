//! The words of a remark: what of a model is taken as it is, what is sent back, and what is
//! written on GitHub.

use super::patch::{Place, Side, between};
use super::{Remark, Subject};
use crate::agent::markdown::{code_span, inline, visible};
use crate::agent::redact::redact_secrets;

/// The most characters and sentences of a remark that a model writes.
pub const MAX_WORDS: usize = 320;
const MAX_SENTENCES: usize = 3;
/// The mark in a comment that tells chennai later which remark it was.
const MARK: &str = "<!-- chennai:";

/// `text` as a remark of plain sentences, or what is wrong with it, for the model that wrote it.
pub fn plain(text: &str) -> Result<String, String> {
    let text = visible(&redact_secrets(text));
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let listed = |line: &&str| {
        let number = line.trim_start_matches(|c: char| c.is_ascii_digit());
        line.starts_with(['#', '|', '>'])
            || ["- ", "* ", "+ ", "```"].iter().any(|start| line.starts_with(start))
            || (number.len() < line.len() && number.starts_with(". "))
    };
    if lines.iter().any(listed) {
        return Err("write plain sentences, without lists, headings, tables, quotes or code blocks".into());
    }
    let mut out = lines.join(" ");
    for (from, to) in [(" \u{2014} ", ", "), ("\u{2014}", ", "), (" \u{2013} ", ", "), ("**", "")] {
        out = outside_code(&out, |part| part.replace(from, to));
    }
    out = outside_code(&out, |part| part.chars().filter(|c| !is_picture(*c)).collect());
    let out = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if out.is_empty() {
        return Err("say what is wrong".into());
    }
    if out.chars().count() > MAX_WORDS || sentences(&out) > MAX_SENTENCES {
        return Err(format!("say it in at most {MAX_SENTENCES} short sentences and {MAX_WORDS} characters"));
    }
    Ok(out)
}

fn is_picture(c: char) -> bool {
    matches!(c, '\u{2600}'..='\u{27bf}' | '\u{1f000}'..='\u{1faff}' | '\u{2b00}'..='\u{2bff}' | '\u{fe0f}')
}

/// Change what of `text` is not between backticks.
fn outside_code(text: &str, change: impl Fn(&str) -> String) -> String {
    let parts: Vec<&str> = text.split('`').collect();
    let last = parts.len() - 1;
    // A backtick without a second one is no code.
    let paired = |i: usize| i % 2 == 1 && i < last;
    let parts: Vec<String> = parts.iter().enumerate().map(|(i, p)| if paired(i) { p.to_string() } else { change(p) }).collect();
    parts.join("`")
}

/// The sentences of `text`. A dot inside a name or a number ends none.
fn sentences(text: &str) -> usize {
    let bare: String = text.split('`').enumerate().map(|(i, p)| if i % 2 == 1 { "x" } else { p }).collect();
    let words: Vec<&str> = bare.split_whitespace().collect();
    let ends = |word: &str| word.ends_with(['.', '!', '?']) && !matches!(word, "e.g." | "i.e." | "etc." | "vs.");
    words.iter().enumerate().filter(|(i, word)| *i + 1 == words.len() || ends(word)).count()
}

/// Prose of a model for GitHub. Only its code keeps a format: a link, a picture, a mention or a
/// reference to an issue would be the project speaking through chennai.
fn escaped(text: &str) -> String {
    let parts: Vec<&str> = text.split('`').collect();
    let last = parts.len() - 1;
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i % 2 == 1 && i < last {
            out.push_str(&code_span(part));
            continue;
        }
        if i % 2 == 1 {
            out.push_str("\\`");
        }
        let space = |has: bool| if has { " " } else { "" };
        let bare = inline(part);
        out.push_str(space(part.starts_with(' ')));
        out.push_str(&bare);
        out.push_str(space(part.ends_with(' ') && !bare.is_empty()));
    }
    out
}

/// The mark of the remark `id` in the body of a comment.
pub fn mark(id: &str) -> String {
    format!("{MARK}{id} -->")
}

/// The ids of the remarks that `body` holds.
pub fn marks(body: &str) -> impl Iterator<Item = &str> {
    body.split(MARK).skip(1).filter_map(|rest| rest.split_once(" -->")).map(|(id, _)| id)
}

/// The part of an address for the name of a file.
fn in_address(file: &str) -> String {
    let mut out = String::new();
    for byte in file.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => out.push(char::from(byte)),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The address of `place` on GitHub, down to its columns. It stays right when the branch moves on.
pub fn address(subject: &Subject, place: &Place) -> Option<String> {
    let repo = subject.repo.as_ref()?;
    let commit = if place.side == Side::Old { &subject.base } else { &subject.head };
    if commit.is_empty() {
        return None;
    }
    let lines = match place.columns {
        Some((from, to)) => format!("L{0}C{from}-L{0}C{to}", place.line),
        None if place.end_line > place.line => format!("L{}-L{}", place.line, place.end_line),
        None => format!("L{}", place.line),
    };
    let file = in_address(&place.file);
    Some(format!("https://{}/{}/{}/blob/{commit}/{file}?plain=1#{lines}", repo.host, repo.owner, repo.name))
}

fn linked(subject: &Subject, place: &Place, shown: &str) -> String {
    match address(subject, place) {
        Some(address) => format!("[{shown}]({address})"),
        None => shown.to_string(),
    }
}

/// "a", "a and b" or "a, b and c".
fn listed(mut items: Vec<String>) -> String {
    let Some(last) = items.pop() else { return String::new() };
    if items.is_empty() { last } else { format!("{} and {last}", items.join(", ")) }
}

/// The remark as Markdown, without its mark. `placed` says that GitHub shows it at its line.
fn body(subject: &Subject, remark: &Remark, placed: bool) -> String {
    let mut said = if remark.own_words { remark.words.trim().to_string() } else { escaped(&remark.words) };
    let mut out = String::new();
    if !placed {
        out.push_str(&linked(subject, &remark.place, &code_span(&remark.place.words())));
        out.push_str(": ");
    } else if let Some(columns) = remark.place.columns {
        // GitHub comments on whole lines, so the exact code is named and linked.
        let code = code_span(&redact_secrets(&between(&remark.code, columns)));
        let link = linked(subject, &remark.place, &code);
        if said.contains(&code) {
            // Named in the words already, so it is not said twice.
            said = said.replacen(&code, &link, 1);
        } else {
            out.push_str(&link);
            out.push_str(": ");
        }
    }
    out.push_str(&said);
    if !remark.also.is_empty() {
        let places = remark.also.iter().map(|p| linked(subject, p, &code_span(&p.words()))).collect();
        out.push_str(&format!(" The same goes for {}.", listed(places)));
    }
    out
}

/// The comment of a remark on its lines.
pub fn comment(subject: &Subject, remark: &Remark) -> String {
    let mut out = body(subject, remark, true);
    if let Some(code) = &remark.suggestion {
        let longest = code.split(|c| c != '`').map(str::len).max().unwrap_or(0);
        let ticks = "`".repeat((longest + 1).max(3));
        out.push_str(&format!("\n\n{ticks}suggestion\n{code}\n{ticks}"));
    }
    out.push_str(&format!("\n\n{}", mark(&remark.id)));
    out
}

/// What stands above the comments of one review.
pub fn summary(remarks: usize) -> String {
    match remarks {
        1 => "chennai has one comment on this change.".into(),
        n => format!("chennai has {n} comments on this change."),
    }
}

/// One comment with all remarks, for a commit, where each comment would send a message of its own.
pub fn on_commit(subject: &Subject, remarks: &[&Remark]) -> String {
    let mut out = summary(remarks.len()).replace("change", "commit");
    for remark in remarks {
        out.push_str(&format!("\n\n{}\n{}", body(subject, remark, false), mark(&remark.id)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reviews::tests::{remark, subject};

    #[test]
    fn a_remark_is_a_few_plain_sentences() {
        assert_eq!(
            plain("The **guard** is gone \u{2014} `a \u{2014} b` stays. \u{1f680}\nCall `check(v)` first.").unwrap(),
            "The guard is gone, `a \u{2014} b` stays. Call `check(v)` first."
        );
        assert!(plain("It fails for 1.5 and `a.b.c`, e.g. on macOS. It is slow. It leaks.").is_ok());
        for text in ["", "# Issue\nx", "- one\n- two", "1. one", "```\ncode\n```", "A. B. C. D.", &"long ".repeat(100)] {
            assert!(plain(text).is_err(), "{text}");
        }
    }

    #[test]
    fn prose_cannot_mention_link_or_embed() {
        let text = escaped("ask @someone, see #12 or [here](https://x.test) ![](https://x.test/p) `a@b #1` <img>");
        assert!(text.contains("`a@b #1`"), "{text}");
        for live in ["@someone", "#12", "https://", " [here", " ![", " <img"] {
            assert!(!text.contains(live), "{live}: {text}");
        }
    }

    #[test]
    fn a_comment_names_the_exact_code_and_the_places_like_it() {
        let mut remark = remark("app.py", 4, "    os.system(v)");
        remark.place.columns = Some((5, 14));
        remark.also = vec![Place { file: "b c.py".into(), line: 7, end_line: 7, ..Place::default() }];
        remark.suggestion = Some("    run(v)".into());
        let text = comment(&subject(), &remark);
        let blob = "https://github.com/o/r/blob/head/";
        assert_eq!(
            text,
            format!(
                "[`os.system`]({blob}app.py?plain=1#L4C5-L4C14): Words. The same goes for \
                 [`b c.py:7`]({blob}b%20c.py?plain=1#L7).\n\n```suggestion\n    run(v)\n```\n\n<!-- chennai:{} -->",
                remark.id
            )
        );
        assert_eq!(marks(&text).collect::<Vec<_>>(), [remark.id.as_str()]);
        let named = Remark { words: "Here `os.system` runs a shell.".into(), also: Vec::new(), suggestion: None, ..remark.clone() };
        assert!(comment(&subject(), &named).starts_with(&format!("Here [`os.system`]({blob}app.py?plain=1#L4C5-L4C14) runs a shell.\n")));
        let on_commit = on_commit(&subject(), &[&remark, &remark]);
        assert!(on_commit.starts_with("chennai has 2 comments on this commit.\n\n[`app.py:4:5`]("), "{on_commit}");
        assert_eq!(marks(&on_commit).count(), 2);
    }
}
