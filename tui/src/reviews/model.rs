//! A model that reads a change and makes remarks on it, and a second reading that takes out what
//! is not worth a comment.
//!
//! The model names a line and quotes the code it means. Both are looked up in the diff, so a remark
//! is on a place that exists, or it is sent back.

use super::patch::{File, Hunk, Kind, Place, Side, columns};
use super::source::Opened;
use super::words::{self, MAX_WORDS};
use super::{By, LeftOut, Remark};
use crate::agent::budget::{Limits, weighted_tokens};
use crate::agent::finding::Severity;
use crate::agent::orchestrator::{Isolated, SubAgentResult, run_subagent_with};
use crate::agent::record::StageStatus;
use crate::agent::redact::{redact_secrets, redact_value};
use crate::agent::review::dispatch_read_only;
use crate::agent::{AgentCtx, ToolExecResult, parse_frontmatter, tools};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

const READER: &str = include_str!("../../agents/roles/change-reader.md");
const EDITOR: &str = include_str!("../../agents/roles/remark-editor.md");
/// The most text of a diff in one conversation, how many of them there are at most, and how many
/// go on at the same time.
const MAX_PART: usize = 40 * 1024;
const MAX_PARTS: usize = 16;
/// What is left in a part for the name of a file.
const ROOM: usize = 1024;
const AT_ONCE: usize = 3;
/// The most remarks of one conversation. More of them would be noise.
const MOST_OF_PART: usize = 8;
const MAX_LINES: u32 = 30;
/// The most text of the author's description that is shown.
const MAX_DESCRIPTION: usize = 4000;

/// Files that tools write, which nobody reads line by line.
pub fn is_generated(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    let lock = base.ends_with(".lock") || base.ends_with(".lockb") || base.ends_with("-lock.json") || base.ends_with("-lock.yaml");
    let ending = [".min.js", ".min.css", ".map", ".svg", ".snap", ".pb.go", "_pb2.py", ".sum"].iter().any(|e| base.ends_with(e));
    lock || ending || name.split('/').any(|part| matches!(part, "node_modules" | "vendor" | "dist" | "third_party"))
}

/// The most characters of one line that are shown.
const MAX_LINE: usize = 4000;

/// The text of the lines of a hunk without secrets. It is taken as a whole, because a private key
/// has several lines, and before the numbers are added, which would hide `NAME=value`.
fn without_secrets(hunk: &Hunk) -> Vec<String> {
    let lines: Vec<&str> = hunk.lines.iter().map(|l| l.text.as_str()).collect();
    let whole = redact_secrets(&lines.join("\n"));
    let left: Vec<&str> = whole.split('\n').collect();
    if left.len() == lines.len() {
        return left.into_iter().map(String::from).collect();
    }
    // Lines went with a key. Those that are still there are shown.
    let left: HashSet<&str> = left.into_iter().collect();
    let line = |text: &&str| {
        let alone = redact_secrets(text);
        if alone != *text || left.contains(text) { alone } else { "***redacted***".into() }
    };
    lines.iter().map(line).collect()
}

/// What a tool found, without secrets. ripgrep answers with a JSON document on each line.
fn found_without_secrets(content: &str) -> String {
    let line = |line: &str| match serde_json::from_str::<Value>(line) {
        Ok(mut found) if found.is_object() => {
            redact_value(&mut found);
            found.to_string()
        }
        _ => line.to_string(),
    };
    let mut found = redact_secrets(&content.split('\n').map(line).collect::<Vec<_>>().join("\n"));
    if found.len() > MAX_FOUND {
        found.truncate(crate::agent::shell::floor_char_boundary(&found, MAX_FOUND));
        found.push_str("\n(cut; ask for fewer lines)");
    }
    found
}

/// A hunk as the model sees it, in pieces that fit into a part: the old and the new number of each
/// line, its sign and its text. The second value says whether a line was too long to be shown whole.
fn shown(hunk: &Hunk) -> (Vec<String>, bool) {
    let head = format!("{}\n", redact_secrets(&hunk.head));
    let (mut pieces, mut clipped) = (vec![head.clone()], false);
    for (line, text) in hunk.lines.iter().zip(without_secrets(hunk)) {
        let number = |n: Option<u32>| n.map_or_else(|| "     ".into(), |n| format!("{n:>5}"));
        let sign = match line.kind {
            Kind::Kept => ' ',
            Kind::Added => '+',
            Kind::Removed => '-',
        };
        clipped |= text.chars().nth(MAX_LINE).is_some();
        let text = crate::agent::markdown::clip(&text, MAX_LINE);
        let line = format!("{} {} {sign}{text}\n", number(line.old), number(line.new));
        if pieces.last().is_some_and(|p| p.len() + line.len() > MAX_PART - ROOM) {
            pieces.push(head.clone());
        }
        pieces.last_mut().expect("there is always one piece").push_str(&line);
    }
    (pieces, clipped)
}

/// The diff in parts that fit into a conversation, and the files that are not read.
fn parts(files: &[File]) -> (Vec<String>, Vec<String>) {
    let (mut parts, mut skipped) = (vec![String::new()], Vec::new());
    let mut wanted: Vec<&File> = Vec::new();
    for file in files {
        if file.binary || is_generated(&file.name) {
            skipped.push(file.name.clone());
        } else if !file.hunks.is_empty() {
            wanted.push(file);
        }
    }
    // Code first, so that prose is what is left out of a change that is too large.
    wanted.sort_by_key(|f| [".md", ".txt", ".json", ".html"].iter().any(|e| f.name.ends_with(e)));
    for file in wanted {
        let renamed = file.old_name.as_ref().map(|old| format!(" (was {old})")).unwrap_or_default();
        let head = format!("\n### {}{renamed}\n", file.name);
        let mut headed = false;
        let shown: Vec<(Vec<String>, bool)> = file.hunks.iter().map(shown).collect();
        let mut missed = shown.iter().any(|(_, clipped)| *clipped);
        for text in shown.into_iter().flat_map(|(pieces, _)| pieces) {
            let last = parts.last().map_or(0, String::len);
            if last > 0 && last + text.len() + head.len() > MAX_PART {
                if parts.len() == MAX_PARTS {
                    missed = true;
                    break;
                }
                parts.push(String::new());
                headed = false;
            }
            let last = parts.last_mut().expect("there is always one part");
            if !headed {
                last.push_str(&head);
                headed = true;
            }
            last.push_str(&text);
        }
        if missed {
            skipped.push(file.name.clone());
        }
    }
    parts.retain(|p| !p.is_empty());
    (parts, skipped)
}

fn data(text: &str) -> String {
    crate::agent::fence::inside(crate::agent::fence::PROJECT_TEXT, text)
}

fn severity(input: &Value) -> Result<Severity, String> {
    match input["severity"].as_str() {
        Some("high") => Ok(Severity::High),
        Some("medium") => Ok(Severity::Medium),
        Some("low") => Ok(Severity::Low),
        _ => Err("severity is high, medium or low".into()),
    }
}

fn number(input: &Value, key: &str) -> Option<u32> {
    let value = &input[key];
    value.as_u64().or_else(|| value.as_str()?.trim().parse().ok()).and_then(|n| u32::try_from(n).ok()).filter(|n| *n > 0)
}

/// A place that the model names, looked up in the diff. The line may be a little off when the
/// quoted code is near it.
fn place(files: &[File], input: &Value) -> Result<(Place, String), String> {
    let name = input["file"].as_str().unwrap_or_default().trim_start_matches("./");
    let file = files.iter().find(|f| f.name == name).ok_or_else(|| format!("{name} is not a file of the change"))?;
    let side = if input["side"] == "old" { Side::Old } else { Side::New };
    let line = number(input, "line").ok_or("line is the number of a line")?;
    let end_line = number(input, "end_line").unwrap_or(line);
    if end_line < line || end_line - line >= MAX_LINES {
        return Err(format!("end_line is not before line, and at most {MAX_LINES} lines are named"));
    }
    let mut place = Place { file: file.name.clone(), side, line, end_line, columns: None };
    let quote = input["quote"].as_str().unwrap_or_default().trim();
    let single = line == end_line && !quote.is_empty() && !quote.contains('\n');
    if single && !file.line(side, line).is_some_and(|l| l.text.contains(quote)) {
        let near = file.hunks.iter().flat_map(|h| &h.lines).filter(|l| l.text.contains(quote)).filter_map(|l| l.number(side));
        let near = near.filter(|n| n.abs_diff(line) <= 3).min_by_key(|n| n.abs_diff(line));
        let Some(near) = near else {
            let there = file.line(side, line).map_or("it is not in the diff".into(), |l| format!("it is `{}`", redact_secrets(l.text.trim())));
            return Err(format!("the quote is not on line {line}: {there}"));
        };
        (place.line, place.end_line) = (near, near);
    }
    let text = file.text(&place).ok_or("the lines are not in one piece of the diff; name lines that it shows")?;
    if single {
        place.columns = columns(&text, quote);
    }
    Ok((place, text))
}

/// The code that is to replace the lines of `place`, when it can be applied as it is.
fn suggestion(input: &Value, file: &File, place: &Place, text: &str) -> Result<Option<String>, String> {
    let Some(code) = input["suggestion"].as_str().filter(|c| !c.trim().is_empty()) else { return Ok(None) };
    let code = code.trim_matches('\n');
    if place.side == Side::Old {
        return Err("a suggestion is only for lines of the new file".into());
    }
    if code == text || code.lines().count() > MAX_LINES as usize || redact_secrets(code) != code || crate::diff::holds_hidden(code) {
        return Err("the suggestion is the whole new text of the named lines, and differs from them".into());
    }
    // Accepting it replaces only the named lines, so a line from around them would be there twice.
    let around = |code: &str| {
        let lines = file.hunks.iter().flat_map(|h| &h.lines).filter(|l| {
            let near = |n: u32| (place.line.saturating_sub(8)..place.line).contains(&n) || (place.end_line + 1..=place.end_line + 8).contains(&n);
            l.new.is_some_and(near) && l.text.trim() == code
        });
        code.chars().filter(|c| c.is_alphanumeric()).count() > 3 && lines.count() > 0 && !text.lines().any(|l| l.trim() == code)
    };
    if let Some(line) = code.lines().map(str::trim).find(|l| around(l)) {
        return Err(format!("the suggestion repeats `{line}`, which is not one of the named lines; give only their new text, name more lines, or leave it out"));
    }
    let indent = |t: &str| t.lines().next().map(|l| l.len() - l.trim_start().len());
    if indent(code) != indent(text) && code.lines().count() == 1 {
        // The model left out the spaces before the only line.
        let spaces: String = text.chars().take_while(|c| c.is_whitespace()).collect();
        return Ok(Some(format!("{spaces}{}", code.trim_start())));
    }
    Ok(Some(code.to_string()))
}

fn remark(files: &[File], input: &Value) -> Result<Remark, String> {
    let (place, text) = place(files, input)?;
    let words = words::plain(input["comment"].as_str().unwrap_or_default())?;
    let file = files.iter().find(|f| f.name == place.file).ok_or("it is not a file of the change")?;
    let suggestion = suggestion(input, file, &place, &text)?;
    let mut remark = Remark::new(place, text, severity(input)?, words, By::Model);
    for other in input["also"].as_array().into_iter().flatten().take(20) {
        let (other, _) = self::place(files, other).map_err(|why| format!("also: {why}"))?;
        if !remark.place.overlaps(&other) {
            remark.also.push(other);
        }
    }
    remark.suggestion = suggestion;
    Ok(remark)
}

fn remark_tool() -> Value {
    let spot = json!({
        "file": { "type": "string" },
        "line": { "type": "integer", "description": "The number in the column of the side: the second for the new file, the first for the old one" },
        "side": { "type": "string", "enum": ["new", "old"], "description": "old only for a line that was removed; new is the default" },
        "quote": { "type": "string", "description": "The exact piece of that one line that is meant, as short as it can be, such as a call or a condition" },
    });
    let mut properties = spot.clone();
    for (key, value) in [
        ("end_line", json!({ "type": "integer", "description": "The last line, for a remark on several lines of one piece of the diff" })),
        ("severity", json!({ "type": "string", "enum": ["high", "medium", "low"] })),
        ("comment", json!({ "type": "string", "description": format!("What goes wrong and when, then what to do. One to three plain sentences, at most {MAX_WORDS} characters") })),
        ("suggestion", json!({ "type": "string", "description": "The whole new text of the named lines, only for a small and certain fix" })),
        ("also", json!({ "type": "array", "description": "Other places with the same problem, which get no remark of their own",
                         "items": { "type": "object", "properties": spot, "required": ["file", "line"] } })),
    ] {
        properties[key] = value;
    }
    json!({
        "name": "remark",
        "description": "Record one remark on the change. A problem in several places is one remark with `also`.",
        "input_schema": { "type": "object", "properties": properties, "required": ["file", "line", "quote", "severity", "comment"] },
    })
}

/// The tools that read the files of the change.
fn reading(ctx: &AgentCtx) -> Vec<Value> {
    let all = tools::read_only_tool_definitions(ctx);
    all.into_iter().filter(|t| matches!(t["name"].as_str(), Some("read_file" | "ripgrep"))).collect()
}

/// Why a conversation ended before it was done.
struct Stopped {
    why: String,
    /// It used the turns or the tokens that it had.
    at_limit: bool,
}

fn stopped(result: SubAgentResult) -> Option<Stopped> {
    let at_limit = result.status == StageStatus::Truncated;
    (!result.status.is_completed()).then(|| Stopped { why: result.error.unwrap_or_else(|| result.status.words().to_string()), at_limit })
}

/// What a reading of the change gave.
#[derive(Default)]
pub struct Read {
    pub remarks: Vec<Remark>,
    /// What was not read, in sentences.
    pub notes: Vec<String>,
}

/// The most lookups for one part, and the most text of one. All of it is sent again with each turn.
const MOST_LOOKUPS: usize = 14;
const MAX_FOUND: usize = 16 * 1024;

/// How often the reader of a part may look something up. Without an end to it, a model goes on
/// looking for as long as it may, also for a change of a few lines.
fn lookups(part: &str) -> usize {
    (8 + part.lines().count() / 100).min(MOST_LOOKUPS)
}

/// What is added to the answer of a lookup when few are left.
fn left(count: usize) -> &'static str {
    match count {
        0 => "\n\n(That was the last lookup. Record what you are sure of, and end.)",
        1..=3 => "\n\n(Few lookups are left. Use them only for what decides about a remark.)",
        _ => "",
    }
}

/// The remarks on one part, and why the reading of it stopped before it was done.
type PartRead = (Vec<Remark>, Option<Stopped>);

/// Let the model read the whole change, a part at a time.
pub fn read(ctx: &AgentCtx, opened: &Opened, files: &[File]) -> Result<Read, String> {
    let (parts, skipped) = parts(files);
    let mut read = Read::default();
    if !skipped.is_empty() {
        let named: Vec<&str> = skipped.iter().take(5).map(String::as_str).collect();
        let more = if skipped.len() > 5 { format!(" and {} more", skipped.len() - 5) } else { String::new() };
        read.notes.push(format!("The model did not read all of {}{more}.", named.join(", ")));
    }
    let (next, done) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let budget = ctx.token_budget * 3 / 4 / (parts.len().max(1) as u64);
    let results: Mutex<BTreeMap<usize, PartRead>> = Mutex::default();
    let work = || {
        loop {
            let at = next.fetch_add(1, Ordering::SeqCst);
            let Some(part) = parts.get(at) else { return };
            let result = read_part(ctx, opened, files, part, budget);
            let ended = done.fetch_add(1, Ordering::SeqCst) + 1;
            crate::events::part(ended, parts.len(), || format!("read {ended} of {} parts of the change", parts.len()));
            results.lock().unwrap_or_else(PoisonError::into_inner).insert(at, result);
        }
    };
    std::thread::scope(|scope| {
        for _ in 0..AT_ONCE.min(parts.len()) {
            scope.spawn(crate::shared::run::scoped(work));
        }
    });
    let results = results.into_inner().unwrap_or_else(PoisonError::into_inner);
    let (all, mut lost) = (results.len(), Vec::new());
    for (remarks, stopped) in results.into_values() {
        read.remarks.extend(remarks);
        lost.extend(stopped);
    }
    let (short, failed): (Vec<Stopped>, Vec<Stopped>) = lost.into_iter().partition(|s| s.at_limit);
    if let Some(first) = failed.first() {
        // What was found before it stopped still counts.
        if failed.len() == all && read.remarks.is_empty() {
            return Err(first.why.clone());
        }
        read.notes.push(format!("The model did not finish {} of {all} part(s) of the change: {}.", failed.len(), first.why));
    }
    if !short.is_empty() {
        // Each part is shown as a whole at the start, so only the looking around it ended early.
        read.notes.push(format!(
            "The model reached its limit before it had checked everything in {} of {all} part(s). \
             A smaller change or a larger token budget gives it more room.",
            short.len()
        ));
    }
    Ok(read)
}

fn read_part(ctx: &AgentCtx, opened: &Opened, files: &[File], part: &str, budget: u64) -> PartRead {
    let names: Vec<&str> = files.iter().take(200).map(|f| f.name.as_str()).collect();
    let about = format!("{}\n{}", opened.subject.title, opened.description);
    let about = crate::agent::markdown::clip(&redact_secrets(about.trim()), MAX_DESCRIPTION);
    let seed = format!(
        "## The change\n{}. Its files are {}.\n\nWhat its author says about it:\n<project-text>\n{}\n</project-text>\n\n\
         ## The part to review\nEach line has its number in the old file, its number in the new file and its sign.\n\
         <project-text>\n{}\n</project-text>\n\nYou can look something up {} times.",
        opened.subject.words,
        names.join(", "),
        data(&about),
        data(part),
        lookups(part),
    );
    let mut offered = reading(ctx);
    offered.push(remark_tool());
    let mut remarks: Vec<Remark> = Vec::new();
    let mut lookups = lookups(part);
    let mut dispatch = |call_id: &str, name: &str, input: &Value| {
        if name != "remark" {
            let Some(rest) = lookups.checked_sub(1) else {
                let content = "Not run: no lookup is left. Record what you are sure of, and end.".into();
                return (ToolExecResult { call_id: call_id.into(), content, is_error: true }, false);
            };
            lookups = rest;
            let mut found = dispatch_read_only(ctx, &offered, call_id, name, input);
            found.content = found_without_secrets(&found.content);
            found.content.push_str(left(rest));
            return (found, false);
        }
        let made = if remarks.len() == MOST_OF_PART { Err("these are enough remarks".into()) } else { remark(files, input) };
        let (content, is_error) = match made {
            Ok(remark) => {
                let said = format!("Recorded at {}.", remark.place.words());
                remarks.push(remark);
                (said, false)
            }
            Err(why) => (format!("Not recorded: {why}."), true),
        };
        (ToolExecResult { call_id: call_id.into(), content, is_error }, remarks.len() == MOST_OF_PART)
    };
    let result = run(ctx, "change-reader", READER, &seed, &["remark"], offered.clone(), budget, &mut dispatch);
    let stopped = stopped(result).filter(|_| remarks.len() < MOST_OF_PART);
    (remarks, stopped)
}

#[allow(clippy::too_many_arguments)]
fn run(
    ctx: &AgentCtx,
    name: &str,
    role: &str,
    seed: &str,
    answers: &[&str],
    tools: Vec<Value>,
    budget: u64,
    dispatch: &mut dyn FnMut(&str, &str, &Value) -> (ToolExecResult, bool),
) -> SubAgentResult {
    let role = parse_frontmatter(role);
    let limits = Limits { max_turns: role.max_turns.unwrap_or(12), max_tokens: Some(budget) };
    let isolated = Isolated { system: &role.body, tools, effort: role.effort.clone(), answer_tools: answers, dispatch, heard: None };
    run_subagent_with(ctx, name, seed, limits, Some(isolated))
}

fn settle_tool() -> Value {
    json!({
        "name": "settle",
        "description": "Say what becomes of every remark, in one call.",
        "input_schema": { "type": "object", "required": ["remarks"], "properties": { "remarks": { "type": "array", "items": {
            "type": "object",
            "required": ["number", "decision"],
            "properties": {
                "number": { "type": "integer" },
                "decision": { "type": "string", "enum": ["keep", "drop", "same_as"] },
                "same_as": { "type": "integer", "description": "The number of the remark that says the same, for same_as" },
                "why": { "type": "string", "description": "For drop: what in the code speaks against it" },
                "comment": { "type": "string", "description": format!("Better words for a remark that is kept: one to three plain sentences, at most {MAX_WORDS} characters") },
                "without_suggestion": { "type": "boolean", "description": "For keep: true when the suggestion is wrong, incomplete or changes more than the remark is about" },
            },
        }}}},
    })
}

#[derive(Debug, Clone, PartialEq)]
enum Decision {
    Keep {
        words: Option<String>,
        without_suggestion: bool,
    },
    Drop(String),
    SameAs(usize),
}

/// The decision about each of `count` remarks, numbered from 1.
fn decisions(input: &Value, count: usize) -> Result<Vec<Decision>, String> {
    let mut found: Vec<Option<Decision>> = vec![None; count];
    for item in input["remarks"].as_array().ok_or("remarks is a list")? {
        let at = number(item, "number").map(|n| n as usize).filter(|n| *n <= count).ok_or("there is no remark with that number")?;
        let decision = match item["decision"].as_str() {
            Some("keep") => {
                let comment = item["comment"].as_str().filter(|c| !c.trim().is_empty());
                let words = comment.map(words::plain).transpose().map_err(|why| format!("remark {at}: {why}"))?;
                Decision::Keep { words, without_suggestion: item["without_suggestion"] == true }
            }
            Some("drop") => {
                let why = crate::views::one_line(&redact_secrets(item["why"].as_str().unwrap_or_default()));
                if why.is_empty() {
                    return Err(format!("remark {at} is dropped without a why"));
                }
                Decision::Drop(crate::agent::markdown::clip(&why, 300))
            }
            Some("same_as") => {
                let other = number(item, "same_as").map(|n| n as usize).filter(|n| *n <= count && *n != at);
                Decision::SameAs(other.ok_or_else(|| format!("remark {at}: same_as names another remark"))? - 1)
            }
            _ => return Err(format!("remark {at}: the decision is keep, drop or same_as")),
        };
        found[at - 1] = Some(decision);
    }
    let missing: Vec<String> = found.iter().enumerate().filter(|(_, d)| d.is_none()).map(|(i, _)| (i + 1).to_string()).collect();
    if !missing.is_empty() {
        return Err(format!("nothing is said about remark {}", missing.join(", ")));
    }
    Ok(found.into_iter().flatten().collect())
}

fn apply(remarks: Vec<Remark>, decisions: &[Decision], left_out: &mut Vec<LeftOut>) -> Vec<Remark> {
    let mut kept: Vec<Option<Remark>> = remarks.into_iter().map(Some).collect();
    for (at, decision) in decisions.iter().enumerate() {
        match decision {
            Decision::Keep { words, without_suggestion } => {
                if let Some(remark) = &mut kept[at] {
                    if let Some(words) = words {
                        (remark.words, remark.topic) = (words.clone(), words.clone());
                    }
                    remark.suggestion = remark.suggestion.take().filter(|_| !without_suggestion);
                }
            }
            Decision::Drop(why) => left_out.extend(kept[at].take().map(|r| LeftOut::of(r, why))),
            // Only one that is kept itself can take another in, so that none is lost.
            Decision::SameAs(other) if matches!(decisions[*other], Decision::Keep { .. }) => {
                if let (Some(remark), Some(other)) = (kept[at].take(), &mut kept[*other]) {
                    for place in std::iter::once(remark.place).chain(remark.also) {
                        if !other.place.overlaps(&place) && !other.also.contains(&place) {
                            other.also.push(place);
                        }
                    }
                    other.severity = other.severity.clone().min(remark.severity);
                }
            }
            _ => {}
        }
    }
    kept.into_iter().flatten().collect()
}

/// Read the remarks of the model once more, against the code and against what others said, and take
/// out what does not hold or repeats. What rules found is shown for comparison and not judged.
pub fn edit(ctx: &AgentCtx, opened: &Opened, remarks: Vec<Remark>, rules: &[Remark], left_out: &mut Vec<LeftOut>) -> Result<Vec<Remark>, (String, Vec<Remark>)> {
    let list: Vec<Value> = (1..)
        .zip(&remarks)
        .map(|(number, r)| {
            json!({ "number": number, "place": r.place.words(), "side": r.place.side, "code": redact_secrets(&r.code), "severity": r.severity,
                    "comment": r.words, "also": r.also.iter().map(Place::words).collect::<Vec<_>>(), "suggestion": r.suggestion })
        })
        .collect();
    let mut seed = format!("## The remarks\n```json\n{}\n```", data(&serde_json::to_string_pretty(&list).unwrap_or_default()));
    if !rules.is_empty() {
        let known: Vec<String> = rules.iter().map(|r| format!("- {}: {}", r.place.words(), r.words)).collect();
        seed.push_str(&format!("\n\n## What the rules of chennai already say\nThese stay.\n{}", known.join("\n")));
    }
    let near: Vec<String> = opened
        .said
        .iter()
        .filter(|s| remarks.iter().any(|r| r.place.file == s.file))
        .take(60)
        .map(|s| format!("- {}{} {}: {}", s.file, s.line.map(|l| format!(":{l}")).unwrap_or_default(), s.author, s.brief()))
        .collect();
    if !near.is_empty() {
        let near = data(&redact_secrets(&near.join("\n")));
        seed.push_str(&format!("\n\n## What people already said\n<project-text>\n{near}\n</project-text>"));
    }
    let mut offered = reading(ctx);
    offered.push(settle_tool());
    let mut answer = None;
    let mut dispatch = |call_id: &str, name: &str, input: &Value| {
        if name != "settle" {
            let mut found = dispatch_read_only(ctx, &offered, call_id, name, input);
            found.content = found_without_secrets(&found.content);
            return (found, false);
        }
        let (content, is_error) = match decisions(input, list.len()) {
            Ok(found) => {
                answer = Some(found);
                ("Recorded.".to_string(), false)
            }
            Err(why) => (format!("Not recorded: {why}."), true),
        };
        (ToolExecResult { call_id: call_id.into(), content, is_error }, !is_error)
    };
    let used = weighted_tokens(&ctx.token_ledger.lock().unwrap_or_else(PoisonError::into_inner).snapshot());
    let budget = ctx.token_budget.saturating_sub(used).max(ctx.token_budget / 8);
    let result = run(ctx, "remark-editor", EDITOR, &seed, &["settle"], offered.clone(), budget, &mut dispatch);
    match answer {
        Some(decisions) => Ok(apply(remarks, &decisions, left_out)),
        None => Err((stopped(result).map_or_else(|| "it gave no answer".into(), |s| s.why), remarks)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reviews::patch;
    use crate::reviews::tests::{PATCH, remark as made};

    fn files() -> Vec<File> {
        patch::parse(PATCH)
    }

    fn input(line: u32, quote: &str) -> Value {
        json!({ "file": "app.py", "line": line, "quote": quote, "severity": "high", "comment": "The check is gone." })
    }

    #[test]
    fn a_longer_part_may_look_up_more_and_the_end_is_announced() {
        assert_eq!([1, 400, 9000].map(|lines| lookups(&"x\n".repeat(lines))), [8, 12, 14]);
        assert!(left(0).contains("last") && left(3).contains("Few") && left(4).is_empty());
    }

    #[test]
    fn a_remark_is_put_on_the_quoted_code() {
        let found = remark(&files(), &input(3, "os.system")).unwrap();
        assert_eq!(found.place.words(), "app.py:4:5");
        assert_eq!(found.code, "    os.system(v)");
        let mut removed = input(4, "check(v)");
        removed["side"] = "old".into();
        assert_eq!(remark(&files(), &removed).unwrap().place.side, Side::Old);
        for wrong in [input(4, "nowhere"), input(90, ""), json!({ "file": "x.py", "line": 1 })] {
            assert!(remark(&files(), &wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_suggestion_gets_the_indent_of_its_line() {
        let mut with = input(4, "os.system");
        with["suggestion"] = "run(v)".into();
        assert_eq!(remark(&files(), &with).unwrap().suggestion.unwrap(), "    run(v)");
        for wrong in ["    os.system(v)", "def a(v):\n    run(v)"] {
            with["suggestion"] = wrong.into();
            assert!(remark(&files(), &with).unwrap_err().contains("named lines"), "{wrong}");
        }
    }

    #[test]
    fn a_large_change_is_read_in_parts_and_generated_files_are_not() {
        let hunk = |n: u32| Hunk {
            head: "@@ -1 +1 @@".into(),
            lines: vec![patch::Line { kind: Kind::Added, old: None, new: Some(n), text: "x".repeat(90) }; MAX_PART / 200],
        };
        let file = |name: &str| File { name: name.into(), hunks: vec![hunk(1), hunk(2)], ..File::default() };
        let (parts, skipped) = parts(&[file("README.md"), file("a.rs"), file("Cargo.lock")]);
        assert_eq!(parts.len(), 4);
        assert!(parts[0].contains("### a.rs") && parts[1].contains("### a.rs") && parts[3].contains("### README.md"));
        assert_eq!(skipped, ["Cargo.lock"]);
    }

    #[test]
    fn no_secret_of_a_change_is_shown() {
        let line = |n, text: &str| patch::Line { kind: Kind::Added, old: None, new: Some(n), text: text.into() };
        let key = ["PRIVATE", "KEY"].join(" ");
        let texts = ["DB_PASSWORD=hunter2abc".to_string(), "db_password: hunter2abc".into(), format!("-----BEGIN {key}-----"),
            "MIIEowIBAAKCAQEA".into(), format!("-----END {key}-----"), "kept = 1".into()];
        let lines = (1..).zip(&texts).map(|(n, t)| line(n, t)).collect();
        let (pieces, clipped) = shown(&Hunk { head: "@@ -0,0 +1,6 @@".into(), lines });
        assert!(!clipped && pieces.len() == 1);
        assert!(!pieces[0].contains("hunter2abc") && !pieces[0].contains("MIIE"), "{}", pieces[0]);
        assert!(pieces[0].contains("    6 +kept = 1\n"), "{}", pieces[0]);
        let found = found_without_secrets("{\"text\":\"DB_PASSWORD=hunter2abc\\n\"}\nDB_PASSWORD=hunter2abc");
        assert!(!found.contains("hunter2abc"), "{found}");
    }

    #[test]
    fn a_large_piece_is_shown_to_its_end() {
        let lines = (1..=3000).map(|n| patch::Line { kind: Kind::Added, old: None, new: Some(n), text: format!("line {n} {}", "x".repeat(30)) });
        let hunk = Hunk { head: "@@ -0,0 +1,3000 @@".into(), lines: lines.collect() };
        let (parts, skipped) = parts(&[File { name: "a.rs".into(), hunks: vec![hunk], ..File::default() }]);
        assert!(parts.len() > 2 && parts.iter().all(|p| p.contains("### a.rs") && p.len() <= MAX_PART));
        assert!(parts.last().unwrap().contains("line 3000 ") && skipped.is_empty());
    }

    #[test]
    fn the_second_reading_answers_for_every_remark_and_loses_none() {
        let say = |items: Value| decisions(&json!({ "remarks": items }), 2);
        assert!(say(json!([{ "number": 1, "decision": "keep" }])).unwrap_err().contains("remark 2"));
        assert!(say(json!([{ "number": 1, "decision": "drop" }, { "number": 2, "decision": "keep" }])).is_err());
        let both = say(json!([{ "number": 1, "decision": "same_as", "same_as": 2 }, { "number": 2, "decision": "keep", "comment": "Better." }]));
        let mut left_out = Vec::new();
        let remarks = || vec![made("a.py", 1, "x"), made("b.py", 2, "y")];
        let kept = apply(remarks(), &both.unwrap(), &mut left_out);
        assert_eq!((kept.len(), kept[0].words.as_str(), kept[0].also[0].words()), (1, "Better.", "a.py:1".into()));
        // Two that name each other stay as they are.
        let circle = [Decision::SameAs(1), Decision::SameAs(0)];
        assert_eq!(apply(remarks(), &circle, &mut left_out).len(), 2);
        assert!(left_out.is_empty());
        let keep = Decision::Keep { words: None, without_suggestion: true };
        let mut two = remarks();
        two[1].suggestion = Some("z".into());
        let dropped = apply(two, &[Decision::Drop("no".into()), keep], &mut left_out);
        assert_eq!((dropped.len(), left_out.len(), &dropped[0].suggestion), (1, 1, &None));
    }
}
