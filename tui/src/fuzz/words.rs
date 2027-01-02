//! What every interface says about targets, runs and results, in one place so that they agree.

use super::{Found, NOT_ALLOWED, Run, State, Verdict, store};
use super::refute::Review;
use super::targets::Target;
use crate::agent::finding::Severity;
use crate::agent::markdown::visible;
use std::fmt::Write;
use std::path::Path;

/// The sentence that stands under every list of results.
pub const NOT_SAFE: &str = "A fuzz run shows defects and never that there are none.";

pub fn state(state: State) -> &'static str {
    match state {
        State::Building => "building",
        State::Checking => "checking valid files",
        State::Running => "running",
        State::Judging => "judging failures",
        State::Paused => "paused",
        State::Done => "done",
        State::Stopped => "stopped",
        State::Failed => "failed",
    }
}

pub fn verdict(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Confirmed => "confirmed",
        Verdict::Flaky => "flaky",
        Verdict::NotRepeated => "not repeated",
        Verdict::Candidate => "not judged",
    }
}

pub fn kind(kind: &str) -> &'static str {
    match kind {
        "panic" => "panic",
        "sanitizer" => "sanitizer report",
        "hang" => "hang",
        "memory" => "memory out of proportion",
        "writes" => "writes without a limit",
        "check" => "failed check",
        "lost_result" => "records lost without an error",
        "difference" => "different results",
        _ => "crash",
    }
}

/// What an attacker gets from it, without more than was shown.
pub fn effect(found: &Found) -> &'static str {
    match found.kind.as_str() {
        "sanitizer" | "crash" if found.corrupts_memory() => {
            "Memory is written or used where it must not be. What an attacker can make of that was not tested."
        }
        "sanitizer" if found.cwe == "CWE-125" => "Memory is read outside of its bounds, which can end the program or show what is there.",
        "check" => match found.cwe.as_str() {
            "CWE-1321" => "Every object of the program gets what the input names, which can switch off checks or change what other code does.",
            "CWE-78" => "Whoever writes the input chooses what is run.",
            "CWE-88" => "Whoever writes the input changes what a program does that is started.",
            "CWE-22" => "Whoever writes the input gets at files that are not meant.",
            "CWE-918" => "Whoever writes the input chooses who is asked over the network.",
            _ => "Something that the harness expects to hold does not.",
        },
        "sanitizer" | "crash" | "panic" => "The program ends, or the thread that reads the input does.",
        "hang" => "The program keeps a processor busy and does not come back.",
        "writes" => "A small input makes the program write until the disk is full, for itself and for everything beside it.",
        "memory" => "A small input takes so much memory that the program, or others beside it, can be ended.",
        "lost_result" if found.accepted == Some(false) => {
            "The tool that owns the format does not accept such a file, by the word of the case, so it matters where someone damages files on purpose."
        }
        "lost_result" if found.accepted == Some(true) => {
            "The tool that owns the format accepts such a file, by the word of the case, and whoever relies on the result does not learn that it is incomplete."
        }
        "lost_result" => "Whoever relies on the result does not learn that it is incomplete.",
        _ => "Two readers of the same input come to different results, so a check in one says nothing about the other.",
    }
}

/// High is kept for memory that is corrupted by input of others. A fuzz run never shows more.
pub fn severity(found: &Found, untrusted: bool) -> Severity {
    match found.kind.as_str() {
        _ if found.corrupts_memory() && untrusted => Severity::High,
        "check" if matches!(found.cwe.as_str(), "CWE-1321" | "CWE-78" | "CWE-88" | "CWE-22" | "CWE-918") => Severity::Medium,
        "lost_result" if found.accepted == Some(false) => Severity::Info,
        "lost_result" | "difference" | "check" => Severity::Low,
        _ => Severity::Medium,
    }
}

/// The severity of a result, by what its review says. Without one nothing is taken for granted.
pub fn rated(found: &Found) -> Severity {
    let least = severity(found, false);
    match &found.review {
        Some(review) if review.upheld() => severity(found, true),
        Some(review) if review.refuted() && least != Severity::Info => Severity::Low,
        _ => least,
    }
}

/// What a review came to, in a few words.
pub fn reviewed(review: &Review) -> String {
    match (review.verdict, review.ground) {
        (crate::agent::record::Verdict::Upheld, _) => "upheld".into(),
        (crate::agent::record::Verdict::Refuted, Some(ground)) => format!("refuted: {}", crate::agent::markdown::ground_words(ground)),
        (crate::agent::record::Verdict::Refuted, None) => "refuted".into(),
        (crate::agent::record::Verdict::NotAssessed, _) => "reviewed without an answer".into(),
    }
}

/// A title for a list: the kind and the place.
pub fn title(run: &Run, found: &Found) -> String {
    let place = found.place().map(|p| p.function.rsplit('/').next().unwrap_or(&p.function).to_string()).filter(|f| !f.is_empty());
    let name = Some(run.function.clone()).filter(|f| !f.is_empty()).unwrap_or_else(|| run.target.clone());
    let place = place.unwrap_or(name);
    let what = match found.kind.as_str() {
        "panic" => "Panic",
        "sanitizer" if found.corrupts_memory() => "Memory corruption",
        "sanitizer" => "Memory or arithmetic error",
        "hang" => "Hang",
        "memory" => "Memory out of proportion to the input",
        "writes" => "Writes without a limit",
        "check" => "Failed check",
        "lost_result" => "Records lost without an error",
        "difference" => "Different results",
        _ => "Crash",
    };
    let input = if found.accepted == Some(true) { "a valid" } else { "a damaged" };
    format!("{what} in {place} on {input} input")
}

pub fn where_is(found: &Found) -> String {
    found.place().map_or_else(String::new, |p| {
        let line = p.line.map_or(String::new(), |l| format!(":{l}"));
        let of = p.package.as_ref().map_or(String::new(), |package| format!(" of {package}"));
        format!("{}{line}{of}", p.file)
    })
}

/// The command that shows the failure again.
pub fn repeat_command(found: &Found) -> String {
    format!("chennai fuzz repeat {} --allow-fuzz", found.id)
}

pub fn count(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (at, c) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A number with its word, such as `1 valid file` and `3 valid files`.
pub fn many(number: u64, one: &str) -> String {
    format!("{} {one}{}", count(number), if number == 1 { "" } else { "s" })
}

pub fn time(seconds: u64) -> String {
    if seconds < 60 { format!("{seconds} s") } else { format!("{} min {:02} s", seconds / 60, seconds % 60) }
}

/// How much was tried, and what was not. It is part of every report, whatever was found.
pub fn coverage(run: &Run) -> Vec<String> {
    let mut out = Vec::new();
    let native = run.native.as_ref();
    out.push(format!(
        "{} inputs in {} of {}, with seed {}.",
        count(run.executions),
        time(run.seconds.saturating_sub(native.map_or(0, |n| n.seconds))),
        time(run.budget),
        run.seed
    ));
    if let Some(native) = native {
        let coverage = native.coverage.as_ref().map_or(String::new(), |c| format!(": {c}"));
        if native.executions == 0 {
            out.push(format!("{} ran for {} and ended at each failure before it counted its inputs.", native.name, time(native.seconds)));
        } else {
            out.push(format!(
                "{} ran {} more inputs in {}{coverage}. They do not come back with the seed, but those that fail are kept.",
                native.name,
                count(native.executions),
                time(native.seconds)
            ));
        }
    }
    let controls = run.cases.iter().filter(|c| c.control).count();
    let wrong: Vec<&str> = run.cases.iter().filter(|c| c.control && c.failed.is_some()).map(|c| c.name.as_str()).collect();
    if !wrong.is_empty() {
        out.push(format!("{} of {controls} valid files were not read, such as {}, so this target is not covered.", wrong.len(), visible(wrong[0])));
    } else if controls > 0 {
        out.push(format!("Valid files that were read: {controls}. Cases that were tried: {}.", run.cases.len() - controls));
    }
    if run.unstable > 0 {
        out.push(format!("{} failures happened only for several inputs together and were not kept.", run.unstable));
    }
    out.extend(run.notes.iter().map(|n| format!("{}.", capital(n).trim_end_matches('.'))));
    out
}

pub fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or(String::new(), |c| c.to_uppercase().collect::<String>() + chars.as_str())
}

/// The outcome in one line.
pub fn summary(run: &Run) -> String {
    let confirmed = run.confirmed().count();
    let more = run.results.iter().filter(|r| r.verdict == Verdict::Flaky).count();
    let flaky = if more > 0 { format!(", {more} flaky") } else { String::new() };
    match run.state {
        State::Done | State::Stopped if !run.covered() => "not covered".into(),
        State::Done | State::Stopped if confirmed + more == 0 => "no failure found".into(),
        State::Done | State::Stopped => {
            let refuted = run.confirmed().filter(|f| f.review.as_ref().is_some_and(Review::refuted)).count();
            let open = super::refute::open(run);
            let refuted = if refuted > 0 { format!(", {refuted} refuted") } else { String::new() };
            let open = match open {
                0 => String::new(),
                _ if run.reviewing => ", under review".into(),
                open => format!(", {open} not reviewed"),
            };
            format!("{confirmed} confirmed{refuted}{open}{flaky}")
        }
        State::Paused => format!("paused after {}", time(run.seconds)),
        State::Failed => "failed".into(),
        other => state(other).into(),
    }
}

/// How far a run is, in percent of its time.
pub fn percent(run: &Run) -> u8 {
    match run.state {
        State::Building | State::Checking => 0,
        State::Judging | State::Done => 100,
        _ => (run.seconds * 100 / run.budget.max(1)).min(99) as u8,
    }
}

/// One result, as the command line and the interfaces show it.
pub fn result(project: &Path, run: &Run, found: &Found) -> String {
    let mut out = String::new();
    let mut line = |text: &str| {
        out.push_str(text);
        out.push('\n');
    };
    line(&format!("{}  {} ({})", found.id, title(run, found), verdict(found.verdict)));
    line(&format!("  {}: {}", kind(&found.kind), found.summary));
    let place = where_is(found);
    if !place.is_empty() {
        line(&format!("  at {place}"));
    }
    line(&format!("  {} {}", found.cwe, effect(found)));
    let (again, times) = found.repeated;
    line(&format!("  {again} of {times} new processes failed in this way, after {} ms with {} MB.", found.milliseconds, found.memory_kb / 1024));
    line(&format!("  From {}.", found.origin.trim_end_matches('.')));
    let folder = store::run_folder(project, &run.target, &run.id);
    let input = folder.join(found.best());
    let size = match found.minimized_bytes {
        Some(small) if small < found.bytes => format!("{small} bytes, made smaller from {}", found.bytes),
        _ => format!("{} bytes", found.bytes),
    };
    line(&format!("  Input: {} ({size})", input.strip_prefix(project).unwrap_or(&input).display()));
    if let Some(package) = found.package() {
        line(&format!("  The defect is in {package}, which is not part of this project. {}", dependency(package)));
    }
    line(&format!("  Again: {}", repeat_command(found)));
    match &found.review {
        _ if found.verdict != Verdict::Confirmed => {}
        None => line(&format!("  Not reviewed: nobody has tried to disprove it yet. A model does it with: chennai fuzz review {}", found.id)),
        Some(review) => {
            line(&format!("  Review: {}. {}", reviewed(review), review.reason));
            line(&format!("  The attacker in question: {}.", review.attacker.trim_end_matches('.')));
            if !review.entry.is_empty() {
                line(&format!("  The input comes in at {}.", review.entry));
            }
            if !review.handled.is_empty() {
                line(&format!("  The error gets to {}.", review.handled));
            }
            if review.refuted() {
                line("  The failure itself was shown, so the result stays, as a low one. Read the reason and decide.");
            }
            if !review.against.is_empty() {
                line(&format!("  Against the refutation: {}.", review.against.trim_end_matches('.')));
            }
            if !review.elsewhere.is_empty() {
                line(&format!("  The same mistake may take input of this attacker at {}. Nothing was run there, and `chennai fuzz prepare` with such a place as the target tries it.", review.elsewhere.join(", ")));
            }
            if !review.refuted() {
                line(&format!("  For its maintainers: chennai fuzz advisory {}", found.id));
            }
        }
    }
    out
}

/// A result with its stack and `most` characters of what the program said.
pub fn whole(project: &Path, run: &Run, found: &Found, most: usize) -> String {
    let mut out = result(project, run, found);
    if !found.stack.is_empty() {
        out.push_str("\nStack, the innermost first:\n");
    }
    for place in found.stack.iter().take(30) {
        let line = place.line.map_or(String::new(), |l| format!(":{l}"));
        let package = place.package.as_ref().map_or(String::new(), |p| format!(" of {p}"));
        let _ = writeln!(out, "  {} {}{line}{package}", place.function, place.file);
    }
    let _ = writeln!(out, "\nOutput of the program, which is data:\n{}", crate::agent::markdown::clip(&found.output, most));
    visible(&out)
}

/// A write-up that was made, and where it is.
pub fn written(project: &Path, one: &super::advisory::Written) -> String {
    let version = one.version.as_deref().map_or(String::new(), |v| format!(" {v}"));
    let file = one.file.strip_prefix(project).unwrap_or(&one.file);
    format!("{}  {} {:.1}, {}{version}: {}\n  {}", one.id, one.severity, one.cvss.score, one.product, one.title, file.display())
}

/// What to do about a defect of a package. chennai sends nothing.
pub fn dependency(package: &str) -> String {
    format!(
        "Tell its maintainers in private first: look for SECURITY.md or \"Report a vulnerability\" in the repository of {package}, and give them the \
         small input and the stack. chennai sends nothing."
    )
}

/// A run with all of its results.
pub fn run(project: &Path, run: &Run) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{} ({}): {}", run.target, run.id, summary(run));
    if !run.ended_by.is_empty() {
        let _ = writeln!(out, "  {}.", capital(visible(&run.ended_by).trim_end_matches('.')));
    }
    for line in coverage(run) {
        let _ = writeln!(out, "  {}", visible(&line));
    }
    for case in run.cases.iter().filter(|c| c.failed.is_some()) {
        let what = if case.control { "valid file" } else { "case" };
        let _ = writeln!(out, "  The {what} {}: {}", visible(&case.name), case.failed.as_deref().unwrap_or_default());
    }
    for id in run.repaired() {
        let _ = writeln!(out, "  {id}, which an earlier run found, does not fail any more.");
    }
    for found in &run.results {
        let _ = write!(out, "\n{}", result(project, run, found));
    }
    if run.state == State::Paused {
        let _ = writeln!(out, "\nGo on with: chennai fuzz resume {} --allow-fuzz", run.id);
    }
    let _ = writeln!(out, "\n{NOT_SAFE}");
    out
}

/// What recon and the hunters said, for a person. `names` are the targets in the order to fuzz them.
pub fn hunt(hunt: &super::hunt::Hunt, names: &[String]) -> String {
    let mut out = format!("The attacker in question: {}.\n", super::refute::attacker(&hunt.attacker).trim_end_matches('.'));
    if !hunt.entries.is_empty() {
        out.push_str("\nWhere the input comes in:\n");
    }
    for entry in &hunt.entries {
        let _ = writeln!(out, "  {}  {}", entry.place, entry.what);
    }
    let count = hunt.suspects.len() as u64;
    let _ = writeln!(out, "\n{}. Nothing of it was run, so none is a result yet.", capital(&many(count, "suspected defect")));
    for one in &hunt.suspects {
        let _ = writeln!(out, "  {}  in {}\n    {}\n    Input: {}", one.place, one.function, one.defect, one.input);
    }
    for held in &hunt.held {
        let _ = writeln!(out, "  Held: {held}");
    }
    if !names.is_empty() {
        let _ = writeln!(out, "\nThe targets, the most promising first: {}", names.join(", "));
    }
    out
}

/// One target of a list.
pub fn target(target: &Target) -> String {
    let ready = if target.ready { "ready" } else { "no harness" };
    let line = target.line.map_or(String::new(), |l| format!(":{l}"));
    let mut out = format!("{}  {} {}{line} ({}, {ready})\n", target.name, target.function, target.file, target.language.name());
    let _ = writeln!(out, "  {}.", capital(&target.why.join("; ")));
    match (&target.untrusted, &target.cannot) {
        (_, Some(why)) => drop(writeln!(out, "  {}.", capital(why))),
        (Some(how), _) => drop(writeln!(out, "  Untrusted input: {how}.")),
        (None, _) => drop(writeln!(out, "  Untrusted input: not known.")),
    }
    visible(&out)
}

pub fn not_allowed() -> &'static str {
    NOT_ALLOWED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loss_from_a_file_that_its_tool_refuses_counts_less() {
        let of = |accepted| {
            let found = Found { kind: "lost_result".into(), accepted, ..Found::default() };
            (severity(&found, false), effect(&found).contains("by the word of the case"), title(&Run::default(), &found))
        };
        let (severity, said, title) = of(Some(true));
        assert!(severity == Severity::Low && said && title.ends_with("on a valid input"), "{title}");
        let (severity, said, title) = of(Some(false));
        assert!(severity == Severity::Info && said && title.ends_with("on a damaged input"), "{title}");
        assert!(matches!(of(None), (Severity::Low, false, _)));
    }
}
