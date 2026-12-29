//! The report as one HTML page that needs nothing else: no script, no font, no request.
//!
//! It says what to do first, shows each finding with its path beside the code, and ends with what was
//! not assessed. Names, code and reasons come from the analyzed project or from a model, so every text
//! goes through [`text`], and the page has a policy that lets it load nothing.

use super::severity_name;
use crate::agent::coverage::Coverage;
use crate::agent::cwe::cwe_family;
use crate::agent::explain::{self, Stop};
use crate::agent::finding::{Confidence, Finding, Location, Severity, asserted};
use crate::agent::markdown::{capitalized, clip, review_words, visible};
use crate::agent::proof::ProofState;
use crate::agent::record::Scope;
use crate::agent::redact::redact_secrets;
use crate::agent::report::{Report, View, hidden_lines, select};
use crate::agent::triage;
use crate::scan::source::Sources;
use std::collections::{BTreeMap, BTreeSet};

const STYLE: &str = include_str!("html.css");
/// The kinds of weakness under what to do first, and the places named for each.
const MAX_FIRST: usize = 5;
const MAX_PLACES: usize = 8;
/// The lines shown before and after the line of a step.
const AROUND: u32 = 2;
/// The longest line of code, in characters.
const MAX_CODE: usize = 240;
/// The places in the middle of a path that are open on the page, and those that are there at all.
const OPEN_STOPS: usize = 3;
const MAX_STOPS: usize = 30;

/// The code that the page shows, and the lines on which a finding says that there is a secret. A name
/// that nobody knows can hold one, so the text of the line does not tell.
struct Code<'a> {
    sources: Sources<'a>,
    secrets: &'a BTreeSet<(String, u32)>,
}

fn is_about_a_secret(f: &Finding) -> bool {
    f.cwe.as_deref().is_some_and(|c| cwe_family(c) == "hardcoded-secret")
}

/// Untrusted text as text.
fn text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in visible(raw).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn at(file: &str, line: Option<u32>) -> String {
    let line = line.map(|n| format!(":{n}")).unwrap_or_default();
    format!("<span class=\"place\">{}{line}</span>", text(file))
}

fn level(severity: &Severity) -> String {
    let name = severity_name(severity);
    format!("<span class=\"level {name}\">{name}</span>")
}

/// `report`, with the code from `root` when it is known.
pub fn render(report: &Report, view: &View, root: Option<&str>) -> String {
    let selection = select(&report.findings, view, view.include_low_value);
    let project = report.path.as_deref().unwrap_or("the project");
    let mut out = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Security report: {0}</title>\n<style>\n{STYLE}</style>\n</head>\n<body>\n\
         <h1>Security report</h1>\n<p class=\"soft\"><span class=\"place\">{0}</span></p>\n",
        text(project)
    );
    if let Some(change) = &report.change {
        let since = text(&change.since);
        out.push_str(&format!("<p>Limited to the change since <code>{since}</code> ({} files).</p>\n", change.files.len()));
    }
    if let Some(model) = &report.threat_model {
        out.push_str(&format!("<p>Judged against the threat model in <code>{}</code>.</p>\n", text(&model.path)));
    }
    out.push_str(&format!("<p>{}</p>\n", counts(&selection.shown)));
    if let Some(sentence) = crate::agent::markdown::grounds(&report.findings) {
        out.push_str(&format!("<p>{}</p>\n", text(&sentence)));
    }
    if !report.coverage.complete {
        out.push_str(
            "<p class=\"warn\"><strong>This run is incomplete.</strong> Findings may be missing. \
             <a href=\"#coverage\">What was not assessed</a> says why.</p>\n",
        );
    }

    out.push_str("<main>\n");
    if selection.shown.is_empty() {
        out.push_str("<h2>Findings</h2>\n<p>There is no finding to show. That covers only what was assessed.</p>\n");
    } else {
        first_section(&mut out, &selection.shown);
        out.push_str("<h2>Findings</h2>\n");
        let ends = |f: &Finding| [(f.source.file.clone(), f.source.line), (f.sink.file.clone(), f.sink.line)];
        let about = report.findings.iter().filter(|f| is_about_a_secret(f));
        let secrets = about.flat_map(ends).filter_map(|(file, line)| Some((file, line?))).collect();
        let mut code = Code { sources: Sources::new(root), secrets: &secrets };
        for finding in &selection.shown {
            finding_section(&mut out, finding, &mut code);
        }
    }
    for line in hidden_lines(&selection, view) {
        out.push_str(&format!("<p class=\"soft\">{} All of them are in report.json.</p>\n", text(&line)));
    }
    dependency_section(&mut out, &report.findings);
    transition_section(&mut out, report);
    out.push_str("</main>\n");
    coverage_section(&mut out, &report.coverage);
    out.push_str(&format!("<p class=\"soft\">Written by chennai {}.</p>\n</body>\n</html>\n", text(&report.tool.version)));
    out
}

fn counts(shown: &[&Finding]) -> String {
    if shown.is_empty() {
        return "No findings.".into();
    }
    let mut counts: BTreeMap<&Severity, usize> = BTreeMap::new();
    for finding in shown {
        *counts.entry(&finding.severity).or_default() += 1;
    }
    let each: Vec<String> = counts.iter().map(|(s, n)| format!("{n} {}", severity_name(s))).collect();
    let open = shown.iter().filter(|f| !f.reviewed() || f.disputed()).count();
    let state = match open {
        0 => "All of them were reviewed.".to_string(),
        n if n == shown.len() => "Nobody has reviewed them yet, so read each one before you act on it.".into(),
        n => format!("{n} of them are not reviewed yet."),
    };
    format!("{} finding(s): {}. {state}", shown.len(), each.join(", "))
}

/// The kinds of weakness in the order to look at them, each with its usual fix and its places.
fn first_section(out: &mut String, shown: &[&Finding]) {
    let mut kinds: Vec<(String, Vec<&Finding>)> = Vec::new();
    for &finding in shown {
        let kind = finding.cwe.as_deref().map_or_else(|| finding.title.clone(), cwe_family);
        match kinds.iter_mut().find(|(k, _)| *k == kind) {
            Some((_, all)) => all.push(finding),
            None => kinds.push((kind, vec![finding])),
        }
    }
    let urgency = |f: &Finding| (f.severity.clone(), f.proof.state != ProofState::Proven, f.confidence.clone());
    for (_, all) in &mut kinds {
        all.sort_by_key(|f| urgency(f));
    }
    kinds.sort_by_key(|(_, all)| (urgency(all[0]), std::cmp::Reverse(all.len())));
    out.push_str("<h2>What to do first</h2>\n<ol class=\"first\">\n");
    for (_, all) in kinds.iter().take(MAX_FIRST) {
        let first = all[0];
        let link = |f: &&Finding| format!("<a href=\"#{}\">{}</a>", text(&f.id), at(&f.sink.file, f.sink.line));
        let mut places: Vec<String> = all.iter().take(MAX_PLACES).map(link).collect();
        if all.len() > MAX_PLACES {
            places.push(format!("{} more below", all.len() - MAX_PLACES));
        }
        let fix = first.remediation.as_deref().unwrap_or("Look at the code and decide what it needs.");
        out.push_str(&format!(
            "<li>{}<strong>{}</strong><p>{}</p><p>{} place(s): {}</p></li>\n",
            level(&first.severity),
            text(&first.title),
            text(fix),
            all.len(),
            places.join(", ")
        ));
    }
    out.push_str("</ol>\n");
    if kinds.len() > MAX_FIRST {
        out.push_str(&format!("<p>{} other kind(s) of weakness are among the findings.</p>\n", kinds.len() - MAX_FIRST));
    }
}

fn finding_section(out: &mut String, f: &Finding, code: &mut Code) {
    let class = f.cwe.as_deref().map(|c| format!("{} | ", text(c))).unwrap_or_default();
    let confidence = match f.confidence {
        Confidence::Confirmed => "confirmed",
        Confidence::Plausible => "plausible",
        Confidence::Low => "low",
    };
    let hidden = if f.asserted { "" } else { " | not asserted" };
    out.push_str(&format!(
        "<article id=\"{0}\">\n<h3>{1}{2}</h3>\n<p class=\"soft\">{0} | {class}confidence {confidence}{hidden}</p>\n",
        text(&f.id),
        level(&f.severity),
        text(&f.title)
    ));

    // The lines of a file that has changed since would stand beside the wrong step.
    let changed = f.code_digest.as_ref().is_some_and(|d| *d != triage::code_digest(f, &mut code.sources));
    if changed {
        out.push_str("<p class=\"warn\">The code has changed since the report was made, so this is the code of the report.</p>\n");
    }
    let mut none = Code { sources: Sources::new(None), secrets: code.secrets };
    let sources = if changed { &mut none } else { code };
    let steps = f.proof.witness.as_ref().map(|w| w.steps.as_slice()).unwrap_or(&[]);
    let path = explain::stops(steps);
    match path.as_slice() {
        [first, middle @ .., last] => {
            let tag = f.source.tag.as_deref().unwrap_or("");
            stop(out, 1, first, &format!("Input enters. {}", explain::whose(tag)), sources);
            for (n, place) in middle.iter().enumerate().take(MAX_STOPS) {
                if n == OPEN_STOPS {
                    let more = middle.len() - OPEN_STOPS;
                    out.push_str(&format!("<details><summary>{more} more place(s) on the path</summary>\n"));
                }
                let before = if n == 0 { first } else { &middle[n - 1] };
                let what = explain::happens(place, before, &place.last.code);
                stop(out, n + 2, place, &format!("{}.", capitalized(&what)), sources);
            }
            if middle.len() > MAX_STOPS {
                out.push_str(&format!("<p>{} more are in report.json.</p>\n", middle.len() - MAX_STOPS));
            }
            if middle.len() > OPEN_STOPS {
                out.push_str("</details>\n");
            }
            stop(out, path.len(), last, "The dangerous call.", sources);
        }
        _ => {
            let code = path.first().map_or("", |s| s.last.code.as_str());
            let what = if steps.len() > 1 { "Input enters and reaches the dangerous call here." } else { "Where it is." };
            row(out, &at(&f.sink.file, f.sink.line), what, &code_at(&f.sink.file, f.sink.line, code, sources));
        }
    }
    let list = |places: Vec<(&str, Option<u32>)>| {
        let mut shown: Vec<String> = places.iter().take(10).map(|(file, line)| at(file, *line)).collect();
        if places.len() > 10 {
            shown.push(format!("{} more", places.len() - 10));
        }
        shown.join(", ")
    };
    let of = |l: &Location| (l.file.clone(), l.line);
    let others: Vec<(String, Option<u32>)> = f.other_sources.iter().map(of).collect();
    if !others.is_empty() {
        let places = others.iter().map(|(file, line)| (file.as_str(), *line)).collect();
        out.push_str(&format!("<p>Input also comes from {}.</p>\n", list(places)));
    }
    if !f.other_sinks.is_empty() {
        let places = f.other_sinks.iter().map(|s| (s.file.as_str(), s.line)).collect();
        out.push_str(&format!("<p>The same is at {}.</p>\n", list(places)));
    }

    out.push_str(&format!("<h4>Why it is dangerous</h4>\n<p>{}</p>\n", text(explain::danger(f))));
    let example = explain::repair_of(f);
    if f.remediation.is_some() || example.is_some() {
        out.push_str("<h4>How it is usually fixed</h4>\n");
        if let Some(fix) = &f.remediation {
            out.push_str(&format!("<p>{}</p>\n", text(fix)));
        }
        if let Some(example) = example {
            let lines: String = example.lines().map(|l| format!("<span>{}</span>", text(l))).collect();
            out.push_str(&format!("<pre>{lines}</pre>\n"));
        }
    }
    out.push_str(&format!(
        "<h4>What is known</h4>\n<p>Proof: {}. {}.</p>\n<p>Review: {}.</p>\n",
        f.proof.state.words(),
        text(f.proof.reason.trim_end_matches('.')),
        text(&review_words(f))
    ));
    if let Some(triage) = &f.triage {
        out.push_str(&format!("<p>Decision: {}.</p>\n", text(&triage.words())));
    } else if !f.reviewed() || f.disputed() {
        let id = text(&f.id);
        out.push_str(&format!(
            "<p>{}</p>\n<p>Then record it with <code>chennai triage accept {id}</code> or <code>chennai triage dismiss {id} --reason &quot;...&quot;</code>.</p>\n",
            text(&explain::to_check(f))
        ));
    }
    out.push_str("</article>\n");
}

fn stop(out: &mut String, number: usize, stop: &Stop<'_>, what: &str, sources: &mut Code) {
    let place = format!("{number}. {}", at(&stop.first.file, stop.first.line));
    let code = code_at(&stop.first.file, stop.first.line, &stop.last.code, sources);
    row(out, &place, what, &code);
}

fn row(out: &mut String, place: &str, what: &str, code: &str) {
    out.push_str(&format!("<div class=\"stop\"><div>{place}<p>{}</p></div><div>{code}</div></div>\n", text(what)));
}

/// The lines around a place, or the code of the report when the file cannot be read. A line with what
/// looks like a secret is left out.
fn code_at(file: &str, line: Option<u32>, or: &str, code: &mut Code) -> String {
    let mut lines = line.map(|n| code.sources.excerpt(file, n, AROUND)).unwrap_or_default();
    if lines.is_empty() {
        lines.push((line.unwrap_or(0), or.split_whitespace().collect::<Vec<_>>().join(" ")));
    }
    let whole = lines.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
    if whole.trim().is_empty() {
        return "<p class=\"soft\">The code is not known.</p>".into();
    }
    // A key over several lines is only seen in the whole.
    let safe = redact_secrets(&whole);
    let safe: Vec<&str> = safe.split('\n').collect();
    if safe.len() != lines.len() {
        return "<p class=\"soft\">The code has what looks like a secret, so it is not shown.</p>".into();
    }
    let secrets = crate::scan::secrets(&whole, file);
    let mut out = String::from("<pre>");
    for (i, (n, own)) in lines.iter().enumerate() {
        let is_secret = safe[i] != own
            || secrets.iter().any(|(at, _)| *at as usize == i + 1)
            || code.secrets.contains(&(file.to_string(), *n));
        let shown = if is_secret { "(what looks like a secret is not shown)".into() } else { clip(own, MAX_CODE) };
        let mark = if Some(*n) == line { " class=\"at\"" } else { "" };
        let number = if *n == 0 { String::new() } else { n.to_string() };
        out.push_str(&format!("<span{mark}><i>{number}</i>{}</span>", text(&shown)));
    }
    out.push_str("</pre>");
    out
}

/// Weaknesses inside copies of other projects, for whoever updates or reports to those.
fn dependency_section(out: &mut String, findings: &[Finding]) {
    let inside: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.scope == Scope::Dependency && !f.refuted() && asserted(f.proof.state, &f.confidence))
        .collect();
    if inside.is_empty() {
        return;
    }
    out.push_str(
        "<h2>In dependencies</h2>\n<p>These start and end in code of other projects that is stored here. \
         The fix is an update, or a report to that project.</p>\n<ul>\n",
    );
    for f in inside.iter().take(50) {
        out.push_str(&format!("<li>{}{} in {}</li>\n", level(&f.severity), text(&f.title), at(&f.sink.file, f.sink.line)));
    }
    out.push_str("</ul>\n");
    if inside.len() > 50 {
        out.push_str(&format!("<p>{} more are in report.json.</p>\n", inside.len() - 50));
    }
}

fn transition_section(out: &mut String, report: &Report) {
    let Some(items) = report.post_quantum.as_deref().filter(|i| !i.is_empty()) else { return };
    out.push_str(
        "<h2>Post-quantum transition</h2>\n<p>These items are not vulnerabilities and have no severity. \
         Key establishment comes first, because recorded traffic can be decrypted later.</p>\n<ul>\n",
    );
    for item in items.iter().take(50) {
        let places: Vec<String> = item.places.iter().take(3).map(|p| at(&p.file, p.line)).collect();
        let places = if places.is_empty() { String::new() } else { format!(" at {}", places.join(", ")) };
        let next = item.replacement.as_ref().map(|r| format!(", to be replaced by {}", text(r))).unwrap_or_default();
        out.push_str(&format!("<li><code>{}</code>{places}{next}</li>\n", text(&item.name)));
    }
    out.push_str("</ul>\n");
    if items.len() > 50 {
        out.push_str(&format!("<p>{} more are in report.json.</p>\n", items.len() - 50));
    }
}

fn coverage_section(out: &mut String, coverage: &Coverage) {
    out.push_str("<section id=\"coverage\">\n<h2>What was not assessed</h2>\n");
    if coverage.not_assessed.is_empty() {
        out.push_str("<p>Nothing was recorded as left out. That is the extent of this run, not of the code.</p>\n");
    } else {
        out.push_str("<ul>\n");
        for item in &coverage.not_assessed {
            out.push_str(&format!("<li>{}</li>\n", text(item)));
        }
        out.push_str("</ul>\n");
    }
    let analyzers: Vec<String> = coverage
        .analyzers
        .iter()
        .map(|a| format!("{} ({})", a.name, a.version.as_deref().unwrap_or("version not recorded")))
        .collect();
    let or_none = |items: &[String]| if items.is_empty() { "none recorded".to_string() } else { text(&items.join(", ")) };
    out.push_str(&format!(
        "<h2>What was assessed</h2>\n<p>Languages: {}.</p>\n<p>Analyzers: {}.</p>\n",
        or_none(&coverage.languages),
        or_none(&analyzers)
    ));
    if !coverage.stages.is_empty() {
        out.push_str("<ul>\n");
        for stage in &coverage.stages {
            out.push_str(&format!("<li>Stage {}: {}</li>\n", text(&stage.name), stage.status.words()));
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</section>\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::export::tests::{finding, hostile, report};

    fn page(report: &Report, root: Option<&str>) -> String {
        render(report, &View::default(), root)
    }

    #[test]
    fn the_code_stands_beside_the_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("in.py"), "q = request.args[\"q\"]\nrun(q)\n").unwrap();
        std::fs::write(dir.path().join("db.py"), "password = 'hunter2hunter2'\n\ncursor.execute(\"a\" + q)\n").unwrap();
        let html = page(&report(vec![finding("Input reaches <SQL>", "db.py", 3, ProofState::Proven)], false), dir.path().to_str());
        let order = [
            "This run is incomplete", "What to do first", "Input reaches &lt;SQL&gt;", "Use a parameterized query.",
            "db.py:3", "<article id=\"F-", "in.py:1", "request.args[&quot;q&quot;]", "class=\"at\"><i>3</i>cursor.execute(",
            "Why it is dangerous", "What was not assessed",
        ];
        let mut from = 0;
        for part in order {
            from += html[from..].find(part).unwrap_or_else(|| panic!("no {part} after {from} in\n{html}"));
        }
        assert!(!html.contains("hunter2"), "{html}");
    }

    #[test]
    fn a_page_loads_and_runs_nothing() {
        let html = page(&hostile(), None);
        for part in ["<script", "<img", "<a href=\"http", "javascript:\"", "url(", "@import", "\u{202e}"] {
            assert!(!html.contains(part), "{part}");
        }
        let tags: std::collections::BTreeSet<&str> =
            html.split('<').skip(1).map(|t| t.split([' ', '>']).next().unwrap().trim_start_matches('/')).collect();
        let known = [
            "!doctype", "a", "article", "body", "code", "details", "div", "h1", "h2", "h3", "h4", "head", "html", "i", "li",
            "main", "meta", "ol", "p", "pre", "section", "span", "strong", "style", "summary", "title", "ul",
        ];
        assert!(tags.iter().all(|t| known.contains(t)), "{tags:?}");
    }

    #[test]
    fn a_key_with_an_unknown_name_is_not_shown() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.go"), "master := []byte(\"q7Zp2LmX9vBt4RsW\")\nrun(q)\n").unwrap();
        let mut key = finding("A key", "a.go", 1, ProofState::Proven);
        key.cwe = Some("CWE-321".into());
        key.proof.witness = None;
        let beside = finding("Another", "a.go", 2, ProofState::Proven);
        for root in [dir.path().to_str(), None] {
            let html = page(&report(vec![key.clone(), beside.clone()], true), root);
            assert!(html.contains("run(q)") && !html.contains("q7Zp2"), "{html}");
        }
    }

    #[test]
    fn code_that_changed_is_not_shown_for_the_old_line() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("db.py"), "something_else()\n").unwrap();
        let mut f = finding("t", "db.py", 1, ProofState::Proven);
        f.code_digest = Some("00".into());
        let html = page(&report(vec![f], true), dir.path().to_str());
        assert!(html.contains("has changed since") && html.contains("run(q)") && !html.contains("something_else"));
    }

    #[test]
    fn a_report_without_findings_says_what_that_means() {
        let html = page(&report(vec![], true), None);
        assert!(html.contains("only what was assessed") && !html.contains("What to do first"));
    }
}
