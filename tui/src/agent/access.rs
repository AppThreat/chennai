//! The engine's `access` answer as Markdown: first the leads of [`super::routes`], then the routes,
//! the code of their access checks and what the engine could not resolve.

use super::markdown::{code_span, fence, inline, visible};
use super::routes::{self, Access, Protection, Route};
use crate::scan::{self, Sources};
use serde_json::Value;
use std::collections::BTreeSet;

/// About how long an answer can be.
const BUDGET: usize = 12_000;
/// What of it the leads can take, so that some routes are always shown.
const LEADS: usize = 9_000;
/// The most operations of a route that its line names.
const MAX_OPERATIONS: usize = 2;
/// The most unresolved places and unseen protections that are named.
const MAX_UNKNOWN: usize = 8;

/// Which routes to list.
pub struct View {
    /// A text in the path or the handler.
    pub path: Option<String>,
    pub offset: usize,
    pub limit: usize,
}

impl View {
    fn holds(&self, route: &Route) -> bool {
        self.path.as_deref().is_none_or(|p| {
            route.path.as_deref().is_some_and(|path| path.contains(p)) || route.handler.contains(p)
        })
    }
}

fn state(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "not known",
    }
}

/// The names of protections, each once.
fn names<'a>(protections: impl Iterator<Item = &'a Protection>) -> Vec<String> {
    let all: BTreeSet<&str> = protections.map(|p| p.name.as_str()).collect();
    all.into_iter().map(code_span).collect()
}

fn route_lines(route: &Route) -> String {
    let access = names(route.protections.iter().filter(|p| routes::access_of(p) == Access::Yes));
    let others = route.protections.iter().filter(|p| routes::access_of(p) != Access::Yes).count();
    let mut checks = if access.is_empty() { "none found".to_string() } else { access.join(", ") };
    if others > 0 {
        checks.push_str(&format!(" (and {others} other)"));
    }
    let mut out = format!(
        "- {} {} at {}; access checks: {checks}\n",
        routes::title(route),
        code_span(&route.handler),
        routes::place(route),
    );
    for operation in route.operations.iter().take(MAX_OPERATIONS) {
        out.push_str(&format!(
            "  - {} at {} (request input: {}, signed-in user: {})\n",
            code_span(&operation.code),
            routes::at(operation.file.as_deref().unwrap_or("an unknown file"), operation.line),
            state(operation.input),
            state(operation.principal),
        ));
    }
    if route.operations.len() > MAX_OPERATIONS {
        out.push_str(&format!("  - and {} more operations\n", route.operations.len() - MAX_OPERATIONS));
    }
    out
}

fn protection_block(p: &Protection) -> String {
    let how = p.how.as_deref().unwrap_or("how it applies is not known");
    let mut out = format!(
        "\n### {} ({}), {}\n\n",
        code_span(&p.name),
        inline(how),
        routes::at(p.file.as_deref().unwrap_or("an unknown file"), p.line)
    );
    if let Some(code) = &p.code {
        out.push_str(&format!("Applied as {}.\n", code_span(code)));
    }
    if let Some(library) = &p.library {
        out.push_str(&format!("Made of the library function {}.\n", code_span(library)));
    }
    if !p.reads.is_empty() {
        let reads: Vec<String> = p.reads.iter().map(|r| code_span(r)).collect();
        out.push_str(&format!("It reads from the request: {}.\n", reads.join(", ")));
    }
    match p.definition["code"].as_str() {
        Some(code) => {
            let cut = if p.definition["truncated"] == true { " (cut short)" } else { "" };
            out.push_str(&format!("Its code{cut}:\n\n{}", fence(code)));
        }
        // A check in the body of the handler is its own code.
        None if p.how.as_deref() == Some("body") => {}
        None => out.push_str("Its code is not in the project, or could not be found.\n"),
    }
    out
}

/// Whether a route is declared in code that is not what the server of the program runs.
fn is_left_out(sources: &mut Sources, file: &str) -> bool {
    scan::is_test(file) || scan::is_example(file) || scan::runs_in_browser(file) || sources.is_generated(file)
}

fn listed(what: &[String]) -> String {
    let more = what.len().saturating_sub(MAX_UNKNOWN);
    let mut text = what.iter().take(MAX_UNKNOWN).cloned().collect::<Vec<_>>().join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

pub fn render(data: &Value, view: &View, root: Option<&str>) -> String {
    let mut all: Vec<Route> = match serde_json::from_value(data["routes"].clone()) {
        Ok(routes) => routes,
        Err(e) => return format!("The routes of the engine could not be read: {e}"),
    };
    let unknown: Vec<&str> = data["unknown"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let found = all.len();
    let mut sources = Sources::new(root);
    let mut left_out = BTreeSet::new();
    all.retain(|r| {
        let keep = !is_left_out(&mut sources, &r.file);
        if !keep {
            left_out.insert(r.file.clone());
        }
        keep
    });
    let mut out = format!("# Access map: {} route(s)\n\n", all.len());
    if found > all.len() {
        out.push_str(&format!(
            "{} route(s) declared in tests, examples, generated, compiled or served files are left out.\n\n",
            found - all.len()
        ));
    }
    if all.is_empty() {
        out.push_str(
            "No route was recognised. This does not mean that nothing is exposed: find the entry \
             points by reading the code.\n",
        );
    }
    let shown: Vec<&Route> = all.iter().filter(|r| view.holds(r)).collect();
    let mut unjudged: Vec<String> = Vec::new();
    if !all.is_empty() {
        let created: BTreeSet<&str> = unknown
            .iter()
            .filter(|u| !left_out.iter().any(|f| u.contains(f)))
            .flat_map(|u| routes::created_paths(u))
            .collect();
        // Who owns a new record says more about its route than what the route lacks.
        let mut found = routes::chosen_owners(&all, &created);
        let named: BTreeSet<usize> = found.iter().map(|l| l.routes[0]).collect();
        found.extend(routes::compare(&all).into_iter().filter(|l| !named.contains(&l.routes[0])));
        unjudged = created
            .iter()
            .filter(|p| !named.iter().any(|&i| routes::title(&all[i]) == code_span(p)))
            .map(|p| code_span(p))
            .collect();
        let leads: Vec<routes::Lead> = found
            .into_iter()
            .filter(|l| l.routes.iter().any(|&i| view.holds(&all[i])))
            .collect();
        out.push_str(&format!(
            "## Leads ({})\n\nDifferences between similar routes. They are places to read, not findings.\n\n",
            leads.len()
        ));
        if leads.is_empty() {
            out.push_str(
                "No difference between similar routes was found. That does not show that the access \
                 checks are right: a check that all routes share can be wrong, and only what the \
                 analyzer resolved is compared.\n",
            );
        }
        for (i, lead) in leads.iter().enumerate() {
            if out.len() + lead.text.len() > LEADS {
                out.push_str(&format!("\nAnd {} more; narrow with `path`.\n", leads.len() - i));
                break;
            }
            out.push_str(&format!("{}. {}\n", i + 1, lead.text));
        }
    }
    let mut page: Vec<&Route> = Vec::new();
    let mut lines = String::new();
    for route in shown.iter().skip(view.offset).take(view.limit) {
        let next = route_lines(route);
        if !page.is_empty() && out.len() + lines.len() + next.len() > BUDGET {
            break;
        }
        lines.push_str(&next);
        page.push(route);
    }
    if !page.is_empty() {
        let end = view.offset + page.len();
        out.push_str(&format!("\n## Routes {} to {end} of {}\n\n{lines}", view.offset + 1, shown.len()));
        if end < shown.len() {
            out.push_str(&format!("\nFor more, ask again with `offset={end}`.\n"));
        }
    }
    let global: Vec<Protection> = serde_json::from_value(data["global"].clone()).unwrap_or_default();
    if !global.is_empty() {
        out.push_str(&format!("\nApplied for the whole application: {}.\n", listed(&names(global.iter()))));
    }
    let applied = || global.iter().chain(page.iter().flat_map(|r| &r.protections));
    let unseen = names(applied().filter(|p| routes::access_of(p) == Access::Unknown));
    if !unseen.is_empty() {
        out.push_str(&format!(
            "\nProtections whose code is unknown, which are not compared: {}.\n",
            listed(&unseen)
        ));
    }
    if !unjudged.is_empty() {
        out.push_str(&format!(
            "\nCreate paths that generated code serves, which are not judged: {}.\n",
            unjudged.join(", ")
        ));
    }
    // What could not be resolved in code that is left out is of no interest either, and the paths of
    // a generator are named above.
    let unknown: Vec<String> = unknown
        .iter()
        .filter(|u| !left_out.iter().any(|f| u.contains(f)))
        .map(|u| inline(u.split_once("; it stores the body").map_or(u, |(first, _)| first)))
        .collect();
    if !unknown.is_empty() {
        out.push_str(&format!("\nNot resolved: {}.\n", listed(&unknown)));
    }
    let mut seen = BTreeSet::new();
    let mut blocks = String::new();
    let mut unshown = 0;
    for p in applied().filter(|p| routes::access_of(p) == Access::Yes) {
        // One function that protects many routes is shown once.
        let place = match p.definition["file"].as_str() {
            Some(file) => (Some(file.to_string()), p.definition["line"].as_i64()),
            None => (p.file.clone(), p.line),
        };
        if !seen.insert((p.name.clone(), place)) {
            continue;
        }
        let block = protection_block(p);
        if out.len() + blocks.len() + block.len() > BUDGET {
            unshown += 1;
        } else {
            blocks.push_str(&block);
        }
    }
    if !blocks.is_empty() {
        out.push_str("\n## Access checks\n\nNone of them is judged here: read what each one does.\n");
        out.push_str(&blocks);
    }
    if unshown > 0 {
        out.push_str(&format!("\n{unshown} more access check(s) are not shown; narrow with `path`.\n"));
    }
    visible(&out)
}
