//! The engine's `access` answer as Markdown: first the leads of [`super::routes`], then the routes,
//! the code of their protections and what the engine could not resolve.

use super::markdown::{code_span, fence, inline, visible};
use super::routes::{self, Protection, Route};
use serde_json::Value;
use std::collections::BTreeSet;

/// The most leads in one answer.
const MAX_LEADS: usize = 30;
/// The most operations of a route that its line names.
const MAX_OPERATIONS: usize = 4;
/// The most unresolved places that are named.
const MAX_UNKNOWN: usize = 20;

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

fn route_lines(out: &mut String, route: &Route) {
    let protections: Vec<String> = route.protections.iter().map(|p| code_span(&p.name)).collect();
    let protections =
        if protections.is_empty() { "none found".to_string() } else { protections.join(", ") };
    out.push_str(&format!(
        "- {} {} at {}; protections: {protections}\n",
        routes::title(route),
        code_span(&route.handler),
        routes::place(route),
    ));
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
}

fn protection_block(out: &mut String, p: &Protection) {
    let how = p.how.as_deref().unwrap_or("how it applies is not known");
    out.push_str(&format!(
        "\n### {} ({}), {}\n\n",
        code_span(&p.name),
        inline(how),
        routes::at(p.file.as_deref().unwrap_or("an unknown file"), p.line)
    ));
    if let Some(code) = &p.code {
        out.push_str(&format!("Applied as {}.\n", code_span(code)));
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
}

pub fn render(data: &Value, view: &View) -> String {
    let all: Vec<Route> = match serde_json::from_value(data["routes"].clone()) {
        Ok(routes) => routes,
        Err(e) => return format!("The routes of the engine could not be read: {e}"),
    };
    let unknown: Vec<&str> = data["unknown"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let mut out = format!("# Access map: {} route(s)\n\n", all.len());
    if all.is_empty() {
        out.push_str(
            "No route was recognised. This does not mean that nothing is exposed: find the entry \
             points by reading the code.\n",
        );
    }
    let shown: Vec<&Route> = all.iter().filter(|r| view.holds(r)).collect();
    if !all.is_empty() {
        let leads: Vec<routes::Lead> = routes::compare(&all)
            .into_iter()
            .filter(|l| l.routes.iter().any(|&i| view.holds(&all[i])))
            .collect();
        out.push_str("## Leads\n\nDifferences between similar routes. They are places to read, not findings.\n\n");
        if leads.is_empty() {
            out.push_str(
                "No difference between similar routes was found. That does not show that the access \
                 checks are right: a check that all routes share can be wrong, and only what the \
                 analyzer resolved is compared.\n",
            );
        }
        for (i, lead) in leads.iter().take(MAX_LEADS).enumerate() {
            out.push_str(&format!("{}. {}\n", i + 1, lead.text));
        }
        if leads.len() > MAX_LEADS {
            out.push_str(&format!("\nAnd {} more; narrow with `path`.\n", leads.len() - MAX_LEADS));
        }
    }
    let page: Vec<&Route> = shown.iter().skip(view.offset).take(view.limit).copied().collect();
    if !page.is_empty() {
        out.push_str(&format!("\n## Routes {} to {} of {}\n\n", view.offset + 1, view.offset + page.len(), shown.len()));
        page.iter().for_each(|r| route_lines(&mut out, r));
        if view.offset + page.len() < shown.len() {
            out.push_str(&format!("\nFor more, ask again with `offset={}`.\n", view.offset + page.len()));
        }
    }
    let global: Vec<Protection> = serde_json::from_value(data["global"].clone()).unwrap_or_default();
    let mut seen = BTreeSet::new();
    let mut blocks = String::new();
    for p in global.iter().chain(page.iter().flat_map(|r| &r.protections)) {
        // One function that protects many routes is shown once.
        let place = match p.definition["file"].as_str() {
            Some(file) => (Some(file.to_string()), p.definition["line"].as_i64()),
            None => (p.file.clone(), p.line),
        };
        if seen.insert((p.name.clone(), place)) {
            protection_block(&mut blocks, p);
        }
    }
    if !global.is_empty() {
        let names: Vec<String> = global.iter().map(|p| code_span(&p.name)).collect();
        out.push_str(&format!("\nApplied for the whole application: {}.\n", names.join(", ")));
    }
    if !blocks.is_empty() {
        out.push_str("\n## Protections\n\nNone of them is judged here: read what each one does.\n");
        out.push_str(&blocks);
    }
    if !unknown.is_empty() {
        out.push_str("\n## Not resolved\n\nWhat applies here could not be told:\n\n");
        unknown.iter().take(MAX_UNKNOWN).for_each(|u| out.push_str(&format!("- {}\n", inline(u))));
        if unknown.len() > MAX_UNKNOWN {
            out.push_str(&format!("- and {} more\n", unknown.len() - MAX_UNKNOWN));
        }
    }
    visible(&out)
}
