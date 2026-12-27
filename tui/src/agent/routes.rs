//! The comparison of the routes that the engine's `access` command lists.
//!
//! Missing checks show as a difference between routes that should be alike. Routes are siblings
//! when they use the same table or data model, or stand under the same first part of the path. What
//! one of them lacks next to a sibling is a lead to read, never a finding: the engine does not know
//! which protections are about access, and a route may be public on purpose.

use regex::Regex;
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

/// The engine writes null for what it cannot tell.
fn or_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Route {
    pub method: Option<String>,
    pub path: Option<String>,
    #[serde(deserialize_with = "or_default")]
    pub handler: String,
    #[serde(deserialize_with = "or_default")]
    pub file: String,
    pub line: Option<i64>,
    #[serde(deserialize_with = "or_default")]
    pub protections: Vec<Protection>,
    #[serde(deserialize_with = "or_default")]
    pub operations: Vec<Operation>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Protection {
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    pub how: Option<String>,
    pub code: Option<String>,
    pub file: Option<String>,
    pub line: Option<i64>,
    /// The parts of a request that its body reads, such as `req.body.role`.
    #[serde(deserialize_with = "or_default")]
    pub reads: Vec<String>,
    pub definition: serde_json::Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Operation {
    #[serde(deserialize_with = "or_default")]
    pub code: String,
    pub file: Option<String>,
    pub line: Option<i64>,
    #[serde(deserialize_with = "or_default")]
    pub tags: Vec<String>,
    /// Whether request data reaches it. None when that cannot be told.
    pub input: Option<bool>,
    /// Whether a value of the session, token or signed-in user reaches it.
    pub principal: Option<bool>,
}

/// One difference between similar routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lead {
    /// Smaller comes first.
    pub rank: u8,
    /// The routes that the lead is about, by their position, the one that lacks something first.
    pub routes: Vec<usize>,
    /// What it says, as Markdown.
    pub text: String,
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a valid built-in pattern")
}

static TABLE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?i)\b(?:from|into|update|join)\s+[`"\[]?([A-Za-z_][A-Za-z0-9_]*)"#));
static MODEL: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"\b([A-Z][A-Za-z0-9]*)(?:\.objects|\.query)?\.(?:find\w*|get\w*|filter\w*|all|count\w*|create\w*|update\w*|delete\w*|destroy|remove\w*|save\w*|insert\w*|upsert)\b",
    )
});
static STORE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\b(?:db|database|mongo)\.(?:collection\(\s*['\x22])?([A-Za-z_]\w*)|\b([a-z]\w*?)(?:Repository|Repo|Dao|Model)\."));
static WRITE: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)\b(?:insert\s+into|delete\s+from|update\s+\S+\s+set)\b|\.(?:save|create|update\w*|delete\w*|destroy|remove|insert\w*|upsert)\s*\(")
});
/// Parts of a request that name who the caller is or what the caller may do.
static ABOUT_RIGHTS: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)role|admin|owner|user_?id|\buid\b|account|tenant|org_?id|group|permission|scope")
});
/// Where the value is from the session or the signed-in user, and not chosen by the caller.
static OF_THE_USER: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)session|\.user\b|current_?user|principal|\bg\.user\b"));
/// Routes for signing in, which are public in most programs.
static SIGN_IN: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)log_?in|sign_?in|sign_?up|log_?out|register|forgot|reset.?password|password.?reset|oauth|callback|health")
});

/// The table or model that an operation is about.
fn data_of(operation: &Operation) -> Option<String> {
    if operation.tags.iter().any(|t| t.starts_with("file")) {
        return None;
    }
    let code = &operation.code;
    let sql = TABLE.captures(code).filter(|_| {
        operation.tags.iter().any(|t| t == "sql") || code.to_ascii_uppercase().contains("SELECT ") || WRITE.is_match(code)
    });
    if let Some(found) = sql {
        return Some(format!("table `{}`", found[1].to_ascii_lowercase()));
    }
    if let Some(found) = MODEL.captures(code) {
        return Some(format!("model `{}`", &found[1]));
    }
    let found = STORE.captures(code)?;
    let name = found.get(1).or_else(|| found.get(2))?.as_str();
    Some(format!("store `{name}`"))
}

/// The first part of a path that names something.
fn section(path: &str) -> Option<String> {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:api|rest|v\d+)$"));
    let part = path
        .split('/')
        .filter(|p| !p.is_empty() && !p.starts_with([':', '<', '{', '*']))
        .find(|p| !VERSION.is_match(p))?;
    Some(format!("/{part}"))
}

/// A route in a few words, for a lead.
pub fn title(route: &Route) -> String {
    let name = match (&route.method, &route.path) {
        (Some(method), Some(path)) => format!("{method} {path}"),
        (None, Some(path)) => path.clone(),
        (method, None) => format!("{} (path not known)", method.as_deref().unwrap_or(&route.handler)),
    };
    super::markdown::code_span(&name)
}

/// `file:line` as code.
pub fn at(file: &str, line: Option<i64>) -> String {
    let line = line.filter(|n| *n > 0).map(|n| format!(":{n}")).unwrap_or_default();
    super::markdown::code_span(&format!("{file}{line}"))
}

/// The file and line of a route.
pub fn place(route: &Route) -> String {
    at(&route.file, route.line)
}

fn changes_state(route: &Route) -> bool {
    let method = route.method.as_deref().is_some_and(|m| {
        ["POST", "PUT", "PATCH", "DELETE"].iter().any(|w| m.eq_ignore_ascii_case(w))
    });
    method || route.operations.iter().any(|o| WRITE.is_match(&o.code) || o.tags.iter().any(|t| t.contains("write")))
}

fn signs_in(route: &Route) -> bool {
    SIGN_IN.is_match(route.path.as_deref().unwrap_or_default()) || SIGN_IN.is_match(&route.handler)
}

/// What is known of a route for the comparison.
struct Known {
    data: BTreeSet<String>,
    section: Option<String>,
    /// Its protections by [`kind_of`], without those that every route has.
    protections: BTreeSet<String>,
}

/// What routes are compared by. The checks in the body of a handler are written for that handler,
/// so only having one can be compared.
fn kind_of(p: &Protection) -> String {
    match p.how.as_deref() {
        Some("body") => "a check in the handler".to_string(),
        _ => p.name.clone(),
    }
}

/// Why two routes should be alike, and how strong that is: 0 for data, 1 for the path.
fn kinship(a: &Known, b: &Known) -> Option<(u8, String)> {
    if let Some(data) = a.data.intersection(&b.data).next() {
        return Some((0, format!("both use {data}")));
    }
    match (&a.section, &b.section) {
        (Some(x), Some(y)) if x == y => Some((1, format!("both are under {}", super::markdown::code_span(x)))),
        _ => None,
    }
}

fn operation_words(operation: &Operation) -> String {
    let file = operation.file.as_deref().unwrap_or("an unknown file");
    format!("{} at {}", super::markdown::code_span(&operation.code), at(file, operation.line))
}

fn protection_words(p: &Protection) -> String {
    let how = p.how.as_deref().map(|h| format!("{h}, ")).unwrap_or_default();
    let file = p.file.as_deref().unwrap_or("an unknown file");
    format!("{} ({how}{})", super::markdown::code_span(&p.name), at(file, p.line))
}

/// The differences between similar routes, the most telling first.
pub fn compare(routes: &[Route]) -> Vec<Lead> {
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    for route in routes {
        let own: BTreeSet<String> = route.protections.iter().map(kind_of).collect();
        own.into_iter().for_each(|n| *names.entry(n).or_default() += 1);
    }
    // What every route has tells no route apart from another.
    let everywhere: BTreeSet<&String> =
        names.iter().filter(|(_, n)| routes.len() > 1 && **n == routes.len()).map(|(name, _)| name).collect();
    let known: Vec<Known> = routes
        .iter()
        .map(|r| Known {
            data: r.operations.iter().filter_map(data_of).collect(),
            section: r.path.as_deref().and_then(section),
            protections: r
                .protections
                .iter()
                .map(kind_of)
                .filter(|k| !everywhere.contains(k))
                .collect(),
        })
        .collect();
    let mut leads = Vec::new();
    let mut compared = BTreeSet::new();
    for (i, route) in routes.iter().enumerate() {
        let mut siblings: Vec<(u8, bool, usize, String)> = (0..routes.len())
            .filter(|&j| j != i)
            .filter_map(|j| {
                let (strength, why) = kinship(&known[i], &known[j])?;
                Some((strength, routes[j].method != route.method, j, why))
            })
            .collect();
        siblings.sort();
        let late = if signs_in(route) { 4 } else { 0 };
        let note = if late > 0 { " Its name reads like signing in, which is usually public." } else { "" };

        let mut missing = BTreeSet::new();
        for (strength, _, j, why) in &siblings {
            for name in known[*j].protections.difference(&known[i].protections) {
                if !missing.insert(name.clone()) {
                    continue;
                }
                let Some(has) = routes[*j].protections.iter().find(|p| &kind_of(p) == name) else { continue };
                compared.insert(i);
                leads.push(Lead {
                    rank: strength + late,
                    routes: vec![i, *j],
                    text: format!(
                        "{} at {} lacks {}, which {} at {} has; {why}.{note}",
                        title(route),
                        place(route),
                        protection_words(has),
                        title(&routes[*j]),
                        place(&routes[*j]),
                    ),
                });
            }
        }

        for operation in &route.operations {
            if operation.input != Some(true) || operation.principal != Some(false) {
                continue;
            }
            let data = data_of(operation);
            let found = siblings.iter().find_map(|(strength, _, j, why)| {
                let uses = |o: &&Operation| o.principal == Some(true) && (data.is_none() || data_of(o) == data);
                let same = routes[*j].operations.iter().find(uses);
                // Under one path, any operation that names the user shows the pattern.
                let any = routes[*j].operations.iter().find(|o| o.principal == Some(true));
                same.or_else(|| any.filter(|_| *strength == 1)).map(|o| (*strength, *j, why, o))
            });
            if let Some((strength, j, why, theirs)) = found {
                leads.push(Lead {
                    rank: strength + late,
                    routes: vec![i, j],
                    text: format!(
                        "{}: {} takes request input, and no value of the session or signed-in user reaches it. \
                         In {} such a value reaches {}; {why}.{note}",
                        title(route),
                        operation_words(operation),
                        title(&routes[j]),
                        operation_words(theirs),
                    ),
                });
            }
        }
    }

    let protected = routes.iter().enumerate().find(|(i, r)| changes_state(r) && !known[*i].protections.is_empty());
    if let Some((j, other)) = protected {
        for (i, route) in routes.iter().enumerate() {
            if !changes_state(route) || !known[i].protections.is_empty() || compared.contains(&i) {
                continue;
            }
            let late = if signs_in(route) { 4 } else { 0 };
            let note = if late > 0 { " Its name reads like signing in, which is usually public." } else { "" };
            let has: Vec<String> =
                other.protections.iter().filter(|p| known[j].protections.contains(&kind_of(p))).map(protection_words).collect();
            leads.push(Lead {
                rank: 2 + late,
                routes: vec![i, j],
                text: format!(
                    "{} at {} changes state and has no protection of its own, while {}, which also does, has {}.{note}",
                    title(route),
                    place(route),
                    title(other),
                    has.join(", "),
                ),
            });
        }
    }

    let mut reading: BTreeMap<(&str, &str), (&Protection, Vec<usize>)> = BTreeMap::new();
    for (i, route) in routes.iter().enumerate() {
        for p in &route.protections {
            for read in p.reads.iter().filter(|r| ABOUT_RIGHTS.is_match(r) && !OF_THE_USER.is_match(r)) {
                let users = reading.entry((&p.name, read)).or_insert((p, Vec::new()));
                users.1.push(i);
            }
        }
    }
    for ((_, read), (p, users)) in reading {
        let named: Vec<String> = users.iter().take(8).map(|&i| title(&routes[i])).collect();
        leads.push(Lead {
            rank: 0,
            text: format!(
                "{} reads {} from the request, which the caller chooses. It protects {}{}.",
                protection_words(p),
                super::markdown::code_span(read),
                named.join(", "),
                if users.len() > 8 { " and more" } else { "" },
            ),
            routes: users,
        });
    }
    leads.sort_by_key(|l| (l.rank, l.routes.first().copied()));
    leads
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn routes(values: Value) -> Vec<Route> {
        serde_json::from_value(values).unwrap()
    }

    fn login() -> Value {
        json!({"name": "login_required", "how": "annotation", "code": "@login_required", "file": "app.py", "line": 15, "reads": []})
    }

    #[test]
    fn a_route_is_compared_with_siblings_that_use_the_same_data() {
        let found = compare(&routes(json!([
            {"method": "GET", "path": "/orders/<id>", "handler": "show", "file": "app.py", "line": 10,
             "protections": [login()], "operations": [{"code": "db.execute('SELECT * FROM orders WHERE id=? AND owner=?')",
             "file": "app.py", "line": 12, "tags": ["sql"], "input": true, "principal": true}]},
            {"method": "POST", "path": "/export", "handler": "export", "file": "app.py", "line": 20,
             "protections": [], "operations": [{"code": "db.execute('SELECT * FROM orders WHERE id=' + i)",
             "file": "app.py", "line": 22, "tags": ["sql"], "input": true, "principal": false}]},
        ])));
        let text: Vec<&str> = found.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(found.len(), 2, "{text:?}");
        assert!(text[0].starts_with("`POST /export`") && text[0].contains("lacks `login_required`"), "{text:?}");
        assert!(text[0].contains("`GET /orders/<id>`") && text[0].contains("table `orders`"), "{text:?}");
        assert!(text[1].contains("no value of the session") && text[1].contains("`app.py:12`"), "{text:?}");
        assert!(found.iter().all(|l| l.routes == [1, 0]));
    }

    #[test]
    fn public_routes_without_siblings_are_not_leads() {
        let found = compare(&routes(json!([
            {"method": "GET", "path": "/", "handler": "home", "file": "a.js", "line": 1},
            {"method": "GET", "path": "/about", "handler": "about", "file": "a.js", "line": 2},
            {"method": "GET", "path": "/admin/users", "handler": "users", "file": "a.js", "line": 3,
             "protections": [login()]},
        ])));
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn a_state_changing_route_without_any_protection_is_a_lead_and_signing_in_comes_last() {
        let found = compare(&routes(json!([
            {"method": "POST", "path": "/session/login", "handler": "login", "file": "a.js", "line": 1},
            {"method": "DELETE", "path": "/posts/:id", "handler": "remove", "file": "a.js", "line": 2},
            {"method": "PUT", "path": "/profile", "handler": "profile", "file": "a.js", "line": 3,
             "protections": [login()]},
        ])));
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].text.contains("DELETE /posts/:id"), "{found:?}");
        assert!(found[1].text.contains("usually public"), "{found:?}");
    }

    #[test]
    fn what_every_route_has_does_not_count_and_roles_from_the_request_are_a_lead() {
        let log = json!({"name": "log", "reads": []});
        let admin = json!({"name": "isAdmin", "how": "middleware", "file": "a.js", "line": 4,
            "reads": ["req.body.role", "req.user.role", "req.headers.accept"]});
        let found = compare(&routes(json!([
            {"method": "POST", "path": "/a", "handler": "a", "file": "a.js", "line": 1, "protections": [log, admin]},
            {"method": "POST", "path": "/b", "handler": "b", "file": "a.js", "line": 2, "protections": [log]},
        ])));
        let text: Vec<&str> = found.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(found.len(), 2, "{text:?}");
        assert!(text[0].contains("`req.body.role`") && !text.join(" ").contains("req.user.role"), "{text:?}");
        assert!(text[1].starts_with("`POST /b`") && text[1].contains("no protection of its own"), "{text:?}");
    }

    #[test]
    fn checks_in_the_body_are_compared_by_being_there() {
        let body = |code: &str| json!({"name": code, "how": "body", "reads": []});
        let found = compare(&routes(json!([
            {"path": "/f/a", "handler": "a", "file": "a.js", "protections": [body("a != 1")]},
            {"path": "/f/b", "handler": "b", "file": "a.js", "protections": [body("b != 2")]},
            {"path": "/f/c", "handler": "c", "file": "a.js", "protections": [body("c != 3")]},
        ])));
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn an_unknown_principal_is_not_read_as_absent() {
        let found = compare(&routes(json!([
            {"path": "/x/1", "handler": "a", "file": "a.js", "operations": [
                {"code": "Order.findById(id)", "tags": [], "input": true, "principal": null}]},
            {"path": "/x/2", "handler": "b", "file": "a.js", "operations": [
                {"code": "Order.findOne({owner: me})", "tags": [], "input": true, "principal": true}]},
        ])));
        assert!(found.is_empty(), "{found:?}");
    }
}
