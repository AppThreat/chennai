//! The comparison of the routes that the engine's `access` command lists.
//!
//! Missing checks show as a difference between routes that should be alike. Routes are siblings
//! when they use the same table or data model, or stand under the same first part of the path with
//! data of the same kind. Only protections that are about access are compared, and a route gets one
//! lead at most. A lead is a place to read, never a finding: a route may be public on purpose.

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
    /// The files with the functions that handle it.
    #[serde(deserialize_with = "or_default")]
    pub handler_files: Vec<String>,
    /// Whether what stands as the handler hands the request on, as a middleware does.
    pub handler_is_protection: bool,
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
    /// Whether it can turn a request away. None when that cannot be told.
    pub refuses: Option<bool>,
    /// Whether it looks at who is calling.
    pub identity: Option<bool>,
    /// The function of a library that it is made of.
    pub library: Option<String>,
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
    /// How many calls away from the handler it is. None means in the handler.
    pub depth: Option<i64>,
    /// Whether it picks its record by an id from the request, with no value of the signed-in user.
    #[serde(rename = "byId")]
    pub by_id: Option<bool>,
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
static STORE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"\b(?:db|database|mongo)\.(?:collection\(\s*['\x22])?([A-Za-z_]\w*)|\b([a-z]\w*Collection)\.|\b([a-z]\w*?)(?:Repository|Repo|Dao|Model)\.",
    )
});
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
/// Library functions and annotations that are known to authenticate or to authorise: express-jwt,
/// Passport, the decorators of Django, Flask-Login and Flask-JWT, those of Spring Security and
/// Jakarta, and a FastAPI dependency on the current user.
static AUTHENTICATES: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?x)\bexpress-jwt\b | \bexpressJwt\b | \bpassport\.authenticate\b | \bjwt_required\b |
            \b(?:login|permission|staff_member)_required\b | \buser_passes_test\b |
            \b(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|DenyAll)\b |
            \b(?:Depends|Security)\(\s*[\w.]*(?:current_\w*user|get_\w*user|auth)\w*",
    )
});
/// What stands before handlers for other reasons than access.
static OTHER_PURPOSE: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)rate.?limit|throttl|upload|multer|metric|pars(?:e|er|ing)|urlencoded|compress|challenge|captcha")
});
/// Library functions and annotations that ask only who is calling, not what the caller may do.
static SIGNS_IN: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"\bexpress-jwt\b|\bexpressJwt\b|\bpassport\.authenticate\b|\bjwt_required\b|\blogin_required\b")
});
/// Words of checks about what a caller may do.
static ABOUT_A_ROLE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)role|admin|permission|scope|group|staff|superuser|owner|tenant|authorit"));
/// A comparison of two values, and one with nothing, which only asks whether there is a value.
static COMPARES: LazyLock<Regex> = LazyLock::new(|| regex(r"[=!]==?|\.(?:includes|contains|equals|has)\(|\bin\b"));
static WITH_NOTHING: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"[=!]==?\s*(?:null\b|undefined\b|None\b|['"]undefined['"])"#));
/// A part of a request that names a user.
static A_USER_ID: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\b(?:user|owner|account)_?id\b"));
static DENIES_ALL: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)deny_?all"));
static PARAMETER: LazyLock<Regex> = LazyLock::new(|| regex(r"/[:<{*]"));
/// Routes for signing in, which are public in most programs.
static SIGN_IN: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)log_?in|sign_?in|sign_?up|log_?out|register|forgot|reset.?password|password.?reset|oauth|callback|health")
});

/// Whether a protection is about access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Yes,
    No,
    /// Its code was not seen, so nobody can tell.
    Unknown,
}

pub fn access_of(p: &Protection) -> Access {
    let has = |pattern: &Regex| named(p, pattern);
    // A check in the body of a handler can also be one of the input, so it has to look at the caller.
    if p.how.as_deref() == Some("body") {
        return if p.identity == Some(true) { Access::Yes } else { Access::No };
    }
    if has(&AUTHENTICATES) {
        return Access::Yes;
    }
    if OTHER_PURPOSE.is_match(&p.name) {
        return Access::No;
    }
    // What never turns a request away checks nothing, even when it looks at who sends it.
    match (p.refuses, p.identity) {
        (Some(false), _) => Access::No,
        (Some(true), _) | (_, Some(true)) => Access::Yes,
        (None, _) => Access::Unknown,
    }
}

/// Whether the name of a protection, the code that applies it or its library function matches.
fn named(p: &Protection, pattern: &Regex) -> bool {
    [Some(p.name.as_str()), p.code.as_deref(), p.library.as_deref()].iter().flatten().any(|t| pattern.is_match(t))
}

/// Whether nobody gets past a check without having signed in.
fn signs_the_caller_in(p: &Protection) -> bool {
    access_of(p) == Access::Yes
        && (named(p, &SIGNS_IN) || (p.identity == Some(true) && p.refuses == Some(true)))
}

/// Whether a protection refuses callers without a certain right, and not only those who are not signed
/// in. A name proves nothing, so its code has to compare the right, unless it is one of a library.
pub fn limits_to_a_role(p: &Protection) -> bool {
    static BY_LIBRARY: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?x)\b(?:PreAuthorize|Secured)\b.*(?:hasRole|hasAuthority|hasAnyRole|hasAnyAuthority|ROLE_) |
              \b(?:RolesAllowed|DenyAll)\b | \b(?:permission|staff_member)_required\b",
        )
    });
    static FOR_ANYONE: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?i)permitAll|anonymous|\bor\b|\|\||\{\s*\}"));
    static ANY_USER: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)['\x22](?:ROLE_)?(?:user|member|guest)['\x22]"));
    static NAMED_RIGHT: LazyLock<Regex> = LazyLock::new(|| {
        regex(r"(?i)(?:\b|_)(?:is|has|can)_?\w*(?:admin|role|permission|staff|superuser|owner|authorit)")
    });
    static DECIDES: LazyLock<Regex> = LazyLock::new(|| regex(r"\b(?:if|elif|unless|assert|require|return)\b"));
    let compares = |line: &str| {
        let about = ABOUT_A_ROLE.is_match(line) && COMPARES.is_match(&WITH_NOTHING.replace_all(line, ""));
        let comment = line.trim_start().starts_with(['#', '*']) || line.trim_start().starts_with("//");
        !comment && !ANY_USER.is_match(line) && (about || NAMED_RIGHT.is_match(line))
    };
    if access_of(p) != Access::Yes {
        return false;
    }
    if p.how.as_deref() == Some("body") {
        return p.refuses == Some(true) && compares(p.code.as_deref().unwrap_or(&p.name));
    }
    let Some(code) = p.definition["code"].as_str() else {
        let java = p.file.as_deref().is_some_and(|f| [".java", ".kt", ".scala"].iter().any(|e| f.ends_with(e)));
        let django = p.library.as_deref().is_some_and(|l| l.starts_with("django."));
        return (java || django) && named(p, &BY_LIBRARY) && !named(p, &FOR_ANYONE) && !named(p, &ANY_USER);
    };
    if p.refuses != Some(true) || p.identity != Some(true) {
        return false;
    }
    let own = p.definition["name"].as_str().filter(|n| !n.is_empty()).map(|n| regex(&format!(r"\b{}\b", regex::escape(n))));
    let code = own.map_or_else(|| code.into(), |own| own.replace_all(code, "_"));
    code.lines().any(|line| DECIDES.is_match(line) && compares(line))
}

fn about_a_role(p: &Protection) -> bool {
    named(p, &ABOUT_A_ROLE) || p.definition["code"].as_str().is_some_and(|c| ABOUT_A_ROLE.is_match(c))
}

/// Whether every record that a route reaches is one of the signed-in user.
fn keeps_to_the_user(route: &Route) -> bool {
    let mut records = near(route).filter(|o| data_of(o).is_some()).peekable();
    records.peek().is_some() && records.all(|o| o.principal == Some(true))
}

/// Whether the handler compares something with the signed-in user before it goes on.
fn compares_the_user(route: &Route) -> bool {
    route.protections.iter().filter(|p| p.how.as_deref() == Some("body") && access_of(p) == Access::Yes).any(|p| {
        let code = p.code.as_deref().unwrap_or(&p.name);
        COMPARES.is_match(&WITH_NOTHING.replace_all(code, ""))
    })
}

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
    let name = found.get(1).or_else(|| found.get(2)).or_else(|| found.get(3))?.as_str();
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
    /// The tables and models that its handler and the functions it calls use.
    data: BTreeSet<String>,
    /// Whether that is a table, a model, a store or files.
    kinds: BTreeSet<&'static str>,
    section: Option<String>,
    /// The path without its parameters.
    resource: Option<String>,
    /// Its access checks by [`kind_of`], without those that every route has.
    checks: BTreeSet<String>,
    /// Whether anything about access stands before it.
    checked: bool,
}

/// What protections are compared by. The checks in the body of a handler are written for that
/// handler, so only having one can be compared. Two functions with the same code apart from their
/// name are the same check.
fn kind_of(p: &Protection) -> String {
    if p.how.as_deref() == Some("body") {
        return "a check in the handler".to_string();
    }
    let definition = &p.definition;
    let (Some(code), Some(name)) = (definition["code"].as_str(), definition["name"].as_str()) else {
        return p.name.clone();
    };
    let without = |text: &str| {
        let named = regex(&format!(r"\b{}\b", regex::escape(name)));
        named.replace_all(text, "_").split_whitespace().collect::<Vec<_>>().join(" ")
    };
    format!("{} {}", without(p.code.as_deref().unwrap_or(&p.name)), without(code))
}

/// The operations of a handler and of the functions that it calls itself.
fn near(route: &Route) -> impl Iterator<Item = &Operation> {
    route.operations.iter().filter(|o| o.depth.unwrap_or(0) <= 1)
}

fn kind_of_data(operation: &Operation) -> Option<&'static str> {
    if operation.tags.iter().any(|t| t.starts_with("file")) {
        return Some("files");
    }
    let data = data_of(operation)?;
    ["table", "model", "store"].into_iter().find(|k| data.starts_with(k))
}

fn known(routes: &[Route]) -> Vec<Known> {
    let used: Vec<BTreeSet<String>> = routes.iter().map(|r| near(r).filter_map(data_of).collect()).collect();
    let mut users: BTreeMap<&String, usize> = BTreeMap::new();
    used.iter().flatten().for_each(|d| *users.entry(d).or_default() += 1);
    // A table that much of the program reads, such as that of the users, makes no two routes alike.
    let common = (routes.len() / 4).max(8);
    let kinds: Vec<BTreeSet<String>> = routes
        .iter()
        .map(|r| r.protections.iter().filter(|p| access_of(p) == Access::Yes).map(kind_of).collect())
        .collect();
    let mut having: BTreeMap<&String, usize> = BTreeMap::new();
    kinds.iter().flatten().for_each(|k| *having.entry(k).or_default() += 1);
    routes
        .iter()
        .zip(&used)
        .zip(&kinds)
        .map(|((r, data), own)| Known {
            data: data.iter().filter(|d| users[*d] <= common).cloned().collect(),
            kinds: near(r).filter_map(kind_of_data).collect(),
            section: r.path.as_deref().and_then(section),
            resource: r.path.as_deref().map(|p| {
                let parts = p.split('/').filter(|p| !p.is_empty() && !p.starts_with([':', '<', '{', '*']));
                parts.collect::<Vec<_>>().join("/")
            }),
            // What every route has tells no route apart from another.
            checks: own.iter().filter(|k| routes.len() == 1 || having[*k] < routes.len()).cloned().collect(),
            checked: !own.is_empty(),
        })
        .collect()
}

/// Why two routes should be alike, and how strong that is: 0 for data, 1 for the path.
fn kinship(a: &Known, b: &Known) -> Option<(u8, String)> {
    if let Some(data) = a.data.intersection(&b.data).next() {
        return Some((0, format!("both use {data}")));
    }
    let (Some(x), Some(y)) = (&a.section, &b.section) else { return None };
    let alike = a.resource == b.resource || !a.kinds.is_disjoint(&b.kinds);
    (x == y && alike).then(|| (1, format!("both are under {}", super::markdown::code_span(x))))
}

/// The most characters of code that a lead quotes.
const QUOTED: usize = 60;

fn operation_words(operation: &Operation) -> String {
    let file = operation.file.as_deref().unwrap_or("an unknown file");
    let mut code: String = operation.code.split_whitespace().collect::<Vec<_>>().join(" ");
    if let Some((end, _)) = code.char_indices().nth(QUOTED) {
        code.truncate(end);
        code.push_str("...");
    }
    format!("{} at {}", super::markdown::code_span(&code), at(file, operation.line))
}

fn protection_words(p: &Protection) -> String {
    let how = p.how.as_deref().map(|h| format!("{h}, ")).unwrap_or_default();
    let file = p.file.as_deref().unwrap_or("an unknown file");
    format!("{} ({how}{})", super::markdown::code_span(&p.name), at(file, p.line))
}

fn denies_all(route: &Route) -> bool {
    route.protections.iter().any(|p| DENIES_ALL.is_match(&p.name))
}

/// The access check of a route that is compared as `kind`.
fn check_of<'a>(route: &'a Route, kind: &str) -> Option<&'a Protection> {
    route.protections.iter().find(|p| access_of(p) == Access::Yes && kind_of(p) == kind)
}

fn picks_by_id(route: &Route) -> bool {
    route.path.as_deref().is_some_and(|p| PARAMETER.is_match(p))
}

/// Whether the function of a protection gives a value to this part of the request itself, as a
/// middleware that puts the signed-in user there does.
fn sets(p: &Protection, part: &str) -> bool {
    let set = regex(&format!(r"{}\s*=(?:[^=]|$)", regex::escape(part)));
    p.definition["code"].as_str().is_some_and(|code| set.is_match(code))
}

/// Whether a route reads something that the caller picks by its id.
fn reads_by_id(route: &Route) -> bool {
    picks_by_id(route) && near(route).any(|o| o.input == Some(true) && data_of(o).is_some())
}

/// What one route may lack, and by how much that stands out.
fn lead_for(routes: &[Route], known: &[Known], i: usize) -> Option<Lead> {
    let (route, own) = (&routes[i], &known[i]);
    // A route that turns everyone away lacks nothing, and is no example of what another needs.
    if denies_all(route) {
        return None;
    }
    let mut siblings: Vec<(u8, bool, usize, String)> = (0..routes.len())
        .filter(|&j| j != i && !denies_all(&routes[j]))
        .filter_map(|j| {
            let (strength, why) = kinship(own, &known[j])?;
            Some((strength, routes[j].method != route.method, j, why))
        })
        .collect();
    siblings.sort();
    let subject = format!("{} at {}", title(route), place(route));
    let signed_in = route.protections.iter().any(signs_the_caller_in);
    let other = |j: usize| format!("{} at {}", title(&routes[j]), place(&routes[j]));

    // Whether this route should have what a sibling has.
    let expected = |p: &Protection, strength: u8, j: usize| {
        // A second way of asking who is calling adds nothing.
        if signed_in && signs_the_caller_in(p) && !about_a_role(p) {
            return false;
        }
        // A role is asked for by what a route does, which shared data alone does not tell.
        if about_a_role(p) && (keeps_to_the_user(route) || own.section != known[j].section) {
            return false;
        }
        // A check in a handler is written for its records, so only a route that picks one needs it.
        p.how.as_deref() != Some("body") || (strength == 0 && picks_by_id(route))
    };
    // What is set on a route says more than what one handler does for itself.
    let lacking = [false, true].into_iter().find_map(|in_handler| {
        siblings.iter().find_map(|(strength, _, j, why)| {
            let missing = known[*j].checks.difference(&own.checks).filter_map(|k| check_of(&routes[*j], k));
            let has = missing
                .filter(|p| (p.how.as_deref() == Some("body")) == in_handler)
                .find(|p| expected(p, *strength, *j))?;
            let text = format!("{subject} lacks {}, which {} has; {why}.", protection_words(has), other(*j));
            Some(Lead { rank: 1 + strength, routes: vec![i, *j], text })
        })
    });
    // A route for a role may well reach any record.
    let for_a_role = route.protections.iter().any(|p| access_of(p) == Access::Yes && about_a_role(p));
    let owns = for_a_role || compares_the_user(route);
    let unbound = near(route).filter(|o| !owns && o.input == Some(true) && o.principal == Some(false)).find_map(|op| {
        let data = data_of(op);
        siblings.iter().find_map(|(strength, _, j, why)| {
            let near_by = own.section.is_some() && own.section == known[*j].section;
            let bound = |o: &&Operation| o.principal == Some(true);
            let same = near(&routes[*j]).filter(bound).find(|o| data.is_none() || data_of(o) == data);
            // Under one path, any operation that names the user shows the pattern.
            let theirs = same.or_else(|| near(&routes[*j]).find(bound).filter(|_| near_by))?;
            let text = format!(
                "{subject}: {} takes request input and nothing of the signed-in user, unlike {} in {}; {why}.",
                operation_words(op),
                operation_words(theirs),
                title(&routes[*j]),
            );
            Some(Lead { rank: 1 + strength, routes: vec![i, *j], text })
        })
    });
    let open = || {
        let (writes, reads) = (changes_state(route), reads_by_id(route));
        if own.checked || !(writes || reads) || (route.method.is_none() && route.operations.is_empty()) {
            return None;
        }
        // A sibling is the best example of a route that has a check.
        let guarded = |j: &usize| *j != i && !known[*j].checks.is_empty() && !denies_all(&routes[*j]);
        let set_on_it = |j: &usize| {
            guarded(j) && known[*j].checks.iter().any(|k| check_of(&routes[*j], k).is_some_and(|p| p.how.as_deref() != Some("body")))
        };
        let near_by = || siblings.iter().map(|s| s.2);
        let j = near_by()
            .find(set_on_it)
            .or_else(|| (0..routes.len()).find(set_on_it))
            .or_else(|| near_by().find(guarded))
            .or_else(|| (0..routes.len()).find(guarded))?;
        let has = known[j]
            .checks
            .iter()
            .filter_map(|k| check_of(&routes[j], k))
            .min_by_key(|p| p.how.as_deref() == Some("body"))?;
        let what = if writes { "changes data" } else { "reads by an id from the request" };
        let text = format!(
            "{subject} {what} and has no access check, while {} has {}.",
            title(&routes[j]),
            protection_words(has),
        );
        Some(Lead { rank: if writes { 3 } else { 4 }, routes: vec![i, j], text })
    };
    let unowned = || unowned_record(routes, i);
    let mut lead = [lacking, unbound].into_iter().flatten().min_by_key(|l| l.rank).or_else(open).or_else(unowned)?;
    if signs_in(route) {
        lead.rank += 10;
        lead.text.push_str(" Its name reads like signing in, which is usually public.");
    }
    Some(lead)
}

/// A record that a signed-in caller picks by its id, and that nothing compares with the caller.
/// Nothing is needed beside it to see that, so it says less than a difference between siblings.
fn unowned_record(routes: &[Route], i: usize) -> Option<Lead> {
    let route = &routes[i];
    // A route for a role may well reach any record.
    let mut checks = route.protections.iter().filter(|p| access_of(p) == Access::Yes).peekable();
    if checks.peek().is_none() || checks.any(about_a_role) || compares_the_user(route) {
        return None;
    }
    let ties = |operation: &Operation| {
        let data = data_of(operation)?;
        let users = |o: &Operation| o.principal == Some(true) && data_of(o).as_ref() == Some(&data);
        let j = (0..routes.len()).find(|&j| j != i && near(&routes[j]).any(users))?;
        Some((j, data))
    };
    let picked = near(route).filter(|o| o.by_id == Some(true) && o.input == Some(true) && o.principal == Some(false));
    let (rank, operation, tied) = picked
        .filter_map(|o| {
            let tied = ties(o);
            let writes = WRITE.is_match(&o.code) || o.tags.iter().any(|t| t.contains("write"));
            // Records that are known to be of a user come first, and among them those that are changed.
            let rank = 5 + u8::from(!writes) + 2 * u8::from(tied.is_none());
            // Reading what no route ties to a user, by an id that is not in the path, is a lookup, such
            // as that of a price.
            (writes || tied.is_some() || picks_by_id(route)).then_some((rank, o, tied))
        })
        .min_by_key(|(rank, ..)| *rank)?;
    let owner = match &tied {
        Some((j, data)) => format!("{} reaches {data} with a value of the signed-in user.", title(&routes[*j])),
        None => "Nothing shows whether that record belongs to a user.".to_string(),
    };
    let text = format!(
        "{} at {}: {} picks a record by an id from the request, and nothing compares it with the signed-in user. {owner}",
        title(route),
        place(route),
        operation_words(operation),
    );
    Some(Lead { rank, routes: vec![i], text })
}

/// The paths on which a generator of resources stores the body of a request, as the engine says in
/// what it could not resolve.
pub fn created_paths(unknown: &str) -> Vec<&str> {
    let paths = unknown.split_once("stores the body of a request as a new record on ").map(|(_, p)| p);
    paths.map_or_else(Vec::new, |p| p.split(", ").map(str::trim).collect())
}

/// Generated create paths on which a protection reads the id of a user from the request, and none
/// sets it: the caller may choose whose record it is.
pub fn chosen_owners(routes: &[Route], created: &BTreeSet<&str>) -> Vec<Lead> {
    let mut leads = Vec::new();
    for path in created {
        let at_path = |r: &Route| format!("{} {}", r.method.as_deref().unwrap_or(""), r.path.as_deref().unwrap_or("")) == *path;
        let found = routes.iter().enumerate().filter(|(_, r)| at_path(r)).find_map(|(i, r)| {
            r.protections.iter().find_map(|p| {
                let read = p.reads.iter().find(|read| {
                    A_USER_ID.is_match(read)
                        && !OF_THE_USER.is_match(read)
                        && !r.protections.iter().any(|other| sets(other, read))
                })?;
                Some((i, p, read))
            })
        });
        if let Some((i, p, read)) = found {
            let text = format!(
                "{} at {} stores the body of the request as a new record (generated code), {} reads {} there, and \
                 nothing sets it from the signed-in user, so the caller may choose whose record it is.",
                title(&routes[i]),
                place(&routes[i]),
                super::markdown::code_span(&p.name),
                super::markdown::code_span(read),
            );
            leads.push(Lead { rank: 0, routes: vec![i], text });
        }
    }
    leads
}

/// Protections that take from the request what says who the caller is or what the caller may do.
fn rights_from_the_request(routes: &[Route]) -> Vec<Lead> {
    let mut reading: BTreeMap<(&str, &str), (&Protection, Vec<usize>)> = BTreeMap::new();
    for (i, route) in routes.iter().enumerate() {
        for p in route.protections.iter().filter(|p| access_of(p) == Access::Yes) {
            let chosen = |r: &&String| ABOUT_RIGHTS.is_match(r) && !OF_THE_USER.is_match(r) && !sets(p, r);
            for read in p.reads.iter().filter(chosen) {
                let users = reading.entry((&p.name, read)).or_insert((p, Vec::new()));
                users.1.push(i);
            }
        }
    }
    let lead = |((_, read), (p, users)): ((&str, &str), (&Protection, Vec<usize>))| {
        let named: Vec<String> = users.iter().take(5).map(|&i| title(&routes[i])).collect();
        let more = if users.len() > 5 { " and more" } else { "" };
        let text = format!(
            "{} reads {} from the request, which the caller chooses. It protects {}{more}.",
            protection_words(p),
            super::markdown::code_span(read),
            named.join(", "),
        );
        Lead { rank: 0, text, routes: users }
    };
    reading.into_iter().map(lead).collect()
}

/// The differences between similar routes, the most telling first: one for each handler at most.
pub fn compare(routes: &[Route]) -> Vec<Lead> {
    let known = known(routes);
    let mut leads: Vec<Lead> = (0..routes.len()).filter_map(|i| lead_for(routes, &known, i)).collect();
    // Within a rank, what changes data comes first.
    leads.sort_by_key(|l| (l.rank, !changes_state(&routes[l.routes[0]]), l.routes[0]));
    // One function can answer several paths.
    let mut seen = BTreeSet::new();
    leads.retain(|l| {
        let route = &routes[l.routes[0]];
        let first = route.operations.first().map(|o| (o.file.clone(), o.line));
        let where_ = first.unwrap_or_else(|| (Some(route.file.clone()), route.line));
        seen.insert((route.handler.clone(), where_, route.method.clone()))
    });
    let mut all = rights_from_the_request(routes);
    all.append(&mut leads);
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn routes(values: Value) -> Vec<Route> {
        serde_json::from_value(values).unwrap()
    }

    fn login() -> Value {
        json!({"name": "login_required", "how": "annotation", "code": "@login_required", "file": "app.py", "line": 15, "reads": [],
            "refuses": true, "identity": true})
    }

    fn middleware(name: &str, body: &str) -> Value {
        json!({"name": name, "how": "middleware", "code": name, "file": "a.js", "line": 1, "refuses": true,
            "definition": {"name": name, "code": format!("function {name}(req, res, next) {{ {body} }}")}})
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
        // One lead for the route, although it also takes input without the user.
        assert_eq!(found.len(), 1, "{text:?}");
        assert!(text[0].starts_with("`POST /export`") && text[0].contains("lacks `login_required`"), "{text:?}");
        assert!(text[0].contains("`GET /orders/<id>`") && text[0].contains("table `orders`"), "{text:?}");
        assert_eq!(found[0].routes, [1, 0]);
    }

    #[test]
    fn input_without_the_user_is_a_lead_next_to_a_sibling_that_uses_it() {
        let route = |id: i64, principal: bool, depth: i64| {
            json!({"method": "GET", "path": format!("/orders/{id}/<x>"), "handler": format!("h{id}"), "file": "app.py",
                "line": id, "protections": [login()], "operations": [{"code": "Order.findOne(x)", "file": "app.py",
                "line": id, "input": true, "principal": principal, "depth": depth}]})
        };
        let found = compare(&routes(json!([route(1, true, 0), route(2, false, 1)])));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].text.contains("nothing of the signed-in user") && found[0].routes == [1, 0], "{found:?}");
        // What is deeper than the functions of the handler says nothing about its data.
        assert!(compare(&routes(json!([route(1, true, 0), route(2, false, 2)]))).is_empty());
    }

    #[test]
    fn a_table_that_many_routes_use_makes_none_of_them_alike() {
        let all: Vec<Value> = (0..9)
            .map(|i| {
                let protections = if i == 0 { json!([login()]) } else { json!([]) };
                json!({"method": "GET", "path": format!("/p{i}"), "handler": format!("h{i}"), "file": "a.py",
                    "line": i, "protections": protections,
                    "operations": [{"code": "User.findOne(x)", "tags": [], "input": false}]})
            })
            .collect();
        assert!(compare(&routes(json!(all.clone()))).is_empty());
        assert_eq!(compare(&routes(json!(all[..8]))).len(), 7);
    }

    #[test]
    fn what_is_not_about_access_makes_no_lead() {
        let limit = json!({"name": "rateLimit({ max: 1 })", "how": "middleware", "refuses": true});
        let parser = json!({"name": "jsonParser", "how": "middleware", "refuses": false});
        let upload = json!({"name": "upload.single('f')", "how": "middleware", "refuses": true});
        let unseen = json!({"name": "helmet()", "how": "middleware"});
        let found = compare(&routes(json!([
            {"method": "GET", "path": "/a/:id", "handler": "a", "file": "a.js", "line": 1,
             "protections": [limit, parser, upload, unseen]},
            {"method": "GET", "path": "/a/:id", "handler": "b", "file": "a.js", "line": 2},
        ])));
        assert!(found.is_empty(), "{found:?}");
        let passport = serde_json::from_value(json!({"name": "passport.authenticate('jwt')"})).unwrap();
        assert_eq!(access_of(&passport), Access::Yes);
    }

    fn signed_in() -> Value {
        json!({"name": "signedIn()", "how": "middleware", "library": "express-jwt:expressJwt"})
    }

    #[test]
    fn a_record_picked_by_an_id_is_a_lead_and_one_that_is_tied_to_a_user_comes_first() {
        let route = |path: &str, code: &str, principal: bool, checks: Value| {
            json!({"method": "PUT", "path": path, "handler": path, "file": "a.js", "protections": checks,
                "operations": [{"code": code, "input": true, "principal": principal, "byId": !principal}]})
        };
        let check = |how: &str, code: &str| json!([signed_in(), {"name": code, "how": how, "code": code,
            "refuses": true, "identity": true}]);
        let found = compare(&routes(json!([
            route("/a/:id", "Delivery.findOne(id)", false, json!([signed_in()])),
            route("/b/:id", "Basket.update(id)", false, json!([signed_in()])),
            route("/c", "Basket.findAll(me)", true, json!([signed_in()])),
            route("/d/:id", "Note.update(id)", false, check("body", "note.owner !== user.id")),
            route("/e/:id", "Memo.update(id)", false, check("body", "user === undefined")),
            // A lookup by an id that the path does not name.
            route("/f", "Price.findOne(id)", false, json!([signed_in()])),
            // A route for a role reaches the records of everyone.
            route("/g/:id", "Basket.destroy(id)", false, json!([signed_in(), middleware("onlyAdmin", "deny()")])),
        ])));
        let text: Vec<&str> = found.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(found.iter().map(|l| l.routes[0]).collect::<Vec<_>>(), [1, 4, 0], "{text:?}");
        assert!(text[0].contains("in `PUT /c`; both use model `Basket`"), "{text:?}");
        assert!(text[2].contains("Nothing shows whether that record belongs to a user"), "{text:?}");
    }

    #[test]
    fn a_route_that_already_signs_in_lacks_no_other_sign_in_but_can_lack_a_role() {
        let other = middleware("addUser", "req.body.userId = users.of(req).id");
        let mut other = other;
        other["identity"] = json!(true);
        let admin = json!({"name": "onlyAdmin", "how": "middleware", "refuses": true, "identity": true});
        let found = |second: Value| {
            compare(&routes(json!([
                {"method": "GET", "path": "/w", "handler": "a", "file": "a.js", "line": 1, "protections": [signed_in()]},
                {"method": "PUT", "path": "/w", "handler": "b", "file": "a.js", "line": 2,
                 "protections": [signed_in(), second]},
            ])))
        };
        assert!(found(other).is_empty());
        assert!(found(admin)[0].text.contains("lacks `onlyAdmin`"));
    }

    #[test]
    fn a_role_is_not_expected_of_a_route_that_keeps_to_the_user_or_stands_elsewhere() {
        let admin = json!({"name": "onlyAdmin", "how": "middleware", "refuses": true, "identity": true});
        let route = |path: &str, protections: Value, principal: bool| {
            json!({"method": "GET", "path": path, "handler": path, "file": "a.js", "protections": protections,
                "operations": [{"code": "Order.findAll(x)", "input": false, "principal": principal}]})
        };
        let found = |path: &str, principal: bool| {
            compare(&routes(json!([
                route("/orders/all", json!([signed_in(), admin]), false),
                route(path, json!([signed_in()]), principal),
            ])))
        };
        assert_eq!(found("/orders", false).len(), 1);
        assert!(found("/orders", true).is_empty());
        assert!(found("/basket", false).is_empty());
    }

    #[test]
    fn input_validation_is_no_access_check() {
        let validation = json!({"name": "!password", "how": "body", "refuses": true, "identity": false});
        assert_eq!(access_of(&serde_json::from_value(validation).unwrap()), Access::No);
    }

    #[test]
    fn a_generated_create_path_is_a_lead_when_the_caller_can_name_the_user() {
        let entry = "the routes that x.resource makes are not listed; it stores the body of a request as a new record on POST /api/a, POST /api/b";
        let created: BTreeSet<&str> = created_paths(entry).into_iter().collect();
        assert_eq!(created.len(), 2);
        let hook = json!({"name": "hook", "reads": ["req.body.UserId"]});
        let sets_it = json!({"name": "addUser", "definition": {"code": "req.body.UserId = me.id"}});
        let route = |path: &str, protections: Value| json!({"method": "POST", "path": path, "protections": protections});
        let all = routes(json!([route("/api/a", json!([hook])), route("/api/b", json!([hook, sets_it]))]));
        let found = chosen_owners(&all, &created);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].text.contains("`POST /api/a`") && found[0].routes == [0], "{found:?}");
    }

    #[test]
    fn a_function_made_of_a_known_library_is_a_check_and_a_hook_is_not() {
        let made: Protection = serde_json::from_value(signed_in()).unwrap();
        assert_eq!(access_of(&made), Access::Yes);
        let hook = json!({"name": "verify.feedbackChallenge()", "how": "middleware", "refuses": false, "identity": true});
        assert_eq!(access_of(&serde_json::from_value(hook).unwrap()), Access::No);
    }

    #[test]
    fn a_route_that_turns_everyone_away_lacks_nothing_and_a_value_that_is_set_is_not_read() {
        let found = compare(&routes(json!([
            {"method": "PUT", "path": "/u/:id", "handler": "a", "file": "a.js", "line": 1,
             "protections": [middleware("denyAll", "res.sendStatus(401)")]},
            {"method": "GET", "path": "/u/:id", "handler": "b", "file": "a.js", "line": 2,
             "protections": [json!({"name": "addUser", "how": "middleware", "refuses": true, "reads": ["req.body.userId"],
                "definition": {"name": "addUser", "code": "req.body.userId = users.of(req).id"}})]},
        ])));
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn two_functions_with_the_same_body_are_one_check() {
        let same = "if (!req.session.admin) return res.sendStatus(403); next()";
        let found = |other: &str| {
            compare(&routes(json!([
                {"method": "POST", "path": "/u/a", "handler": "a", "file": "a.js", "line": 1,
                 "protections": [middleware("requireStaff", same)]},
                {"method": "POST", "path": "/u/a", "handler": "b", "file": "a.js", "line": 2,
                 "protections": [middleware("requireAdmin", other)]},
            ])))
        };
        assert!(found(same).is_empty(), "{:?}", found(same));
        assert!(!found("next()").is_empty());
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
        let log = json!({"name": "log", "reads": [], "refuses": false});
        let admin = json!({"name": "isAdmin", "how": "middleware", "file": "a.js", "line": 4, "refuses": true,
            "reads": ["req.body.role", "req.user.role", "req.headers.accept"]});
        let found = compare(&routes(json!([
            {"method": "POST", "path": "/a", "handler": "a", "file": "a.js", "line": 1, "protections": [log, admin]},
            {"method": "POST", "path": "/b", "handler": "b", "file": "a.js", "line": 2, "protections": [log]},
        ])));
        let text: Vec<&str> = found.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(found.len(), 2, "{text:?}");
        assert!(text[0].contains("`req.body.role`") && !text.join(" ").contains("req.user.role"), "{text:?}");
        assert!(text[1].starts_with("`POST /b`") && text[1].contains("no access check"), "{text:?}");
    }

    #[test]
    fn checks_in_the_body_are_compared_by_being_there() {
        let body = |code: &str| json!({"name": code, "how": "body", "reads": [], "identity": true});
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
