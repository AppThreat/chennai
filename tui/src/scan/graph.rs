//! What the graph of an atom says about a path, and what the rules make of it.
//!
//! A path is left out only for something that the graph shows: a call that takes the value and is on
//! the path, happens before the sink or decides whether the sink is reached, a condition that leaves
//! only known values, a value that the program makes itself, or fixed text before the value.

use super::rules::{Rule, TO_NUMBER};
use super::source::holds;
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// The most checks that a reason names.
const MAX_NOTES: usize = 4;

/// The facts of the engine about one path.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Facts {
    pub guards: Vec<Guard>,
    /// The calls that the value passes through.
    pub calls: Vec<Passed>,
    pub sink: Option<SinkCall>,
    /// The fixed texts of the statements on the path, and of what gives their names a value.
    pub literals: Vec<String>,
    /// What made the functions that the call at the end calls in its arguments.
    pub makers: Vec<String>,
    /// What the argument with the value starts with.
    pub starts: Vec<Start>,
    /// Texts with a fixed start that are put together on the way.
    pub path_starts: Vec<Start>,
    /// The values of the call that the program does not make itself, with what guards each of
    /// them. None when a value cannot be told.
    pub origin: Option<Vec<Vec<Guard>>>,
    /// Calls before the sink that have a word of a setting.
    pub settings: Vec<Before>,
    pub source: Option<Source>,
}

/// A check or a change that stands on a path, with its place when that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub what: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

impl Check {
    /// From the words for a place that the facts give, such as `a.py:3`.
    pub fn at(what: String, place: &str) -> Check {
        let found = place.rsplit_once(':').and_then(|(file, line)| Some((file, line.parse().ok()?)));
        Check { what, file: found.map(|f| f.0.to_string()), line: found.map(|f| f.1) }
    }
}

/// A condition or a call that stands between the value and the sink.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Guard {
    /// `condition`, `replaces`, `after`, `statement`, `before`, `start` or `route`.
    pub kind: String,
    pub file: String,
    pub line: u32,
    pub code: String,
    /// What the condition proves of the value when it holds.
    pub proves: Option<String>,
    /// Whether that says something about an address only.
    pub address: bool,
    /// Whether the value stands in a text without quotes, where escaping its quotes does not help.
    pub bare: bool,
    pub calls: Vec<GuardCall>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct GuardCall {
    /// The text of the call up to the bracket of its arguments.
    pub head: String,
    pub code: String,
    /// Whether the call said yes where the sink is reached. None when that cannot be told.
    pub holds: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Passed {
    pub head: String,
    pub code: String,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SinkCall {
    pub code: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Start {
    pub text: String,
    pub followed: bool,
    pub route: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Before {
    pub file: String,
    pub line: u32,
    pub code: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Source {
    /// Whether the path starts at a parameter.
    pub parameter: bool,
    /// The decorators of the function that the path starts in.
    pub annotations: Vec<String>,
    /// Its parameters.
    pub signature: String,
}

/// What a value may do at the call, which decides what proves it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    /// It names where a browser or a request goes.
    Address,
    /// It names a file, or becomes part of a command, a query or markup.
    Other,
}

/// The class of a rule, or None where the value itself being known says nothing.
fn class(rule: &str) -> Option<Class> {
    Some(match rule {
        "open-redirect" | "ssrf" => Class::Address,
        "path-traversal" | "file-inclusion" | "command-injection" | "sql-injection" | "code-injection"
        | "cross-site-scripting" | "ldap-injection" | "xpath-injection" | "jndi-injection" | "template-injection" => {
            Class::Other
        }
        _ => return None,
    })
}

/// Text that starts with a host and a `/`, with one `/`, or goes on after a `?`, so that a value
/// behind it does not choose the host.
static FIXED_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:https?://[\w.-]+(?::\d+)?/|(?:redirect:)?/\w|~/\w)|\?").unwrap());

/// A function whose name says that it checks a value.
static OWN_CHECK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:(?:is|check|validate|verify|ensure|has|in)_?(?:\w*_?)?(?:safe|valid|allowed|permitted|trusted|white_?list(?:ed)?|allow_?list(?:ed)?|url|uri|host|domain|path)|_*allow(?:ed)?_?redirect)$").unwrap()
});

fn place(file: &str, line: u32) -> String {
    format!("{file}:{line}")
}

/// Whether a call with the text `head` up to its arguments, and `code` in full, is `check`.
fn is_check(head: &str, code: &str, check: &str) -> bool {
    if check.ends_with('(') { head.ends_with(check) && holds(head, check) } else { holds(code, check) }
}

fn name_of(check: &str) -> String {
    check.trim_matches(['.', '(']).to_string()
}

impl Facts {
    /// Whether fixed text comes before the value in every way that the argument is made.
    pub fn fixed_start(&self) -> bool {
        let fixed = |s: &Start| s.route || s.followed && FIXED_PREFIX.is_match(&s.text);
        !self.path_starts.is_empty()
            || self.starts.iter().any(fixed) && self.starts.iter().all(|s| fixed(s) || !s.followed)
    }

    /// Whether the framework makes the address from the name of a route.
    pub fn is_route(&self) -> bool {
        self.starts.iter().any(|s| s.route) && self.starts.iter().all(|s| s.route || !s.followed)
    }

    /// The first conversion to a number that the value passes through.
    pub fn number(&self) -> Option<(String, String)> {
        static CAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\(\s*(?:int|integer|float|long)\s*\)").unwrap());
        self.calls.iter().find_map(|call| {
            let named = TO_NUMBER.iter().find(|n| call.head.strip_suffix('(') == Some(**n));
            let name = named.map(|n| n.to_string()).or_else(|| CAST.find(&call.code).map(|m| m.as_str().into()))?;
            Some((name, "it makes a number".into()))
        })
    }

    /// The first of `checks` that the value passes through, that decides whether the sink is
    /// reached, or that happens on the value before it. With the place of the call.
    pub fn check(&self, checks: &[&str]) -> Option<(String, String)> {
        for check in checks {
            let passed = self.calls.iter().find(|c| is_check(&c.head, &c.code, check));
            if let Some(call) = passed {
                return Some((name_of(check), place(&call.file, call.line)));
            }
            let guard = self.guards.iter().find(|g| g.kind != "before" && g.uses(check));
            if let Some(guard) = guard {
                return Some((name_of(check), place(&guard.file, guard.line)));
            }
            // A way of reading, such as a safe loader, is named in the call itself.
            let written = self.sink.as_ref().is_some_and(|s| !check.ends_with('(') && holds(&s.code, check));
            if written {
                return Some((name_of(check), "in the call".into()));
            }
            let before = self.settings.iter().find(|s| !check.ends_with('(') && holds(&s.code, check));
            if let Some(before) = before {
                return Some((name_of(check), place(&before.file, before.line)));
            }
        }
        None
    }

    /// The first of `settings` in a call that happens before the sink, with its place.
    pub fn setting(&self, settings: &[&str]) -> Option<(String, String)> {
        settings.iter().find_map(|setting| {
            let before = self.settings.iter().find(|s| s.code.contains(setting))?;
            Some((setting.to_string(), place(&before.file, before.line)))
        })
    }

    /// Why nothing that gets to the call can be dangerous, in words for the report.
    pub fn proven(&self, rule: &Rule, validators: &[&str]) -> Option<(String, Vec<Check>)> {
        let class = class(rule.id)?;
        let mut notes = BTreeSet::new();
        let mut used = Vec::new();
        for value in self.origin.as_ref()? {
            let guard = value.iter().find(|guard| {
                let shown = guard.proves.is_some() && (!guard.address || class == Class::Address);
                shown
                    || guard.kind != "before"
                        && rule.checks.iter().chain(validators).any(|check| guard.uses(check) && !(guard.bare && check.contains("escape_string")))
            })?;
            let named = guard.calls.iter().find(|call| {
                rule.checks.iter().chain(validators).any(|check| is_check(&call.head, &call.code, check))
            });
            let what = match (&guard.proves, named) {
                (Some(proves), _) => proves.clone(),
                (None, Some(call)) => format!("`{}`", call.head.trim_end_matches('(')),
                (None, None) => "a check".to_string(),
            };
            notes.insert(format!("{what} ({})", place(&guard.file, guard.line)));
            used.push(Check { what, file: Some(guard.file.clone()), line: Some(guard.line) });
        }
        if notes.is_empty() {
            return Some(("the program makes every value of the call itself".to_string(), Vec::new()));
        }
        let notes: Vec<_> = notes.into_iter().take(MAX_NOTES).collect();
        let reason = format!("every value of the call is checked or made by the program first, by {}", notes.join(" and "));
        Some((reason, used))
    }

    /// A guard on the value that does not leave the path out, though it may be meant to: a function
    /// whose name only sounds like a check, or a check whose outcome cannot be told.
    pub fn doubt(&self, rule: &Rule, validators: &[&str]) -> Option<String> {
        self.guards.iter().filter(|g| g.kind != "before").find_map(|guard| {
            guard.calls.iter().find_map(|call| {
                let head = call.head.trim_end_matches('(');
                let name = head.rsplit(['.', ':', '>']).next().unwrap_or(head);
                let at = place(&guard.file, guard.line);
                if call.head.ends_with('(') && OWN_CHECK.is_match(name) && call.holds != Some(false) {
                    return Some(format!(
                        "`{name}` is called on the value first ({at}); only its name says that it checks it"
                    ));
                }
                let listed = rule.checks.iter().chain(validators).any(|c| is_check(&call.head, &call.code, c));
                (listed && call.holds.is_none() && guard.kind != "statement").then(|| {
                    format!("`{name}` is used on the value ({at}), and it cannot be told what it decides")
                })
            })
        })
    }
}

impl Guard {
    /// Whether `check` is what keeps other values from the sink: a call that said yes where the
    /// sink is reached, or one that happens on every way to it and whose result nothing takes.
    fn uses(&self, check: &str) -> bool {
        self.calls.iter().any(|call| {
            is_check(&call.head, &call.code, check) && (call.holds == Some(true) || self.kind == "statement")
        })
    }
}
