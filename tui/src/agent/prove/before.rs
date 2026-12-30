//! What a route runs before its handler, compared with what the test of an access proof runs.
//!
//! A test that calls a handler directly leaves out the middleware that was set for the route or for
//! a part of the path. Such a middleware can overwrite the very value that the attack changes, and
//! then the test shows a weakness that the program does not have. So a proof has to run each access
//! check that stands before the route, or say why the check does not matter.

use super::super::reproduce::Bench;
use super::super::routes::{access_of, Access, Protection, Route};
use super::text;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

const MAX_WHY_BYTES: usize = 2 * 1024;

static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"'[^']*'|"[^"]*"|`[^`]*`"#).unwrap());
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_$][\w$]*").unwrap());

/// The function that an expression calls last, or else the name that it ends with: `addItem` of
/// `wrap(items.addItem())` and `needRole` of `needRole({ role: "admin" })`.
fn last_name(code: &str) -> Option<String> {
    let bare = QUOTED.replace_all(code, "");
    let called = WORD.find_iter(&bare).filter(|m| bare[m.end()..].starts_with('(')).last();
    called.or_else(|| WORD.find_iter(&bare).last()).map(|m| m.as_str().to_string())
}

/// The names that the handler of a route can have in the code: it is also written without a call,
/// as in `wrap(items.addItem)`.
pub(crate) fn handler_names(code: &str) -> impl Iterator<Item = String> {
    let bare = QUOTED.replace_all(code, "");
    let last = WORD.find_iter(&bare).last().map(|m| m.as_str().to_string());
    last.into_iter().chain(last_name(code))
}

fn words(code: &str) -> BTreeSet<&str> {
    WORD.find_iter(code).map(|m| m.as_str()).collect()
}

/// The access checks that a call of the handler alone does not run. A decorator or an annotation
/// belongs to the handler, and a check in the body is in it.
fn set_before(route: &Route) -> Vec<&Protection> {
    let mut seen = BTreeSet::new();
    route
        .protections
        .iter()
        .filter(|p| matches!(p.how.as_deref(), Some("middleware" | "prefix")) && access_of(p) == Access::Yes)
        .filter(|p| seen.insert(p.name.as_str()))
        .collect()
}

/// The reason that the call gives for leaving out a check.
fn reason<'a>(left_out: &'a [Value], name: &str) -> Option<&'a str> {
    left_out
        .iter()
        .filter(|l| l["check"].as_str().and_then(last_name).is_some_and(|n| n == name))
        .find_map(|l| l["why"].as_str().filter(|w| !w.trim().is_empty()))
}

/// What a test calls a file by when it loads it: `basket` for `routes/basket.ts`, and the folder for
/// a file such as `users/index.ts`.
fn module(file: &str) -> String {
    let path = Path::new(file);
    let stem = |p: &Path| p.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    match stem(path).as_str() {
        "index" | "__init__" | "mod" => path.parent().map(stem).unwrap_or_default(),
        own => own.to_string(),
    }
}

/// Whether the test names this module, also with a character that no name in code has (`2fa`).
fn has_module(test: &str, module: &str) -> bool {
    let inside = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    !module.is_empty()
        && test.match_indices(module).any(|(at, found)| {
            !test[..at].ends_with(inside) && !test[at + found.len()..].starts_with(inside)
        })
}

/// Compare the route that the test drives with what the test names. It is one whose handler the
/// test names together with its file. One in the file of the sink comes first and one in the file
/// of the reference last, and then the one that the test comes closest to.
pub(super) fn compare(
    routes: &[Route],
    sink: &str,
    reference: Option<&str>,
    test: &str,
    left_out: &[Value],
) -> Result<Option<Value>, String> {
    let named = words(test);
    let mut best: Option<(_, &Route, Vec<&Protection>, Vec<Value>)> = None;
    for route in routes.iter().filter(|r| !r.handler_is_protection) {
        let loaded: Vec<&String> = route.handler_files.iter().filter(|f| has_module(test, &module(f))).collect();
        if loaded.is_empty() || !handler_names(&route.handler).any(|h| named.contains(h.as_str())) {
            continue;
        }
        let far = if loaded.iter().any(|f| *f == sink) {
            0
        } else {
            1 + u8::from(loaded.iter().all(|f| Some(f.as_str()) == reference))
        };
        let (mut missing, mut before) = (Vec::new(), Vec::new());
        for p in set_before(route) {
            let name = last_name(&p.name).unwrap_or_default();
            let place = json!({"check": p.name, "file": p.file, "line": p.line});
            if named.contains(name.as_str()) {
                before.push(json!({"in_test": true, "at": place}));
            } else if let Some(why) = reason(left_out, &name) {
                before.push(json!({"in_test": false, "at": place, "why_left_out": why}));
            } else {
                missing.push(p);
            }
        }
        let rank = (far, missing.len());
        if best.as_ref().is_none_or(|(other, ..)| rank < *other) {
            best = Some((rank, route, missing, before));
        }
    }
    let Some((_, route, missing, before)) = best else { return Ok(None) };
    let title = format!(
        "{} {}",
        route.method.as_deref().unwrap_or("any method"),
        route.path.as_deref().unwrap_or("at an unknown path")
    );
    if missing.is_empty() {
        return Ok(Some(json!({"route": title, "before_the_handler": before})));
    }
    let listed: Vec<String> = missing
        .iter()
        .map(|p| {
            let place = match (&p.file, p.line) {
                (Some(file), Some(line)) => format!(" at {file}:{line}"),
                _ => String::new(),
            };
            let code = p.definition["code"].as_str().map(|c| format!(", which is:\n{c}\n")).unwrap_or_default();
            format!("{}{place}{code}", p.name)
        })
        .collect();
    Err(format!(
        "the route {title} runs this before the handler, and the test does not: {}. A test without it can show a \
         weakness that the program does not have. Run it on the request before the handler, in the order of the \
         program, or give it in 'left_out' with the reason why the attacker gets past it unchanged",
        listed.join("; ")
    ))
}

/// What the answer says about the route.
pub(super) fn words_of(route: Option<&Value>) -> String {
    let Some(route) = route else {
        return ". No route of this handler was found, so what the program runs before it was not compared with the \
                test: look for it yourself"
            .into();
    };
    let before = route["before_the_handler"].as_array().map(Vec::as_slice).unwrap_or_default();
    let left: Vec<&str> = before.iter().filter(|b| b["in_test"] == false).filter_map(|b| b["at"]["check"].as_str()).collect();
    let title = route["route"].as_str().unwrap_or_default();
    if left.is_empty() {
        return format!(". The test names every access check that was found before the handler of {title}");
    }
    format!(". For {title} the test leaves out {}, for the reasons in route.json", left.join(", "))
}

impl Bench<'_> {
    /// The route that the test of a `run_access` call drives. An error names the checks that the
    /// test leaves out without a reason.
    pub(super) fn route_of(&self, input: &Value, reference: Option<&str>) -> Result<Option<Value>, String> {
        let left_out = match input.get("left_out") {
            None | Some(Value::Null) => &[][..],
            Some(Value::Array(all)) => all,
            Some(_) => return Err("'left_out' is a list of checks, each with 'check' and 'why'".into()),
        };
        for entry in left_out {
            text(entry, "check", MAX_WHY_BYTES).and(text(entry, "why", MAX_WHY_BYTES)).map_err(|e| format!("left_out: {e}"))?;
        }
        let Some(engine) = self.engine else { return Ok(None) };
        // Without an answer the proof is made all the same, and its reason says that nothing was compared.
        let answer = engine.lock().unwrap().request::<Value>("access", json!({}));
        let routes = answer.ok().and_then(|mut a| serde_json::from_value::<Vec<Route>>(a["routes"].take()).ok());
        let Some(routes) = routes else { return Ok(None) };
        let test: Vec<&str> =
            input["files"].as_array().into_iter().flatten().filter_map(|f| f["content"].as_str()).collect();
        compare(&routes, &self.sink, reference, &test.join("\n"), left_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer for a finding in the file of the checkout.
    fn compared(test: &str, left_out: &[Value]) -> Result<Option<Value>, String> {
        compare(&routes(), "routes/order.ts", None, test, left_out)
    }

    /// A checkout below a prefix whose middleware sets the user, as the engine describes it.
    fn routes() -> Vec<Route> {
        let check = |name: &str, how: &str, refuses: Value| {
            json!({"name": name, "how": how, "file": "server.ts", "line": 386, "refuses": refuses,
                   "identity": refuses, "definition": {"code": "req.body.UserId = tokenMap[jwt].id"}})
        };
        serde_json::from_value(json!([
            {"method": "GET", "path": "/version", "handler": "status()", "handler_files": ["routes/version.ts"], "file": "server.ts", "line": 1},
            {"method": "POST", "path": "/cards", "handler": "security.appendUserId()", "file": "server.ts", "line": 468,
             "handler_files": ["lib/insecurity.ts"], "handler_is_protection": true},
            {"method": "POST", "path": "/basket/:id/checkout", "handler": "wrap(orders.placeOrder())", "handler_files": ["routes/order.ts"], "file": "server.ts",
             "line": 641, "protections": [
                check("security.appendUserId()", "prefix", json!(true)),
                check("needRole({ role: 'customer' })", "middleware", json!(true)),
                check("metrics.count()", "middleware", json!(false)),
                check("wallet != null", "body", json!(true)),
                check("login_required", "annotation", json!(true)),
            ]},
        ]))
        .unwrap()
    }

    #[test]
    fn a_check_that_the_test_leaves_out_needs_a_reason() {
        let refused = compared("import('/src/routes/order.ts'); placeOrder()(req, res.status(1))", &[]).unwrap_err();
        assert!(refused.contains("POST /basket/:id/checkout"), "{refused}");
        assert!(refused.contains("security.appendUserId() at server.ts:386"), "{refused}");
        assert!(refused.contains("req.body.UserId = tokenMap"), "{refused}");
        assert!(refused.contains("needRole"), "{refused}");
        for other in ["metrics", "wallet", "login_required"] {
            assert!(!refused.contains(other), "{refused}");
        }

        let test = "import('/src/routes/order.ts'); appendUserId()(req, res, () => placeOrder()(req, res))";
        assert!(compared(test, &[]).unwrap_err().contains("needRole"));
        let empty = [json!({"check": "needRole", "why": " "})];
        assert!(compared(test, &empty).is_err());
        let why = [json!({"check": "needRole(...)", "why": "every user has this role"})];
        let route = compared(test, &why).unwrap().unwrap();
        assert_eq!(route["before_the_handler"][1]["why_left_out"], "every user has this role");
        assert!(words_of(Some(&route)).contains("leaves out needRole"), "{}", words_of(Some(&route)));
    }

    #[test]
    fn the_route_is_the_one_whose_handler_and_file_the_test_names() {
        let drives = |file: &str, name: &str| format!("const h = await import('/src/routes/{file}'); h.{name}()");
        assert_eq!(compared(&drives("order.ts", "other"), &[]).unwrap(), None);
        assert_eq!(compared(&drives("reorder.ts", "placeOrder"), &[]).unwrap(), None);
        assert!(words_of(None).contains("was not compared"));

        // Next to a reference, the route under test is compared, wherever the sink is.
        let both = drives("order.ts", "placeOrder") + &drives("version.ts", "status");
        let of = |sink, reference| compare(&routes(), sink, Some(reference), &both, &[]);
        assert!(of("lib/pay.ts", "routes/version.ts").unwrap_err().contains("checkout"));
        assert_eq!(of("lib/pay.ts", "routes/order.ts").unwrap().unwrap()["route"], "GET /version");
        assert_eq!(of("routes/version.ts", "routes/order.ts").unwrap().unwrap()["route"], "GET /version");
        // A middleware that stands as the handler of a route is not what a test drives.
        let test = drives("insecurity.ts", "appendUserId");
        assert_eq!(compare(&routes(), "lib/insecurity.ts", None, &test, &[]).unwrap(), None);
        assert_eq!((module("users/index.ts"), module("app.py")), ("users".into(), "app".into()));
    }

    #[test]
    fn names_in_the_code_of_a_route() {
        let name = |code| last_name(code).unwrap();
        assert_eq!(name("utils.asyncHandler(items.addItem())"), "addItem");
        assert_eq!(name("needRole({ role: 'admin()' })"), "needRole");
        assert_eq!(name("security.isAuthorized"), "isAuthorized");
        assert_eq!(handler_names("wrap(items.addItem)").next().unwrap(), "addItem");
    }
}
