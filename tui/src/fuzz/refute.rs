//! The refuter of fuzz results: a conversation of its own for each confirmed failure, which tries to show that
//! the attacker in question cannot cause it, or that the harness uses the code in a way that the project
//! never does.
//!
//! That the input fails was measured, so a refutation never takes a result away. It lowers the result and
//! says why. Without a review a result is not written up for anyone.

use super::advisory::Exposure;
use super::ask::{Question, ask};
use super::{Found, Run, Verdict, advisory, known, named, store};
use crate::agent::finding::Location;
use crate::agent::markdown::{clip, visible};
use crate::agent::record::{self, GroundCheck, RefutationGround};
use crate::agent::review::check_citation;
use crate::agent::AgentCtx;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const TOOL: &str = "fuzz_review";
const ROLE: &str = include_str!("../../agents/roles/fuzz-refuter.md");
const MOST_REASON: usize = 2000;
const MOST_CITATIONS: usize = 20;
const MOST_ELSEWHERE: usize = 5;
/// How many results are reviewed at a time.
const AT_ONCE: usize = 3;
/// The least that one review is given when the tokens are shared out.
const LEAST_TOKENS: u64 = 60_000;

/// Who the attacker is when nobody says so.
const OUTSIDER: &str = "an outsider: someone without an account or any rights, who can only send a request, or hand over a file, a package or a repository that the project is then used on";
const INSIDER: &str = "an insider: someone with ordinary access, such as a user with an account, a colleague, or a contributor whose change is built, but without the rights of an administrator";

/// The attacker that a person names: `outsider`, `insider`, or their own words.
pub fn attacker(said: &str) -> String {
    match said.trim().to_lowercase().as_str() {
        "" | "outsider" => OUTSIDER.into(),
        "insider" => INSIDER.into(),
        _ => clip(&visible(said.trim()), 1000),
    }
}

/// What the attacker needs at the place where the input comes in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Privileges {
    #[default]
    None,
    Low,
    High,
}

/// What a review made of a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    pub verdict: record::Verdict,
    /// By whom it was judged.
    pub attacker: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ground: Option<RefutationGround>,
    pub reason: String,
    /// Where the input of the attacker comes in, as `file:line`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub entry: String,
    #[serde(default)]
    pub exposure: Exposure,
    #[serde(default)]
    pub privileges: Privileges,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<Location>,
    /// Other places, as `file:line`, where the same mistake takes input of the attacker. Nothing was run there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elsewhere: Vec<String>,
    /// Where the project catches the error, or from where it ends the program, as `file:line`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub handled: String,
    /// What the analysis says against a refutation.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub against: String,
    /// Over what was asked and the code that the answer rests on. A later run takes the answer over while
    /// that stays the same.
    #[serde(default)]
    pub basis: String,
}

/// What the driver of JavaScript prints for an error in a callback or in a promise that nobody waits for.
const ALONE: &str = "chennai: no caller can catch this error";
/// The same for one that the function threw, or with which its promise was rejected.
const THROWN: &str = "chennai: the function threw this error to its caller";

/// Whether the failure is an exception that came out of the reader, so that a caller can catch it.
pub fn can_be_caught(run: &Run, found: &Found) -> bool {
    use super::spec::Language;
    let throws = Language::parse(&run.language).is_some_and(|l| l == Language::Javascript || super::languages::driver(l).is_some());
    // .NET ends the program itself when the stack is full.
    throws && found.kind == "panic" && found.summary != "stack overflow" && !found.output.contains(ALONE)
}

impl Review {
    pub fn refuted(&self) -> bool {
        self.verdict == record::Verdict::Refuted
    }

    pub fn upheld(&self) -> bool {
        self.verdict == record::Verdict::Upheld
    }

    /// The same for the finding. The failure was shown by running the code, so a person decides about it.
    pub fn of_finding(&self) -> record::Review {
        let mut reason = format!("For this attacker: {}. {}", self.attacker.trim_end_matches('.'), self.reason);
        if !self.entry.is_empty() {
            reason.push_str(&format!(" The input comes in at {}.", self.entry));
        }
        let mut why = "the failure was shown by running the code, so a person decides whether the reason holds".to_string();
        if !self.against.is_empty() {
            why.push_str(&format!(". Against it: {}", self.against));
        }
        record::Review {
            verdict: self.verdict,
            ground: self.ground,
            reason,
            citations: self.citations.clone(),
            check: self.refuted().then(|| GroundCheck::unverified(why)),
        }
    }

    /// From a call of [`tool`]. Every place that it names has to exist.
    pub fn of(project: &Path, run: &Run, found: &Found, input: &Value) -> Result<Review, String> {
        let text = |key: &str| input[key].as_str().map(str::trim).unwrap_or_default();
        let named = |key: &str| (!text(key).is_empty()).then(|| json!(text(key)));
        if text("result") != found.id {
            return Err(format!("the result under review is {}", found.id));
        }
        let reason = clip(&text("reason").split_whitespace().collect::<Vec<_>>().join(" "), MOST_REASON);
        if reason.is_empty() {
            return Err("'reason' is missing".into());
        }
        let verdict: record::Verdict =
            serde_json::from_value(json!(text("verdict"))).map_err(|_| "'verdict' is upheld, refuted or not_assessed".to_string())?;
        let ground = match verdict {
            record::Verdict::Refuted => {
                let ground = text("ground");
                if !GROUNDS.contains(&ground) {
                    return Err(format!("a refutation needs a 'ground': {}", GROUNDS.join(", ")));
                }
                serde_json::from_value(json!(ground)).ok()
            }
            _ => None,
        };
        let entry = text("entry").to_string();
        if verdict == record::Verdict::Upheld && !advisory::is_place(project, &entry) {
            return Err("an upheld result needs in 'entry' the file and line of this project where the input of the attacker comes in, such as src/server.py:40. \
                        Without one, say not_assessed"
                .into());
        }
        let exposure: Exposure = named("exposure").map_or(Ok(Exposure::Unknown), serde_json::from_value).map_err(|_| "'exposure' is network, local or unknown")?;
        let privileges: Privileges = named("privileges").map_or(Ok(Privileges::None), serde_json::from_value).map_err(|_| "'privileges' is none, low or high")?;
        let given = input["citations"].as_array().map(Vec::as_slice).unwrap_or_default();
        if given.len() > MOST_CITATIONS {
            return Err(format!("give at most {MOST_CITATIONS} citations"));
        }
        let root = project.to_str();
        let cited = |c: &Value| {
            let (file, line) = (c["file"].as_str().unwrap_or_default(), c["line"].as_u64().unwrap_or_default());
            check_citation(root, file, line).map_err(|why| format!("citation {}:{line}: {why}", visible(file)))
        };
        let citations = given.iter().map(cited).collect::<Result<Vec<_>, _>>()?;
        if verdict == record::Verdict::Refuted && citations.is_empty() {
            return Err("a refutation needs in 'citations' the file and line of the code that shows it".into());
        }
        // A place inside of a function that nothing calls shows no way for anyone to get there.
        let offered = citations.iter().any(|c| c.file != run.file);
        if verdict == record::Verdict::Upheld && !offered && named::is_inside_of_it(project, run, &entry) && named::places(project, run).is_some_and(|p| p.is_empty()) {
            return Err(format!(
                "'entry' is inside of {0} itself, and outside of its tests no other line of the project names {0}. Look who calls or registers it, and give that place. When \
                 it is offered to users of a library, cite the manifest or the document that says so. When neither is there, the result is refuted as dead_code",
                visible(&run.function)
            ));
        }
        let handled = text("handled").to_string();
        if verdict == record::Verdict::Upheld && can_be_caught(run, found) && !advisory::is_place(project, &handled) {
            return Err("this failure is an exception that the harness passed on, so the real callers may catch it. Follow it from the function up to the entry, and give in \
                        'handled' the file and line of the first place that catches it, or of the last caller when nobody does. When the program goes on after that and says what \
                        it left out, the result is refuted as intended"
                .into());
        }
        let named_places = input["elsewhere"].as_array().map(Vec::as_slice).unwrap_or_default();
        let mut elsewhere: Vec<String> = named_places.iter().filter_map(Value::as_str).map(|p| p.trim().to_string()).collect();
        if let Some(wrong) = elsewhere.iter().find(|p| !advisory::is_place(project, p)) {
            return Err(format!("'{}' in 'elsewhere' is not a line of this project, as file:line", visible(wrong)));
        }
        let own = found.own_place().map(|p| format!("{}:{}", p.file, p.line.unwrap_or(0)));
        elsewhere.retain(|p| Some(p) != own.as_ref());
        elsewhere.dedup();
        elsewhere.truncate(MOST_ELSEWHERE);
        let says_no_way = matches!(ground, Some(RefutationGround::TrustedInput | RefutationGround::DeadCode));
        let reach = known::known_reach(project);
        let against = known::of(&reach, &run.file, &run.function).filter(|_| says_no_way).map(|k| format!("the analysis says of the function: {}", k.how));
        let mut review = Review {
            verdict,
            attacker: Some(clip(&visible(text("attacker")), 300)).filter(|a| !a.is_empty()).unwrap_or_else(|| attacker(&run.attacker)),
            ground,
            reason: visible(&reason),
            entry: if advisory::is_place(project, &entry) { entry } else { String::new() },
            exposure,
            privileges,
            citations,
            elsewhere,
            handled: if advisory::is_place(project, &handled) { handled } else { String::new() },
            against: against.unwrap_or_default(),
            basis: String::new(),
        };
        review.basis = basis(project, run, found, &review);
        Ok(review)
    }
}

const GROUNDS: [&str; 7] = ["harness_misuse", "trusted_input", "authorized", "sanitized", "intended", "dead_code", "test_code"];

/// A digest of what was asked and of the files that the answer rests on.
fn basis(project: &Path, run: &Run, found: &Found, review: &Review) -> String {
    let mut files: Vec<&str> = found.stack.iter().filter(|p| p.package.is_none()).map(|p| p.file.as_str()).collect();
    files.push(&run.file);
    files.extend(review.citations.iter().map(|c| c.file.as_str()));
    files.extend(review.entry.rsplit_once(':').map(|e| e.0));
    files.extend(review.handled.rsplit_once(':').map(|e| e.0));
    files.sort_unstable();
    files.dedup();
    let harness = store::load(project, &run.target).map(|t| t.digest).unwrap_or_default();
    let mut all = Sha256::new();
    all.update(format!("{}\0{}\0{harness}\0", attacker(&run.attacker), run.request));
    for measured in [ALONE, THROWN].into_iter().filter(|m| found.output.contains(m)) {
        all.update(format!("{measured}\0"));
    }
    for file in files.into_iter().filter(|f| super::spec::is_inside(f)) {
        all.update(format!("{file}\0"));
        all.update(store::read_back(&project.join(file), 16 << 20).unwrap_or_default());
    }
    store::hex(&all.finalize())
}

/// The tool with which a model answers, in chennai and over MCP.
pub fn tool() -> Value {
    let text = |about: &str| json!({ "type": "string", "description": about });
    json!({
        "name": TOOL,
        "description": "Record the review of a confirmed fuzz result, which each one needs before it is written up. Try to disprove that it \
matters: that the attacker of the run can get such an input to this code, in the way that the project uses it. Compare the harness with the \
real callers, and follow the input back to where it comes in. A refutation lowers the result and never removes it.",
        "input_schema": {
            "type": "object",
            "properties": {
                "result": text("The id of the result, such as fuzz-1a2b3c4d"),
                "verdict": { "type": "string", "enum": ["upheld", "refuted", "not_assessed"] },
                "ground": { "type": "string", "enum": GROUNDS, "description": "Why it does not hold, for refuted" },
                "reason": text("At most four sentences, with the way from the entry to the line that fails or with what stands against it"),
                "entry": text("Where the input of the attacker comes in, as file:line of the project. Needed for upheld"),
                "handled": text("For an exception: the first place that catches it on the way up from the function, or the last caller when nobody does, as file:line. Needed for upheld"),
                "exposure": { "type": "string", "enum": ["network", "local", "unknown"], "description": "network only when the code itself takes this input from the network" },
                "privileges": { "type": "string", "enum": ["none", "low", "high"], "description": "What the attacker needs there: nothing, an account, or the rights of an administrator" },
                "attacker": text("By whom you judged, in a few words"),
                "elsewhere": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Other places, as file:line, where the same mistake or the same call takes input that this attacker can send. Only those that you read"
                },
                "citations": {
                    "type": "array",
                    "items": { "type": "object", "properties": { "file": { "type": "string" }, "line": { "type": "integer" } }, "required": ["file", "line"] },
                    "description": "The code that the reason rests on. Needed for refuted"
                }
            },
            "required": ["result", "verdict", "reason"]
        }
    })
}

/// Have the model of `ctx` try to disprove `found`.
pub fn by_model(ctx: &AgentCtx, project: &Path, run: &Run, found: &Found, tokens: u64, tell: &dyn Fn(&str)) -> Result<Review, String> {
    let reach = known::known_reach(project);
    let mut objective = format!("## Try to disprove the result {}\n\nThe attacker is {}.\n", found.id, attacker(&run.attacker).trim_end_matches('.'));
    if !run.request.is_empty() {
        objective.push_str(&format!(
            "\nThe person asked for this fuzz target in these words. When they say who the attacker is or what they can do, that counts: {}\n",
            visible(&run.request)
        ));
    }
    objective.push_str(&advisory::shown_to_model(project, run, found, &reach));
    if can_be_caught(run, found) {
        // The other drivers call the function in a `try`, so what they report came out of it.
        let seen = run.language != "javascript" || found.output.contains(THROWN);
        objective.push_str(if seen {
            "\nThis is measured, not a guess: the function threw this exception to its caller, or its promise was rejected with it. The harness caught it and threw it again, so that it \
             counts. So a `try` or `catch` around the call in the project does catch it, also when the innermost lines of the stack are a callback. Only what the real callers do with it is open.\n"
        } else {
            "\nThe failure is an exception. Harnesses pass on what they catch so that it counts, so look in the harness whether it came out of the function. Then every caller in the \
             project can catch it too, and that the program ended says nothing about them.\n"
        });
    } else if found.output.contains(ALONE) {
        objective.push_str("\nThe error came out of a callback, or of a promise that nobody waits for, so no caller of the function can catch it.\n");
    }
    let named = named::told(project, run);
    if !named.is_empty() {
        objective.push_str(&format!("\nWho names the function:\n{}\n", super::prepare::quoted(&named)));
    }
    let same = named::siblings(project, found);
    if !same.is_empty() {
        objective.push_str(&format!("\nOther lines with the same call, each of which can take other input:\n{}\n", super::prepare::quoted(&same.join("\n"))));
    }
    let question = Question { name: "fuzz-refuter", role: ROLE, objective: &objective, tokens, tool: tool() };
    ask(ctx, &reach, question, tell, &|input| Review::of(project, run, found, input))
}

/// The confirmed results of a run without a review that still counts.
pub fn open(run: &Run) -> usize {
    run.confirmed().filter(|f| f.review.is_none()).count()
}

/// Take over the answers of earlier runs to the same question about the same code.
pub fn carry(project: &Path, run: &mut Run) {
    if open(run) == 0 {
        return;
    }
    let earlier = store::runs(project);
    for at in 0..run.results.len() {
        let found = &run.results[at];
        if found.verdict != Verdict::Confirmed || found.review.is_some() {
            continue;
        }
        let same = earlier.iter().filter(|r| r.id != run.id && r.target == run.target).flat_map(|r| &r.results).filter(|f| f.id == found.id);
        let review = same.filter_map(|f| f.review.as_ref()).find(|r| r.basis == basis(project, run, found, r) && !(r.upheld() && r.handled.is_empty() && can_be_caught(run, found))).cloned();
        run.results[at].review = review;
    }
}

/// Review the confirmed results of `run` that have no answer yet, or those with the ids `again`. Keeps each
/// answer as it comes, and returns what went wrong for which result.
pub fn all(ctx: &AgentCtx, project: &Path, run: &mut Run, again: &[String], tell: &(dyn Fn(&str) + Sync)) -> Vec<String> {
    let wanted = |f: &Found| if again.is_empty() { f.review.is_none() } else { again.contains(&f.id) };
    let pending: Vec<Found> = run.confirmed().filter(|f| wanted(f)).cloned().collect();
    if pending.is_empty() {
        return Vec::new();
    }
    let share = (ctx.token_budget / pending.len() as u64).max(LEAST_TOKENS);
    run.reviewing = true;
    let asked = run.clone();
    let (next, failed, kept) = (AtomicUsize::new(0), Mutex::new(Vec::new()), Mutex::new(run));
    let keep = |run: &mut Run| {
        run.updated = super::run::now();
        if let Err(why) = store::write_run(project, run) {
            tell(&why);
        }
    };
    keep(&mut kept.lock().unwrap());
    let work = || {
        while let Some(found) = pending.get(next.fetch_add(1, Ordering::Relaxed)) {
            if ctx.cancel.load(Ordering::Relaxed) {
                return;
            }
            tell(&format!("A refuter tries to disprove {}.", found.id));
            match by_model(ctx, project, &asked, found, share, &|what| tell(what)) {
                Ok(review) => {
                    tell(&format!("{} is {}.", found.id, super::words::reviewed(&review)));
                    let mut run = kept.lock().unwrap();
                    if let Some(own) = run.results.iter_mut().find(|f| f.id == found.id) {
                        own.review = Some(review);
                    }
                    keep(&mut run);
                }
                Err(why) => failed.lock().unwrap().push(format!("{}: {why}", found.id)),
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..AT_ONCE.min(pending.len()) {
            scope.spawn(crate::shared::run::scoped(work));
        }
        work();
    });
    let run = kept.into_inner().unwrap();
    run.reviewing = false;
    keep(run);
    failed.into_inner().unwrap()
}

/// Record an answer that came from outside, such as a coding agent over MCP. Two that disagree about the
/// same attacker settle nothing.
pub fn record(project: &Path, input: &Value) -> Result<String, String> {
    let id = input["result"].as_str().unwrap_or_default();
    let (mut run, found) = store::find_result(project, id)?;
    if found.verdict != Verdict::Confirmed {
        return Err(format!("{} is {}. Only what failed each time is reviewed", found.id, super::words::verdict(found.verdict)));
    }
    if let Some(why) = crate::agent::invalid_arguments(input) {
        return Err(why);
    }
    let mut review = Review::of(project, &run, &found, input)?;
    let settled = |r: &Review| r.verdict != record::Verdict::NotAssessed;
    if let Some(before) = found.review.as_ref().filter(|b| settled(b) && settled(&review) && b.verdict != review.verdict && b.basis == basis(project, &run, &found, b)) {
        review.reason = format!("Two reviews disagree. One says: {} The other says: {}", before.reason, review.reason);
        (review.verdict, review.ground) = (record::Verdict::NotAssessed, None);
    }
    let said = format!("{} is {}.", found.id, super::words::reviewed(&review));
    if let Some(own) = run.results.iter_mut().find(|f| f.id == found.id) {
        own.review = Some(review);
    }
    store::write_run(project, &run)?;
    super::finding::said(project, &run);
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::finding::Severity;
    use crate::agent::record::Verdict as Answer;
    use crate::agent::review::tests::{Reply, ctx};
    use crate::fuzz::{finding, words};

    /// A confirmed result that nobody has reviewed.
    fn open_result() -> (tempfile::TempDir, Run) {
        let (dir, mut run, _) = advisory::tests::project("c", "sanitizer", "CWE-787");
        run.results[0].review = None;
        run.executions = 9;
        store::write_run(dir.path(), &run).unwrap();
        (dir, run)
    }

    fn upheld() -> Value {
        json!({"result": "fuzz-0a1b2c3d", "verdict": "upheld", "reason": "The server hands the body to it.", "entry": "src/reader.py:1", "exposure": "network", "privileges": "low"})
    }

    fn refuted() -> Value {
        json!({"result": "fuzz-0a1b2c3d", "verdict": "refuted", "ground": "trusted_input", "reason": "Only the owner writes it.", "citations": [{"file": "src/reader.py", "line": 2}]})
    }

    #[test]
    fn an_answer_counts_only_with_places_that_exist() {
        let (dir, run) = open_result();
        let of = |extra: Value| {
            let mut all = upheld();
            all.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            Review::of(dir.path(), &run, &run.results[0], &all)
        };
        assert!(of(json!({})).unwrap().upheld());
        assert_eq!(of(json!({"elsewhere": ["src/reader.py:1", "src/reader.py:2"]})).unwrap().elsewhere.len() + of(json!({})).unwrap().elsewhere.len(), 1);
        assert!(of(json!({"elsewhere": ["src/reader.py:900"]})).unwrap_err().contains("elsewhere"));
        for wrong in [json!({"entry": ""}), json!({"entry": "src/reader.py:9"}), json!({"entry": "/etc/passwd:1"}), json!({"reason": " "}), json!({"result": "fuzz-1"}), json!({"verdict": "yes"})] {
            assert!(of(wrong.clone()).is_err(), "{wrong}");
        }
        let refutes = |extra: Value| {
            let mut all = refuted();
            all.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            Review::of(dir.path(), &run, &run.results[0], &all)
        };
        assert!(refutes(json!({})).unwrap().refuted());
        for wrong in [json!({"citations": []}), json!({"citations": [{"file": "src/reader.py", "line": 40}]}), json!({"ground": "duplicate"}), json!({"ground": ""})] {
            assert!(refutes(wrong.clone()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn an_exception_is_followed_to_where_it_is_caught() {
        let (dir, mut run) = open_result();
        let of = |run: &Run, extra: Value| {
            let mut all = upheld();
            all.as_object_mut().unwrap().remove("handled");
            all.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            Review::of(dir.path(), run, &run.results[0], &all)
        };
        (run.language, run.results[0].kind) = ("javascript".into(), "panic".into());
        assert!(of(&run, json!({})).unwrap_err().contains("'handled'") && of(&run, json!({"handled": "src/reader.py:900"})).is_err());
        assert_eq!(of(&run, json!({"handled": "src/reader.py:1"})).unwrap().handled, "src/reader.py:1");
        // What was measured since then is a reason to ask again.
        let before = of(&run, json!({"handled": "src/reader.py:1"})).unwrap().basis;
        run.results[0].output = format!("Uncaught RangeError: x\n\nNode.js v26\n{THROWN}");
        assert_ne!(of(&run, json!({"handled": "src/reader.py:1"})).unwrap().basis, before);
        // Nobody can catch what a callback throws, and a hang or a panic of Go is none.
        run.results[0].output = format!("Uncaught RangeError: x\n\nNode.js v26\n{ALONE}");
        assert!(of(&run, json!({})).is_ok() && [ALONE, THROWN].iter().all(|s| include_str!("drivers/node.mjs").contains(s.trim_start_matches("chennai: "))));
        run.results[0].output.clear();
        run.language = "go".into();
        assert!(of(&run, json!({})).is_ok());
        (run.language, run.results[0].kind) = ("python".into(), "hang".into());
        assert!(of(&run, json!({})).is_ok());
    }

    #[test]
    fn a_function_that_nothing_calls_is_no_way_in() {
        let (dir, mut run) = open_result();
        (run.file, run.function, run.line) = ("src/lonely.py".into(), "read_lonely".into(), Some(1));
        std::fs::write(dir.path().join("src/lonely.py"), "def read_lonely(path):\n    return open(path).read()\n").unwrap();
        let of = |extra: Value| {
            let mut all = upheld();
            all["entry"] = "src/lonely.py:2".into();
            all.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            Review::of(dir.path(), &run, &run.results[0], &all)
        };
        let said = of(json!({})).unwrap_err();
        assert!(said.contains("no other line of the project names read_lonely") && said.contains("dead_code"), "{said}");
        // A library offers it, and the answer shows where.
        assert!(of(json!({"citations": [{"file": "src/reader.py", "line": 1}]})).is_ok());
        std::fs::write(dir.path().join("src/main.py"), "from lonely import read_lonely\nread_lonely(1)\n").unwrap();
        assert!(of(json!({})).is_ok());
    }

    #[test]
    fn a_refutation_lowers_a_result_and_never_removes_it() {
        let (dir, mut run) = open_result();
        let rated = |run: &Run| {
            let all = finding::all(dir.path(), run).findings;
            assert!(all.len() == 1 && all[0].asserted, "{all:?}");
            (all[0].severity.clone(), all[0].disputed())
        };
        assert!(words::summary(&run).contains("1 not reviewed"));
        assert_eq!(rated(&run), (Severity::Medium, false));
        run.results[0].review = Some(Review::of(dir.path(), &run, &run.results[0], &upheld()).unwrap());
        assert_eq!(rated(&run), (Severity::High, false));
        run.results[0].review = Some(Review::of(dir.path(), &run, &run.results[0], &refuted()).unwrap());
        assert_eq!(rated(&run), (Severity::Low, true));
        assert!(words::summary(&run).contains("1 confirmed, 1 refuted"), "{}", words::summary(&run));
    }

    #[test]
    fn a_model_is_asked_about_the_attacker_that_the_person_named() {
        let (dir, mut run) = open_result();
        (run.attacker, run.request) = ("insider".into(), "the importer, as a tenant would abuse it".into());
        let (ctx, seen) = ctx(Some(dir.path()), Box::new(|_| Reply::Call(TOOL, upheld())));
        let failed = all(&ctx, dir.path(), &mut run, &[], &|_| {});
        assert!(failed.is_empty() && !run.reviewing && open(&run) == 0, "{failed:?}");
        let seed = seen.lock().unwrap()[0].seed();
        assert!(seed.contains("an insider: someone with ordinary access") && seed.contains("as a tenant would abuse it"), "{seed}");
        assert!(!seed.contains("Not reviewed"), "{seed}");
        // It is kept with the run.
        let kept = store::find_result(dir.path(), "fuzz-0a1b2c3d").unwrap().1;
        assert_eq!(kept.review.unwrap().attacker, attacker("insider"));
    }

    #[test]
    fn without_an_answer_a_result_stays_open() {
        let (dir, mut run) = open_result();
        let (ctx, _) = ctx(Some(dir.path()), Box::new(|_| Reply::Say("It looks fine to me.")));
        let failed = all(&ctx, dir.path(), &mut run, &[], &|_| {});
        assert!(failed.len() == 1 && open(&run) == 1, "{failed:?}");
    }

    #[test]
    fn a_later_run_takes_an_answer_over_until_the_code_or_the_attacker_changes() {
        let (dir, mut run) = open_result();
        run.results[0].review = Some(Review::of(dir.path(), &run, &run.results[0], &upheld()).unwrap());
        store::write_run(dir.path(), &run).unwrap();
        let later = |attacker: &str| {
            let mut later = Run { id: "20270102-000001-bbbb".into(), attacker: attacker.into(), ..run.clone() };
            later.results[0].review = None;
            carry(dir.path(), &mut later);
            open(&later)
        };
        assert_eq!((later(""), later("outsider"), later("insider")), (0, 0, 1));
        std::fs::write(dir.path().join("src/reader.py"), "def read(data):\n    return data[0]\n").unwrap();
        assert_eq!(later(""), 1);
    }

    #[test]
    fn two_answers_that_disagree_settle_nothing() {
        let (dir, _) = open_result();
        let review = || store::find_result(dir.path(), "fuzz-0a1b2c3d").unwrap().1.review.unwrap();
        record(dir.path(), &upheld()).unwrap();
        assert_eq!(review().verdict, Answer::Upheld);
        record(dir.path(), &refuted()).unwrap();
        assert!(review().verdict == Answer::NotAssessed && review().reason.contains("Two reviews disagree"));
    }
}
