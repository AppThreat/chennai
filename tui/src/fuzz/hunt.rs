//! What to fuzz, and for which defects. A model that knows who the attacker is maps where their input comes in
//! and divides the targets into areas. A hunter for each area then reads the code and names the places that it
//! suspects, each with the input that would show it. The writer of a harness makes cases of them.
//!
//! Nothing runs here, and a suspicion is no result: only a run shows a defect.

use super::ask::{Question, ask};
use super::targets::Target;
use super::{advisory, known, refute, store};
use crate::agent::markdown::{clip, visible};
use crate::agent::{AgentCtx, fence, redact, seal};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

const RECON: &str = include_str!("../../agents/roles/fuzz-recon.md");
const HUNTER: &str = include_str!("../../agents/roles/fuzz-hunter.md");
const FILE: &str = "hunt.json";
/// The targets that recon is shown, and the most it can give to one area.
const SHOWN: usize = 120;
const MOST_TARGETS: usize = 8;
const MOST_SUSPECTS: usize = 8;
const MOST_TEXT: usize = 1500;
const AT_ONCE: usize = 3;

/// A place where the input of the attacker comes in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub place: String,
    pub what: String,
}

/// What a hunter suspects. Nothing of it was run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suspect {
    /// The target by its code, since a name can change with the list.
    pub file: String,
    pub function: String,
    pub place: String,
    pub defect: String,
    pub input: String,
    /// Over the file of the place, so that a suspicion ends when the code changes.
    digest: String,
}

/// The plan of a project, as it is kept with its targets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunt {
    pub attacker: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request: String,
    pub entries: Vec<Entry>,
    /// The targets to fuzz, as file and function, the most promising first.
    pub order: Vec<(String, String)>,
    pub suspects: Vec<Suspect>,
    /// What hunters found to hold.
    #[serde(default)]
    pub held: Vec<String>,
}

struct Area {
    title: String,
    question: String,
    targets: Vec<Target>,
}

fn digest(project: &Path, place: &str) -> String {
    let file = place.rsplit_once(':').map_or(place, |p| p.0);
    store::hex(&Sha256::digest(store::read_back(&project.join(file), 16 << 20).unwrap_or_default()))
}

fn said(value: &Value) -> String {
    clip(&visible(value.as_str().unwrap_or_default().trim()), MOST_TEXT)
}

/// Keep the plan. A project cannot bring one along, because it is sealed.
fn keep(project: &Path, hunt: &Hunt) -> Result<(), String> {
    let text = serde_json::to_string(hunt).map_err(|e| e.to_string())?;
    store::make(&store::folder(project))?;
    seal::write(&store::folder(project).join(FILE), &text)
}

/// The plan of the last hunt, without what was said of code that has changed since.
pub fn kept(project: &Path) -> Hunt {
    let text = seal::read(&store::folder(project).join(FILE)).unwrap_or_default();
    let mut hunt: Hunt = serde_json::from_str(&text).unwrap_or_default();
    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    hunt.suspects.retain(|s| *digests.entry(s.place.rsplit_once(':').map_or(String::new(), |p| p.0.into())).or_insert_with(|| digest(project, &s.place)) == s.digest);
    hunt
}

impl Hunt {
    pub fn of<'a>(&'a self, file: &'a str, function: &'a str) -> impl Iterator<Item = &'a Suspect> {
        self.suspects.iter().filter(move |s| s.file == file && s.function == function)
    }

    /// What the writer of a harness is told, as data.
    pub fn told(&self, file: &str, function: &str) -> String {
        let one = |s: &Suspect| format!("- at {}: {}\n  The input that shows it: {}", s.place, s.defect, s.input);
        self.of(file, function).map(one).collect::<Vec<_>>().join("\n")
    }
}

fn recon_tool(most: usize) -> Value {
    let text = |about: &str| json!({ "type": "string", "description": about });
    json!({
        "name": "fuzz_recon",
        "description": "Give the plan: where the input of the attacker comes in, and the areas for the hunters, the most important first.",
        "input_schema": {
            "type": "object",
            "properties": {
                "entries": { "type": "array", "items": { "type": "object", "properties": {
                    "place": text("file:line of the project"), "what": text("What arrives there, and from whom")
                }, "required": ["place", "what"] } },
                "areas": { "type": "array", "description": format!("At most {most}"), "items": { "type": "object", "properties": {
                    "title": text("A few words"),
                    "targets": { "type": "array", "items": { "type": "string" }, "description": format!("Names from the list, at most {MOST_TARGETS}") },
                    "question": text("What the hunter has to look for, and why it matters to this attacker"),
                }, "required": ["title", "targets", "question"] } }
            },
            "required": ["entries", "areas"]
        }
    })
}

fn suspects_tool() -> Value {
    let text = |about: &str| json!({ "type": "string", "description": about });
    json!({
        "name": "fuzz_suspects",
        "description": "Give the places that you suspect, the most serious first, or an empty list with the guards that hold.",
        "input_schema": {
            "type": "object",
            "properties": {
                "suspects": { "type": "array", "description": format!("At most {MOST_SUSPECTS}"), "items": { "type": "object", "properties": {
                    "target": text("The name from the list through which the input gets there"),
                    "place": text("file:line of the code that goes wrong"),
                    "defect": text("What goes wrong, and which check is missing or wrong"),
                    "input": text("What an input has to contain to show it"),
                }, "required": ["target", "place", "defect", "input"] } },
                "held": text("Which guards you followed that hold")
            },
            "required": ["suspects"]
        }
    })
}

/// The plan in a call of recon. Every place and every target has to be there.
fn read_plan(project: &Path, listed: &[Target], most: usize, input: &Value) -> Result<(Vec<Entry>, Vec<Area>), String> {
    let list = |key: &str| input[key].as_array().cloned().unwrap_or_default();
    let mut entries = Vec::new();
    for entry in list("entries").iter().take(40) {
        let place = entry["place"].as_str().unwrap_or_default().trim().to_string();
        if !advisory::is_place(project, &place) {
            return Err(format!("the entry '{}' is no file and line of this project", visible(&place)));
        }
        entries.push(Entry { place, what: said(&entry["what"]) });
    }
    let mut areas = Vec::new();
    for area in list("areas") {
        let mut targets: Vec<Target> = Vec::new();
        for name in area["targets"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let target = listed.iter().find(|t| t.name == name).ok_or_else(|| format!("'{}' is not the name of a target in the list", visible(name)))?;
            if !targets.iter().any(|t| t.name == target.name) {
                targets.push(target.clone());
            }
        }
        targets.truncate(MOST_TARGETS);
        if targets.is_empty() {
            return Err("each area needs 'targets' from the list".into());
        }
        areas.push(Area { title: said(&area["title"]), question: said(&area["question"]), targets });
    }
    if areas.is_empty() {
        return Err("'areas' is empty. Choose at least one from the list".into());
    }
    areas.truncate(most);
    Ok((entries, areas))
}

/// What a hunter answers.
fn read_suspects(project: &Path, area: &Area, input: &Value) -> Result<(Vec<Suspect>, String), String> {
    let all = input["suspects"].as_array().ok_or("'suspects' has to be a list, which can be empty")?;
    let mut out = Vec::new();
    for one in all.iter().take(MOST_SUSPECTS) {
        let name = one["target"].as_str().unwrap_or_default();
        let target = area.targets.iter().find(|t| t.name == name).ok_or_else(|| format!("'{}' is not a target of this area", visible(name)))?;
        let place = one["place"].as_str().unwrap_or_default().trim().to_string();
        if !advisory::is_place(project, &place) {
            return Err(format!("'{}' is no file and line of this project", visible(&place)));
        }
        let (defect, input) = (said(&one["defect"]), said(&one["input"]));
        if defect.is_empty() || input.is_empty() {
            return Err(format!("the suspicion at {place} needs 'defect' and 'input'"));
        }
        out.push(Suspect { file: target.file.clone(), function: target.function.clone(), digest: digest(project, &place), place, defect, input });
    }
    Ok((out, said(&input["held"])))
}

/// How a target stands in the list for a model.
fn line(target: &Target) -> String {
    let at = target.line.map_or(String::new(), |l| format!(":{l}"));
    let reached = target.untrusted.as_ref().map_or(String::new(), |how| format!(" Untrusted input: {how}."));
    format!("{}: {} in {}{at}, {}. {}.{reached}", target.name, target.function, target.file, target.language.name(), target.why.join("; "))
}

fn quoted(text: &str) -> String {
    let tag = fence::PROJECT_TEXT;
    format!("<{tag}>\n{}\n</{tag}>", fence::inside(tag, &redact::redact_secrets(text)))
}

/// Who the attacker is and what was asked for, for both roles.
fn mission(attacker: &str, request: &str) -> String {
    let mut out = format!("The attacker is {}.\n", refute::attacker(attacker).trim_end_matches('.'));
    if !request.is_empty() {
        out.push_str(&format!("\nThe person asked for this, in their own words. It decides what matters, and who the attacker is when it says so: {}\n", visible(request)));
    }
    out
}

/// Plan the fuzzing of `project` with the model of `ctx`: recon, then up to `most` hunters. `found` is the list
/// of targets, the best first. Keeps the plan and returns it with what went wrong.
pub fn run(ctx: &AgentCtx, project: &Path, found: &[Target], attacker: &str, request: &str, most: usize, tell: &(dyn Fn(&str) + Sync)) -> Result<(Hunt, Vec<String>), String> {
    let listed: Vec<Target> = found.iter().filter(|t| t.cannot.is_none()).take(SHOWN).cloned().collect();
    if listed.is_empty() {
        return Err("there is no function here that chennai can fuzz".into());
    }
    let reach = known::known_reach(project);
    let mission = mission(attacker, request);
    let lines: Vec<String> = listed.iter().map(line).collect();
    let objective = format!("## Plan the fuzzing of this project\n\n{mission}\nThere can be at most {most} areas. The functions that chennai can fuzz, by name:\n{}\n", quoted(&lines.join("\n")));
    tell("Recon looks for where the input of the attacker comes in.");
    let question = Question { name: "fuzz-recon", role: RECON, objective: &objective, tokens: ctx.token_budget / 3, tool: recon_tool(most) };
    let (entries, areas) = ask(ctx, &reach, question, tell, &|input| read_plan(project, &listed, most, input))?;
    let into: Vec<String> = entries.iter().map(|e| format!("{}: {}", e.place, e.what)).collect();
    let share = (ctx.token_budget * 2 / 3 / areas.len() as u64).max(60_000);
    let (next, answers, failed) = (AtomicUsize::new(0), Mutex::new(BTreeMap::new()), Mutex::new(Vec::new()));
    let work = || {
        loop {
            let at = next.fetch_add(1, Ordering::Relaxed);
            let Some(area) = areas.get(at).filter(|_| !ctx.cancel.load(Ordering::Relaxed)) else { return };
            tell(&format!("A hunter looks at: {}.", area.title.trim_end_matches('.')));
            let lines: Vec<String> = area.targets.iter().map(line).collect();
            let objective = format!(
                "## Hunt in the area: {}\n\n{mission}\nThe question of the recon: {}\n\nWhere the input comes in:\n{}\n\nThe targets of this area:\n{}\n",
                area.title,
                area.question,
                quoted(&into.join("\n")),
                quoted(&lines.join("\n"))
            );
            let question = Question { name: "fuzz-hunter", role: HUNTER, objective: &objective, tokens: share, tool: suspects_tool() };
            match ask(ctx, &reach, question, &|what| tell(what), &|input| read_suspects(project, area, input)) {
                Ok((suspects, held)) => {
                    tell(&format!("{}: {}.", area.title, super::words::many(suspects.len() as u64, "suspicion")));
                    answers.lock().unwrap().insert(at, (suspects, held));
                }
                Err(why) => failed.lock().unwrap().push(format!("{}: {why}", area.title)),
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..AT_ONCE.min(areas.len()) {
            scope.spawn(crate::shared::run::scoped(work));
        }
        work();
    });
    let answers = answers.into_inner().unwrap();
    let mut hunt = Hunt { attacker: attacker.into(), request: request.into(), entries, ..Hunt::default() };
    for (suspects, held) in answers.into_values() {
        hunt.suspects.extend(suspects);
        hunt.held.extend(Some(held).filter(|h| !h.is_empty()));
    }
    // Where something is suspected comes first, in the order of recon, and the rest of its choice after that.
    let of_suspects = hunt.suspects.iter().map(|s| (s.file.clone(), s.function.clone()));
    let of_recon = areas.iter().flat_map(|a| &a.targets).map(|t| (t.file.clone(), t.function.clone()));
    for key in of_suspects.chain(of_recon).collect::<Vec<_>>() {
        if !hunt.order.contains(&key) {
            hunt.order.push(key);
        }
    }
    keep(project, &hunt)?;
    Ok((hunt, failed.into_inner().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::review::tests::{Reply, ctx};

    fn project() -> (tempfile::TempDir, Vec<Target>) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("lib")).unwrap();
        std::fs::write(dir.path().join("lib/a.js"), "export function parseLock(text) {\n  return text[9];\n}\nexport function readTree(text) {\n  return exec(text);\n}\n").unwrap();
        let found = super::super::targets::find(dir.path(), &Default::default(), None).unwrap();
        assert_eq!(found.len(), 2, "{found:?}");
        (dir, found)
    }

    fn plan() -> Value {
        json!({"entries": [{"place": "lib/a.js:1", "what": "a lock file"}], "areas": [
            {"title": "locks", "targets": ["parselock"], "question": "Which index?"},
            {"title": "trees", "targets": ["readtree"], "question": "Which command?"}]})
    }

    #[test]
    fn recon_and_hunters_make_a_plan_that_the_writer_is_told() {
        let (dir, found) = project();
        let script = |seen: &crate::agent::review::tests::Seen| {
            let seed = seen.seed();
            if seed.contains("Plan the fuzzing") {
                assert!(seed.contains("a tenant of the service") && seed.contains("parselock"), "{seed}");
                return Reply::Call("fuzz_recon", plan());
            }
            assert!(seed.contains("a tenant of the service") && seed.contains("lib/a.js:1: a lock file"), "{seed}");
            if seed.contains("area: trees") {
                let one = json!({"target": "readtree", "place": "lib/a.js:5", "defect": "No check.", "input": "$(chennai-mark)"});
                return Reply::Call("fuzz_suspects", json!({"suspects": [one]}));
            }
            Reply::Call("fuzz_suspects", json!({"suspects": [], "held": "The length."}))
        };
        let (ctx, _) = ctx(Some(dir.path()), Box::new(script));
        let (hunt, failed) = run(&ctx, dir.path(), &found, "a tenant of the service", "", 4, &|_| {}).unwrap();
        assert!(failed.is_empty() && hunt.held == ["The length."], "{failed:?}");
        let key = |f: &str| ("lib/a.js".to_string(), f.to_string());
        assert_eq!(hunt.order, [key("readTree"), key("parseLock")]);
        assert_eq!(kept(dir.path()), hunt);
        assert!(hunt.told("lib/a.js", "readTree").contains("$(chennai-mark)") && hunt.told("lib/a.js", "parseLock").is_empty());
        // It comes first in the list, until its code changes.
        let first = || super::super::targets::find(dir.path(), &Default::default(), None).unwrap().remove(0);
        assert!(first().function == "readTree" && first().why.iter().any(|w| w.contains("hunter")), "{:?}", first());
        std::fs::write(dir.path().join("lib/a.js"), "export function readTree(text) {\n}\n").unwrap();
        assert!(kept(dir.path()).suspects.is_empty());
    }

    #[test]
    fn a_plan_names_only_what_is_there() {
        let (dir, found) = project();
        let of = |change: &dyn Fn(&mut Value)| {
            let mut all = plan();
            change(&mut all);
            read_plan(dir.path(), &found, 1, &all).map(|(_, areas)| areas.len())
        };
        assert_eq!(of(&|_| {}), Ok(1));
        assert!(of(&|p| p["entries"][0]["place"] = json!("../x.js:1")).is_err());
        assert!(of(&|p| p["areas"][0]["targets"] = json!(["other"])).is_err());
        assert!(of(&|p| p["areas"] = json!([])).is_err());
        let area = Area { title: String::new(), question: String::new(), targets: found.clone() };
        let suspect = |place: &str| read_suspects(dir.path(), &area, &json!({"suspects": [{"target": "parselock", "place": place, "defect": "d", "input": "i"}]}));
        assert!(suspect("lib/a.js:2").is_ok() && suspect("lib/a.js:200").is_err() && suspect("lib/b.js:1").is_err());
    }
}
