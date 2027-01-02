//! What is known about the code before a harness is written: where untrusted input enters, which calls it
//! gets to, and which packages are used on the way.
//!
//! It comes from the analysis of the code, by atom or by the analyzer of the language, and from the SBOM.
//! The choice of targets, the template and the model all start from it, so that no one has to guess.

use super::store;
use crate::agent::{AgentCtx, mentor, seal};
use crate::bom::uses::Use;
use crate::agent::fingerprint::relative_file;
use crate::scan::run::{Options, REACHABLES};
use crate::scan::surface::{Entry, OnPath, Reached, Surface};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The most calls and places that are told of one function.
const MOST_TOLD: usize = 25;

/// What the analysis says of one function.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Known {
    /// How untrusted input gets to it, in words.
    pub how: String,
    /// What the analyzer calls the input.
    #[serde(default)]
    pub input: BTreeSet<String>,
    /// Where the input comes from, as `function (file:line)`.
    #[serde(default)]
    pub from: BTreeSet<String>,
    /// The calls that the input gets to and that can do harm.
    #[serde(default)]
    pub calls: Vec<Reached>,
    /// The packages on the way, as purls of the SBOM.
    #[serde(default)]
    pub packages: BTreeSet<String>,
}

/// What is known, by the file and the bare name of the function.
pub type Reach = BTreeMap<(String, String), Known>;

#[derive(Serialize, Deserialize)]
struct Line {
    file: String,
    function: String,
    #[serde(flatten)]
    known: Known,
}

/// The name of a function without its type, its module and its parameters.
pub fn bare(name: &str) -> &str {
    name.split('(').next().unwrap_or(name).rsplit(['.', ':']).next().unwrap_or(name)
}

fn of_surface(surface: &Surface) -> Reach {
    of_paths(&surface.on_path, &surface.entries)
}

fn of_paths(on_path: &[OnPath], entries: &[Entry]) -> Reach {
    let mut out = Reach::new();
    for step in on_path {
        let name = bare(&step.function);
        if name.is_empty() || name.starts_with('<') {
            continue;
        }
        let known = out.entry((step.file.clone(), name.to_string())).or_default();
        known.input.extend(step.input.iter().cloned());
        known.from.extend(step.from.iter().cloned());
        known.packages.extend(step.packages.iter().cloned());
        for call in &step.calls {
            if !known.calls.contains(call) {
                known.calls.push(call.clone());
            }
        }
        known.how = match known.from.len() {
            1 => "it is on a path from a place where input enters".into(),
            n => format!("paths from {n} places where input enters go through it"),
        };
    }
    for entry in entries {
        if let Some(known) = out.get_mut(&(entry.file.clone(), bare(&entry.function).to_string())) {
            known.how = "untrusted input enters here".into();
        }
    }
    out
}

/// The functions on the ways that `atom reachables` found, by its slices. A way begins at tagged input and ends
/// at the call that it gets to.
fn of_slices(slices: &Value, root: &Path) -> Vec<OnPath> {
    let text = |value: &Value| value.as_str().unwrap_or_default().trim().to_string();
    let mut all: BTreeMap<(String, String), OnPath> = BTreeMap::new();
    for slice in slices.as_array().or_else(|| slices["reachables"].as_array()).into_iter().flatten() {
        let steps: Vec<&Value> = slice["flows"].as_array().into_iter().flatten().collect();
        let (Some(first), Some(last)) = (steps.first(), steps.last()) else { continue };
        let file = |step: &Value| relative_file(root.to_str(), &text(&step["parentFileName"]).replace('\\', "/"));
        let line = |step: &Value| step["lineNumber"].as_u64().and_then(|l| u32::try_from(l).ok());
        let tags = |step: &Value| -> BTreeSet<String> {
            // A tag with a colon, such as a purl, says what the code belongs to and not what it does.
            text(&step["tags"]).split(", ").filter(|t| !t.is_empty() && !t.contains(':')).map(String::from).collect()
        };
        let place = line(first).map_or(String::new(), |l| format!(":{l}"));
        let from = format!("{} ({}{place})", text(&first["parentMethodName"]), file(first));
        let name = [&last["fullName"], &last["name"], &last["code"]].into_iter().map(&text).find(|n| !n.is_empty()).unwrap_or_default();
        let call = Reached {
            kind: tags(last).into_iter().collect::<Vec<_>>().join(", "),
            call: crate::agent::markdown::clip(&name, 160),
            file: file(last),
            line: line(last),
        };
        let packages: BTreeSet<String> = slice["purls"].as_array().into_iter().flatten().map(&text).filter(|p| !p.is_empty()).collect();
        for step in &steps {
            let key = (file(step), text(&step["parentMethodName"]));
            let passed = all.entry(key.clone()).or_insert_with(|| OnPath { file: key.0, function: key.1, ..Default::default() });
            passed.input.extend(tags(first));
            passed.from.insert(from.clone());
            passed.packages.extend(packages.iter().cloned());
            if !passed.calls.contains(&call) {
                passed.calls.push(call.clone());
            }
        }
    }
    all.into_values().collect()
}

/// What the analysis of one part says: the slices of atom, and the rules of chennai where there are none.
fn of_part(part: &AgentCtx, project: &Path) -> Result<Reach, String> {
    if part.engine.is_some()
        && let Some(reports) = &part.reports_dir
    {
        let kept = reports.join(REACHABLES);
        let changed = |path: &Path| path.metadata().and_then(|m| m.modified()).ok();
        // Slices that are older than the atom are of another one.
        let current = changed(&kept) >= changed(&reports.join(crate::bom::atom_gen::ATOM_FILENAME));
        let text = match seal::read(&kept).filter(|_| current) {
            Some(text) => text,
            None => {
                let text = crate::scan::facts::reachables(part)?;
                seal::write(&kept, &text).ok();
                text
            }
        };
        let slices: Value = serde_json::from_str(&text).map_err(|e| format!("the slices of atom cannot be read: {e}"))?;
        let found = of_paths(&of_slices(&slices, project), &[]);
        if !found.is_empty() {
            return Ok(found);
        }
    }
    // Nothing that atom knows as input, as in a library: there the public functions are where input enters.
    crate::scan::surface::surface(part).map(|s| of_surface(&s))
}

fn options(project: &Path, engine: Option<&str>, file: &str) -> Options {
    Options {
        path: project.to_path_buf(),
        engine: engine.map(String::from),
        only: Some(file.to_string()).filter(|f| !f.is_empty()),
        reachables: true,
        ..Default::default()
    }
}

/// The SBOM of the project, which atom needs to know what its packages do. It is made when there is none.
fn needs_bom(project: &Path, tell: &mut dyn FnMut(&str)) -> Option<String> {
    let reports = crate::shared::places::reports(project);
    if !crate::startup::existing_bom(project, &reports).loaded {
        tell("making the SBOM of the project with cdxgen");
    }
    let language = crate::bom::detect_language(project).unwrap_or_default();
    let missing = "there is no SBOM of the project, so what its packages do with the input is not known";
    (!crate::startup::load_or_generate_bom(project, &reports, &language).loaded).then(|| missing.into())
}

/// Analyze the project, and keep what it says for the interfaces, which do not analyze only to list targets.
/// Returns it with what is missing.
pub fn reach(project: &Path, engine: Option<&str>, tell: &mut dyn FnMut(&str)) -> Result<(Reach, Vec<String>), String> {
    let mut missing: Vec<String> = needs_bom(project, tell).into_iter().collect();
    let (mut all, mut any) = (Reach::new(), false);
    missing.extend(crate::scan::run::each(&options(project, engine, ""), |part| {
        all.extend(of_part(part, project)?);
        any = true;
        Ok(())
    })?);
    if !any {
        return Err(missing.join("; "));
    }
    keep(project, &all);
    Ok((all, missing))
}

fn keep(project: &Path, all: &Reach) {
    let lines: Vec<Line> =
        all.iter().map(|((file, function), known)| Line { file: file.clone(), function: function.clone(), known: known.clone() }).collect();
    // Without it they say that it is not known.
    if let Ok(text) = serde_json::to_string(&lines)
        && store::make(&store::folder(project)).is_ok()
    {
        seal::write(&store::folder(project).join(store::REACH), &text).ok();
    }
}

/// The largest file of slices that is read.
const MOST_SLICES: u64 = 1 << 30;

/// Take what the slices of `atom reachables` in `file` say of the project instead of an analysis, and keep it.
pub fn from_slices(project: &Path, file: &Path) -> Result<Reach, String> {
    let wrong = |why: String| format!("{}: {why}", file.display());
    let slices: Value = serde_json::from_slice(&store::read_back(file, MOST_SLICES)?).map_err(|e| wrong(e.to_string()))?;
    let mut all = of_paths(&of_slices(&slices, project), &[]);
    // Slices of other code would only mislead.
    all.retain(|(file, _), _| super::spec::is_inside(file) && project.join(file).is_file());
    if all.is_empty() {
        return Err(wrong("there is no flow through a file of this project in it".into()));
    }
    keep(project, &all);
    Ok(all)
}

/// What [`reach`] found when it was last asked.
pub fn known_reach(project: &Path) -> Reach {
    let text = seal::read(&store::folder(project).join(store::REACH)).unwrap_or_default();
    let lines: Vec<Line> = serde_json::from_str(&text).unwrap_or_default();
    lines.into_iter().map(|l| ((l.file, l.function), l.known)).collect()
}

/// What is known of `function` in `file`.
pub fn of<'a>(reach: &'a Reach, file: &str, function: &str) -> Option<&'a Known> {
    reach.get(&(file.to_string(), bare(function).to_string()))
}

/// What an earlier analysis says of `function`, as lines. Nothing when it says nothing.
pub fn said(reach: &Reach, file: &str, function: &str) -> String {
    told(of(reach, file, function), &[], file, function)
}

/// The answer to a question about the code: of a function, of the functions of a file that input gets to, or
/// of the files where it does.
pub fn ask(reach: &Reach, file: Option<&str>, function: Option<&str>) -> String {
    let named = function.map(bare);
    let fits = |f: &str, name: &str| file.is_none_or(|w| f == w || f.ends_with(&format!("/{w}"))) && named.is_none_or(|n| n == name);
    let found: Vec<(&(String, String), &Known)> = reach.iter().filter(|((f, name), _)| fits(f, name)).collect();
    if found.is_empty() {
        return "Nothing is known of this place, which is not a no: the analysis found no path from untrusted input through it. \
                Ask without `function` for the other functions of the file, or read the code."
            .into();
    }
    if named.is_some() {
        let one = |((file, function), known): &(&(String, String), &Known)| {
            let advice = mentor::advice(known.calls.iter().map(|c| c.kind.as_str()), true);
            format!("{function} in {file}\n{}\n{}", told(Some(known), &[], file, function), advice.join("\n"))
        };
        return found.iter().take(5).map(one).collect::<Vec<_>>().join("\n");
    }
    let mut lines: Vec<(usize, String)> = found
        .iter()
        .map(|((file, function), known)| {
            let kinds: BTreeSet<&str> = known.calls.iter().map(|c| c.kind.as_str()).filter(|k| !k.is_empty()).collect();
            let gets = if kinds.is_empty() { String::new() } else { format!("; it gets to {}", kinds.iter().copied().collect::<Vec<_>>().join(", ")) };
            (kinds.len(), format!("{function} in {file}: {}{gets}", known.how))
        })
        .collect();
    lines.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let more = lines.len().saturating_sub(2 * MOST_TOLD);
    let mut out: Vec<String> = lines.into_iter().take(2 * MOST_TOLD).map(|(_, line)| line).collect();
    if more > 0 {
        out.push(format!("and {more} more. Name a file to see less"));
    }
    out.join("\n")
}

/// What to look for at the calls that the input of `function` gets to.
pub fn advice(reach: &Reach, file: &str, function: &str) -> String {
    of(reach, file, function).map_or(String::new(), |k| mentor::advice(k.calls.iter().map(|c| c.kind.as_str()), true).join("\n"))
}

/// The analysis that is open while a model writes, and what it says of the target.
#[derive(Default)]
pub struct Facts {
    /// What the model is told, as data.
    pub told: String,
    /// What is missing, for the person.
    pub missing: Vec<String>,
}

/// Open the analysis of the part of the project that `file` is in, for the tools of the model in `ctx`,
/// and collect what it and the SBOM say of `function`. What exists already is used again.
pub fn open(ctx: &mut AgentCtx, project: &Path, engine: Option<&str>, file: &str, function: &str, tell: &mut dyn FnMut(&str)) -> Facts {
    let mut facts = Facts::default();
    facts.missing.extend(needs_bom(project, tell));
    tell("analyzing the code, which can take some minutes the first time");
    let mut reach = known_reach(project);
    let result = crate::scan::run::each(&options(project, engine, file), |part| {
        if ctx.engine.is_some() || ctx.backend.is_some() {
            return Ok(());
        }
        (ctx.engine, ctx.backend) = (part.engine.clone(), part.backend.as_ref().map(|b| b.clone_box()));
        ctx.reports_dir = part.reports_dir.clone();
        match of_part(part, project) {
            // The other parts of the project keep what an earlier analysis said of them.
            Ok(found) => reach.extend(found),
            Err(why) => facts.missing.push(format!("where untrusted input goes is not known: {why}")),
        }
        Ok(())
    });
    keep(project, &reach);
    match result {
        Ok(missed) => facts.missing.extend(missed),
        Err(why) => facts.missing.push(format!("the code was not analyzed: {why}")),
    }
    ctx.reports_dir.get_or_insert_with(|| crate::shared::places::reports(project));
    let uses: Vec<Use> = if ctx.engine.is_some() && !file.is_empty() {
        ctx.tool_env().package_uses().unwrap_or_else(|why| {
            facts.missing.push(format!("the use of packages is not known: {why}"));
            Vec::new()
        })
    } else if let Some(backend) = ctx.backend.as_ref().filter(|_| !file.is_empty()) {
        let bom = crate::startup::existing_bom(project, &crate::shared::places::reports(project));
        let purls: Vec<&str> = bom.components.iter().map(|c| c.purl_display()).collect();
        backend.names_in(file).iter().filter_map(|(name, line)| use_of(name, *line, file, &purls)).collect()
    } else {
        Vec::new()
    };
    facts.told = told(of(&reach, file, function), &uses, file, function);
    facts
}

/// The use of a package that the full name of something in Go or Rust stands for. The SBOM knows the package
/// and its version, and what it does not name is of the project or of the language.
fn use_of(name: &str, line: i64, file: &str, purls: &[&str]) -> Option<Use> {
    let (purl, rest) = purls
        .iter()
        .filter_map(|purl| {
            let package = purl.split(['?', '#']).next()?.rsplit_once('@').map_or(*purl, |(p, _)| p);
            let rest = if let Some(module) = package.strip_prefix("pkg:golang/") {
                name.strip_prefix(module).filter(|r| r.is_empty() || r.starts_with(['/', '.']))?
            } else {
                let of_crate = package.strip_prefix("pkg:cargo/")?.replace('-', "_");
                name.strip_prefix(of_crate.as_str()).filter(|r| r.is_empty() || r.starts_with("::"))?
            };
            Some((*purl, rest))
        })
        // A module can lie below another one.
        .min_by_key(|(_, rest)| rest.len())?;
    Some(Use {
        file: file.into(),
        line,
        method: String::new(),
        module: String::new(),
        path: rest.trim_start_matches(['/', '.', ':']).into(),
        kind: String::new(),
        builtin: false,
        purl: Some(purl.into()),
    })
}

/// What is known of a function, as lines.
fn told(known: Option<&Known>, uses: &[Use], file: &str, function: &str) -> String {
    let mut out = Vec::new();
    if let Some(known) = known {
        out.push(format!("Untrusted input: {}.", known.how));
        if !known.input.is_empty() {
            out.push(format!("Kinds of input: {}.", known.input.iter().take(MOST_TOLD).cloned().collect::<Vec<_>>().join(", ")));
        }
        if !known.from.is_empty() {
            out.push(format!("It comes from: {}", known.from.iter().take(MOST_TOLD).cloned().collect::<Vec<_>>().join(", ")));
        }
        for call in known.calls.iter().take(MOST_TOLD) {
            let line = call.line.map_or(String::new(), |l| format!(":{l}"));
            let kind = if call.kind.is_empty() { "a call that a rule names" } else { &call.kind };
            out.push(format!("It reaches {} ({kind}) at {}{line}", call.call, call.file));
        }
        if !known.packages.is_empty() {
            out.push(format!("Packages on the way: {}", known.packages.iter().take(MOST_TOLD).cloned().collect::<Vec<_>>().join(", ")));
        }
        if known.calls.len() > MOST_TOLD {
            out.push(format!("and {} more calls", known.calls.len() - MOST_TOLD));
        }
    }
    let name = bare(function);
    let mut packages: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for used in uses.iter().filter(|u| u.file == file && !u.builtin) {
        let of = used.purl.as_deref().unwrap_or(&used.module);
        let inside = used.method.rsplit(['.', ':']).any(|part| part == name);
        let member = if used.path.is_empty() { "the package" } else { &used.path };
        packages.entry(of).or_default().insert(if inside { format!("{member} (in {name}, line {})", used.line) } else { member.to_string() });
    }
    for (package, members) in packages.iter().take(MOST_TOLD) {
        out.push(format!("Its file uses {package}: {}", members.iter().take(8).cloned().collect::<Vec<_>>().join(", ")));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(line: u32) -> Reached {
        Reached { kind: "os-command".into(), call: "execSync".into(), file: "lib/b.js".into(), line: Some(line) }
    }

    fn step(function: &str, from: &[&str], line: u32) -> OnPath {
        OnPath {
            function: function.into(),
            file: "lib/a.js".into(),
            input: ["framework-input".to_string()].into(),
            from: from.iter().map(|f| f.to_string()).collect(),
            calls: vec![call(line)],
            packages: BTreeSet::new(),
        }
    }

    #[test]
    fn what_an_analysis_says_of_a_function() {
        let dir = tempfile::tempdir().unwrap();
        let paths = [step("lib/a.js::program:parse", &["main (bin/x.js:3)"], 7), step("parse", &["serve (bin/y.js:9)"], 8), step("<global>", &[], 1)];
        let reach = of_paths(&paths, &[]);
        assert_eq!(reach.len(), 1);
        let known = of(&reach, "lib/a.js", "Reader.parse").unwrap();
        assert_eq!((known.how.as_str(), known.calls.len()), ("paths from 2 places where input enters go through it", 2));
        keep(dir.path(), &reach);
        assert_eq!(known_reach(dir.path()), reach);

        let used = |method: &str, module: &str| -> Use {
            serde_json::from_value(serde_json::json!({
                "file": "lib/a.js", "line": 4, "method": method, "module": module, "path": "load", "purl": format!("pkg:npm/{module}@1.0.0"),
            })).unwrap()
        };
        let said = told(Some(known), &[used("lib/a.js::program:parse", "yaml"), used("other", "tar")], "lib/a.js", "parse");
        assert!(said.contains("It reaches execSync (os-command) at lib/b.js:7"), "{said}");
        assert!(said.contains("pkg:npm/yaml@1.0.0: load (in parse, line 4)") && said.contains("pkg:npm/tar@1.0.0: load"), "{said}");
    }

    #[test]
    fn a_name_in_go_or_rust_stands_for_a_package_of_the_sbom() {
        let purls = ["pkg:golang/golang.org/x/mod@v0.24.0", "pkg:golang/golang.org/x/mod/sub@v1.0.0", "pkg:cargo/serde-json@1.0.1?x=y"];
        let of = |name: &str| use_of(name, 3, "a", &purls).map(|u| (u.purl.unwrap(), u.path));
        let is = |purl: &str, path: &str| Some((purl.to_string(), path.to_string()));
        assert_eq!(of("golang.org/x/mod/modfile.Parse"), is(purls[0], "modfile.Parse"));
        assert_eq!(of("golang.org/x/mod/sub"), is(purls[1], ""));
        assert_eq!(of("serde_json::from_str"), is(purls[2], "from_str"));
        for other in ["golang.org/x/modern", "serde_json_other::x", "std::fs::read", "os.ReadFile"] {
            assert_eq!(of(other), None);
        }
        let said = told(None, &[use_of("serde_json::from_str", 3, "a", &purls).unwrap()], "a", "parse");
        assert!(said.contains("pkg:cargo/serde-json@1.0.1?x=y: from_str"), "{said}");
    }

    #[test]
    fn the_slices_of_atom_say_where_input_goes() {
        let step = |file: &str, function: &str, line: u32, tags: &str, name: &str| {
            serde_json::json!({"parentFileName": file, "parentMethodName": function, "lineNumber": line, "tags": tags, "name": name, "code": name, "fullName": ""})
        };
        let slices = serde_json::json!([{
            "flows": [
                step("lib/a.js", "parse", 3, "framework-input, pkg:npm/express@4.0.0", "body"),
                step("lib\\b.js", "unpack", 9, "", "name"),
                step("lib/b.js", "run", 12, "code-execution", "execSync"),
            ],
            "purls": ["pkg:npm/tar@1.0.0"],
        }]);
        let reach = of_paths(&of_slices(&slices, Path::new("/nowhere")), &[]);
        let known = of(&reach, "lib/b.js", "unpack").unwrap();
        assert_eq!(known.input, ["framework-input".to_string()].into());
        assert_eq!(known.from, ["parse (lib/a.js:3)".to_string()].into());
        assert_eq!(known.calls, [Reached { kind: "code-execution".into(), call: "execSync".into(), file: "lib/b.js".into(), line: Some(12) }]);
        assert!(known.packages.contains("pkg:npm/tar@1.0.0"));
        // An older form has them below a key, and no flow is no error.
        assert_eq!(of_slices(&serde_json::json!({"reachables": slices}), Path::new("/nowhere")).len(), 3);
        assert!(of_slices(&serde_json::json!([{"flows": []}]), Path::new("/nowhere")).is_empty());

        // A question without a function gets the functions, and one with it also what to look for.
        assert!(ask(&reach, Some("b.js"), None).contains("run in lib/b.js") && ask(&reach, None, Some("none")).starts_with("Nothing is known"));
        let said = ask(&reach, None, Some("Tar.unpack"));
        assert!(said.contains("It reaches execSync (code-execution) at lib/b.js:12") && said.contains("It gets to a command."), "{said}");

        // Given as a file, they count for the files that the project has.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("reach.json");
        std::fs::write(&file, slices.to_string()).unwrap();
        assert!(from_slices(dir.path(), &file).unwrap_err().contains("no flow through a file of this project"));
        std::fs::create_dir(dir.path().join("lib")).unwrap();
        std::fs::write(dir.path().join("lib/b.js"), "").unwrap();
        let reach = from_slices(dir.path(), &file).unwrap();
        assert!(of(&reach, "lib/b.js", "run").is_some() && of(&reach, "lib/a.js", "parse").is_none());
        assert_eq!(known_reach(dir.path()), reach);
    }
}
