//! `chennai fuzz`.

use super::args::{FuzzCommand, FuzzModel, FuzzRun};
use super::{begin, exit_unreadable};
use chennai::agent::report::MinSeverity;
use chennai::agent::{self, AgentCtx};
use chennai::config::Config;
use chennai::fuzz::store::{self, Ask, Writer};
use chennai::fuzz::{advisory, Limits, NOT_ALLOWED, Run, State, Verdict, judge, hunt, known, prepare, refute, run, targets, words};
use chennai::session;
use chennai::shared::programs::RealPath;
use chennai::shared::{places, run as processes};
use chennai::views::escaped_json;
use serde_json::json;
use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn print(value: &serde_json::Value) {
    println!("{}", escaped_json(&serde_json::to_string_pretty(value).unwrap_or_default()));
}

/// The project, without links.
fn project(path: &Path) -> PathBuf {
    let path = path.real_path().unwrap_or_else(|e| exit_unreadable(&format!("{}: {e}", path.display())));
    if !path.is_dir() {
        exit_unreadable("chennai fuzz needs a project directory with source code");
    }
    path
}

fn refuse(why: &str) -> ! {
    exit_unreadable(&chennai::agent::markdown::visible(why))
}

/// Say in the events what came of a command that leaves no report, for an interface that started it.
fn told(what: &str) {
    chennai::events::emit(chennai::events::Event::Progress { message: chennai::views::one_line(what).to_string(), percent: None });
}

fn allowed(allow: bool) {
    if allow {
        return;
    }
    if io::stdin().is_terminal() && io::stderr().is_terminal() && !chennai::events::enabled() {
        eprintln!("A fuzz run executes the code of this project, in a container without a network.");
        if yes("Allow it for this run?") {
            return;
        }
    }
    refuse(NOT_ALLOWED)
}

fn yes(question: &str) -> bool {
    eprint!("{question} [y/N] ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).is_ok() && matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}

/// Let a person look at a harness that they did not write, before it runs.
fn reviewed(target: &store::Target, accept: bool) {
    if !target.unseen {
        return;
    }
    if !accept {
        let who = match target.writer {
            Writer::Model => "A model wrote this harness, and nobody has let it run yet",
            _ => "The harness is new or was changed",
        };
        eprintln!("{who}. It and its generator run in the container.");
        for name in store::own_files(&target.folder).unwrap_or_default().iter().take(30) {
            eprintln!("  {}", target.folder.join(name).display());
        }
        let can_ask = io::stdin().is_terminal() && io::stderr().is_terminal() && !chennai::events::enabled();
        if !can_ask {
            refuse("read the files of the target, and let them run with --accept-harness");
        }
        if !yes("Run it?") {
            refuse("the harness was not accepted");
        }
    }
    store::accept(target).unwrap_or_else(|e| refuse(&e));
}

fn limits(o: &FuzzRun) -> Limits {
    Limits {
        seconds: o.time,
        input_ms: o.input_timeout,
        memory_mb: o.memory,
        disk_mb: o.disk,
        ..Limits::default()
    }
}

fn model(project: &Path, o: &FuzzModel) -> Option<AgentCtx> {
    let mut config = Config::load_with_base_url(
        o.provider.as_deref(), o.model.as_deref(), o.api_key.as_deref(), o.base_url.as_deref(),
        o.no_thinking, o.effort.as_deref(), false, None, None, o.token_budget,
    );
    config.role_models = Default::default();
    if !config.enabled {
        return None;
    }
    let provider = agent::create_provider(&config).unwrap_or_else(|e| refuse(&format!("provider: {e}")));
    let token_budget = o.token_budget.unwrap_or(if agent::provider::thinks_long(&config.effort) { 1_000_000 } else { 400_000 });
    let mut ctx = AgentCtx { orchestrate: false, token_budget, ..AgentCtx::new(provider, &config) };
    // A harness, a generator and the cases come in one call, which must not be cut off.
    ctx.max_tokens = ctx.max_tokens.max(32_000);
    ctx.source_root = Some(project.to_string_lossy().into_owned());
    Some(ctx)
}

pub fn run(command: &FuzzCommand) -> Outcome {
    match command {
        FuzzCommand::Targets { path, since, no_analysis, slices, engine, all, json } => {
            let from = From { no_analysis: *no_analysis, slices: slices.as_deref(), engine: engine.as_deref() };
            list_targets(&project(path), since.as_deref(), &from, *all, *json)
        }
        FuzzCommand::Hunt { request, path, attacker, hunters, allow_fuzz, accept_harness: _, most, time, image, no_analysis, slices, engine, model, json } => {
            let project = project(path);
            begin(&project);
            let _recording = session::Recording::start(&project, &store::folder(&project));
            let from = From { no_analysis: *no_analysis, slices: slices.as_deref(), engine: engine.as_deref() };
            let plan = Plan { request: request.as_deref().unwrap_or_default().trim(), attacker: attacker.as_deref().unwrap_or_default(), hunters: *hunters, go_on: *allow_fuzz, most: *most, time: *time, image: image.as_deref() };
            plan_hunt(&project, &plan, &from, model, *json)
        }
        FuzzCommand::Prepare { target, path, template, program, build, seed_dir, repair, allow_fuzz, image, no_analysis, slices, engine, replace, attacker, model, json } => {
            let project = project(path);
            begin(&project);
            let _recording = session::Recording::start(&project, &store::folder(&project));
            let how = How { template: *template, program: program.as_deref(), build: build.as_deref(), seed_dir: seed_dir.as_deref(), repair: *repair, replace: *replace, attacker: attacker.as_deref().unwrap_or_default(), try_out: *allow_fuzz, image: image.as_deref(), from: From { no_analysis: *no_analysis, slices: slices.as_deref(), engine: engine.as_deref() } };
            write(&project, target, &how, model, *json)
        }
        FuzzCommand::Run { target, path, attacker, options, model } => {
            allowed(options.allow_fuzz);
            let project = project(path);
            begin(&project);
            let name = match target {
                Some(name) => name.clone(),
                None => first(&project),
            };
            let _recording = session::Recording::start(&project, &store::folder(&project));
            let target = loaded(&project, &name);
            reviewed(&target, options.accept_harness);
            let asked = asked(options);
            let mut new = run::begin(&target, &asked);
            (new.attacker, new.request) = store::request(&project, &target.spec.name);
            if let Some(attacker) = attacker {
                new.attacker = attacker.clone();
            }
            go(&project, target, new, options, &asked, model)
        }
        FuzzCommand::Resume { run: name, path, attacker, options, model } => {
            allowed(options.allow_fuzz);
            let project = project(path);
            begin(&project);
            let mut old = store::find_run(&project, name.as_deref()).unwrap_or_else(|e| refuse(&e));
            if matches!(old.state, State::Done | State::Stopped) && old.seconds >= old.budget && options.more_time.is_none() {
                refuse("this run is over. Give it more time with --more-time, or start a new one");
            }
            old.budget += options.more_time.unwrap_or(0);
            if let Some(attacker) = attacker {
                old.attacker = attacker.clone();
            }
            let _recording = session::Recording::start(&project, &store::folder(&project));
            let target = loaded(&project, &old.target);
            reviewed(&target, options.accept_harness);
            let mut asked = asked(options);
            asked.limits.seconds = old.budget;
            go(&project, target, old, options, &asked, model)
        }
        FuzzCommand::Repeat { what, path, target, times, options } => {
            allowed(options.allow_fuzz);
            repeat(&project(path), what, target.as_deref(), *times, options)
        }
        FuzzCommand::Minimize { result, seconds, path, options } => {
            allowed(options.allow_fuzz);
            minimize(&project(path), result, *seconds, options)
        }
        FuzzCommand::Review { results, path, attacker, model, json } => {
            let project = project(path);
            begin(&project);
            let _recording = session::Recording::start(&project, &store::folder(&project));
            review(&project, results, attacker.as_deref(), model, *json)
        }
        FuzzCommand::List { path, json } => {
            let all = store::runs(&project(path));
            if *json {
                print(&json!({ "runs": all }));
                return Ok(());
            }
            if all.is_empty() {
                println!("There is no fuzz run yet.");
            }
            for run in all {
                let when = chrono::DateTime::from_timestamp(run.started, 0).map_or(String::new(), |t| t.format("%Y-%m-%d %H:%M").to_string());
                println!("{}  {when}  {}  {}", run.id, run.target, words::summary(&run));
            }
            Ok(())
        }
        FuzzCommand::Show { what, path, json } => show(&project(path), what.as_deref(), *json),
        FuzzCommand::Advisory { results, path, exposure, credit, to, template, model, json } => {
            let project = project(path);
            begin(&project);
            let options = advisory::Options { exposure: *exposure, credit: credit.clone(), folder: to.as_deref().map(places::resolved) };
            write_up(&project, results, &options, (!*template).then_some(model), *json)
        }
        FuzzCommand::Pause { run, path } => ask(&project(path), run.as_deref(), Ask::Pause),
        FuzzCommand::Stop { run, path } => ask(&project(path), run.as_deref(), Ask::Stop),
    }
}

fn loaded(project: &Path, name: &str) -> store::Target {
    if let Ok(target) = store::load(project, name) {
        return target;
    }
    // A fuzz test of the project needs no harness of its own, so it can run at once.
    let found = targets::find(project, &Default::default(), None).unwrap_or_else(|e| refuse(&e));
    match found.iter().find(|t| t.name == name && t.cannot.is_none() && !t.existing.is_empty()) {
        Some(target) => {
            prepare::by_template(project, target, false).unwrap_or_else(|e| refuse(&e));
            store::load(project, name).unwrap_or_else(|e| refuse(&e))
        }
        None => refuse(&store::load(project, name).err().unwrap_or_default()),
    }
}

/// The target when none is named: the only one, or the first that is ready.
fn first(project: &Path) -> String {
    let ready = store::names(project);
    if let [one] = ready.as_slice() {
        return one.clone();
    }
    let found = targets::find(project, &Default::default(), None).unwrap_or_else(|e| refuse(&e));
    match found.into_iter().find(|t| t.ready) {
        Some(target) => target.name,
        None => refuse("no target has a harness yet. See what there is with: chennai fuzz targets"),
    }
}

fn asked(o: &FuzzRun) -> run::Options {
    run::Options {
        image: o.image.clone(),
        seed: o.seed,
        limits: limits(o),
        no_native: o.no_native,
        inputs: o.input.clone(),
        ..Default::default()
    }
}

fn go(project: &Path, target: store::Target, new: Run, o: &FuzzRun, asked: &run::Options, m: &FuzzModel) -> Outcome {
    let cancel: Arc<AtomicBool> = Arc::default();
    processes::stop_softly(&cancel);
    let mut last = (State::Failed, String::new());
    let quiet = !io::stderr().is_terminal();
    let id = new.id.clone();
    let (by_model, name) = (target.writer == Writer::Model, new.target.clone());
    eprintln!("[fuzz] Run {id} of {}, at most {} of inputs. Ctrl-C pauses it.", new.target, words::time(new.budget));
    let result = run::go(project, target, new, asked, &cancel, &mut |run, what| {
        if what.is_empty() {
            return;
        }
        chennai::events::emit(chennai::events::Event::Progress { message: what.into(), percent: Some(words::percent(run)) });
        // A line for each step, and while it runs one that is written over where a person looks on.
        if run.state != State::Running || last.0 != State::Running || !quiet {
            let end = if run.state == State::Running && last.0 == State::Running { "\r" } else { "\n" };
            if end == "\n" && last.1 == "\r" {
                eprintln!();
            }
            eprint!("[fuzz] {what}{}{end}", " ".repeat(12));
            last = (run.state, end.into());
        }
    });
    if last.1 == "\r" {
        eprintln!();
    }
    let mut run = result.unwrap_or_else(|why| {
        let hint = if by_model && why.starts_with("the harness was not built") {
            format!("\nHave the model correct it: chennai fuzz prepare {name} --repair --allow-fuzz")
        } else {
            String::new()
        };
        refuse(&format!("{why}{hint}"))
    });
    if run.state != State::Paused {
        disprove(project, &mut run, &[], m);
    }
    let set = chennai::fuzz::finding::said(project, &run);
    if run.state != State::Paused {
        let folder = match &o.reports_dir {
            Some(folder) => places::resolved(folder),
            None => store::run_folder(project, &run.target, &run.id).join("report"),
        };
        std::fs::create_dir_all(&folder)?;
        for message in chennai::fuzz::finding::write_report(project, &run, &folder, &Default::default(), &o.export) {
            eprintln!("[fuzz] {message}");
        }
    }
    if o.json {
        print(&json!(run));
    } else {
        print!("{}", words::run(project, &run));
    }
    if !run.covered() && matches!(run.state, State::Done) {
        chennai::events::finished(2, Some(format!("{} was not covered", run.target)));
        processes::exit(2);
    }
    if run.state == State::Paused {
        processes::exit(130);
    }
    if let Some(at_least) = o.fail_on
        && fails(&set, at_least)
    {
        processes::exit(1);
    }
    Ok(())
}

/// Have a model try to disprove the confirmed results of `run` that have no answer yet, or those with the ids
/// `again`. Says whether each of them has one afterwards.
fn disprove(project: &Path, run: &mut Run, again: &[String], o: &FuzzModel) -> bool {
    if again.is_empty() {
        refute::carry(project, run);
        store::write_run(project, run).unwrap_or_else(|e| refuse(&e));
    }
    let open = if again.is_empty() { refute::open(run) } else { again.len() };
    if open == 0 {
        return true;
    }
    let say = |what: &str| {
        chennai::events::emit(chennai::events::Event::Progress { message: what.into(), percent: None });
        eprintln!("[fuzz] {}", agent::markdown::visible(what));
    };
    let Some(ctx) = model(project, o) else {
        say(&format!(
            "{} not reviewed, because no key for a model is set. Nobody has tried to disprove what is confirmed here. Set a key and run: chennai fuzz review",
            words::many(open as u64, "result")
        ));
        return false;
    };
    processes::stop_softly(&ctx.cancel);
    say(&format!("The attacker in question: {}.", refute::attacker(&run.attacker).trim_end_matches('.')));
    let failed = refute::all(&ctx, project, run, again, &say);
    for why in &failed {
        say(&format!("Not reviewed: {why}"));
    }
    let used = ctx.token_ledger.lock().unwrap().snapshot();
    say(&format!("{} tokens.", agent::budget::weighted_tokens(&used)));
    failed.is_empty() && !ctx.cancel.load(Ordering::Relaxed)
}

fn review(project: &Path, results: &[String], attacker: Option<&str>, o: &FuzzModel, as_json: bool) -> Outcome {
    let found = advisory::asked(project, results).unwrap_or_else(|e| refuse(&e));
    if let Some((_, other)) = found.iter().find(|(_, f)| f.verdict != Verdict::Confirmed) {
        refuse(&format!("{} is {}. Only what failed each time is reviewed", other.id, words::verdict(other.verdict)));
    }
    // Results that are named are judged anew, and so is everything for another attacker.
    let anew = !results.is_empty() || attacker.is_some();
    let (whole, runs) = disprove_all(project, found.into_iter().filter(|(_, f)| anew || f.review.is_none()), attacker, o);
    let (mut shown, mut listed) = (0, Vec::new());
    for (run, ids) in runs {
        for found in run.results.iter().filter(|f| ids.contains(&f.id)) {
            shown += 1;
            if as_json {
                listed.push(json!({ "run": run.id, "target": run.target, "result": found }));
            } else {
                println!("{}", agent::markdown::visible(&words::result(project, &run, found)));
            }
        }
    }
    if as_json {
        print(&json!({ "schema": "chennai.fuzz.reviews.v1", "results": listed }));
    } else if shown == 0 {
        println!("There is no confirmed result that still needs a review.");
    }
    ended(whole)
}

/// Review results, those of one run together. Says whether each got an answer, and gives the runs with the
/// ids that were asked about.
fn disprove_all(project: &Path, found: impl Iterator<Item = (Run, chennai::fuzz::Found)>, attacker: Option<&str>, o: &FuzzModel) -> (bool, Vec<(Run, Vec<String>)>) {
    let mut runs: Vec<(Run, Vec<String>)> = Vec::new();
    for (run, found) in found {
        match runs.iter_mut().find(|(known, _)| known.id == run.id) {
            Some((_, ids)) => ids.push(found.id),
            None => runs.push((run, vec![found.id])),
        }
    }
    let mut whole = true;
    for (run, ids) in &mut runs {
        if let Some(attacker) = attacker {
            run.attacker = attacker.into();
        }
        whole &= disprove(project, run, ids, o);
        chennai::fuzz::finding::said(project, run);
    }
    (whole, runs)
}

/// What a person set aside does not count, as in a scan.
fn fails(set: &agent::finding::FindingSet, at_least: MinSeverity) -> bool {
    let least: agent::finding::Severity = at_least.into();
    set.findings.iter().any(|f| f.asserted && f.severity <= least)
}

/// Where untrusted input goes, and what is missing for it.
fn reached(project: &Path, from: &From<'_>) -> (known::Reach, Option<String>) {
    if let Some(slices) = from.slices {
        return (known::from_slices(project, slices).unwrap_or_else(|e| refuse(&e)), None);
    }
    if from.no_analysis {
        return (known::known_reach(project), None);
    }
    match known::reach(project, from.engine, &mut |what| eprintln!("[fuzz] {what}")) {
        Ok((reach, missing)) => (reach, Some(missing.join("\n")).filter(|m| !m.is_empty())),
        Err(why) => (Default::default(), Some(format!("Where untrusted input goes is not known, because the code was not analyzed: {why}"))),
    }
}

/// What a hunt is asked for.
struct Plan<'a> {
    request: &'a str,
    attacker: &'a str,
    hunters: u8,
    go_on: bool,
    most: u8,
    time: u64,
    image: Option<&'a str>,
}

fn plan_hunt(project: &Path, plan: &Plan<'_>, from: &From<'_>, o: &FuzzModel, as_json: bool) -> Outcome {
    let Some(ctx) = model(project, o) else { refuse("recon and hunters need a model: set a key for one") };
    processes::stop_softly(&ctx.cancel);
    let (reach, note) = reached(project, from);
    if let Some(note) = &note {
        eprintln!("[fuzz] {}", agent::markdown::visible(note));
    }
    let found = targets::find(project, &reach, None).unwrap_or_else(|e| refuse(&e));
    let say = |what: &str| {
        chennai::events::emit(chennai::events::Event::Progress { message: what.into(), percent: None });
        eprintln!("[fuzz] {}", agent::markdown::visible(what));
    };
    let result = hunt::run(&ctx, project, &found, plan.attacker, plan.request, plan.hunters.into(), &say);
    say(&format!("{} tokens.", agent::budget::weighted_tokens(&ctx.token_ledger.lock().unwrap().snapshot())));
    if ctx.cancel.load(Ordering::Relaxed) {
        processes::exit(130);
    }
    let (hunt, failed) = result.unwrap_or_else(|e| refuse(&e));
    for why in &failed {
        say(&format!("No answer: {why}"));
    }
    let names: Vec<String> = hunt.order.iter().filter_map(|(file, function)| found.iter().find(|t| t.file == *file && t.function == *function)).map(|t| t.name.clone()).collect();
    for name in &names {
        store::keep_request(project, name, plan.attacker, plan.request).unwrap_or_else(|e| refuse(&e));
    }
    if as_json && !plan.go_on {
        print(&json!({ "schema": "chennai.fuzz.hunt.v1", "hunt": hunt, "targets": names, "failed": failed }));
    } else if !as_json {
        print!("{}", agent::markdown::visible(&words::hunt(&hunt, &names)));
    }
    if plan.go_on {
        return go_on(project, plan, &names, from, o, as_json);
    }
    if let (Some(first), false) = (names.first(), as_json) {
        println!("Next: chennai fuzz prepare {first} --allow-fuzz");
    }
    ended(failed.is_empty())
}

/// Write, run and review the first targets of a hunt, each in a process of its own, so that one that does
/// not work does not end the others.
fn go_on(project: &Path, plan: &Plan<'_>, names: &[String], from: &From<'_>, o: &FuzzModel, as_json: bool) -> Outcome {
    let program = std::env::current_exe()?;
    let cancel: Arc<AtomicBool> = Arc::default();
    processes::stop_softly(&cancel);
    let mut shared: Vec<String> = vec!["--allow-fuzz".into(), "--path".into(), project.display().to_string()];
    let mut add = |name: &str, value: Option<&str>| shared.extend(value.map(|v| format!("{name}={v}")));
    add("--image", plan.image);
    add("--provider", o.provider.as_deref());
    add("--model", o.model.as_deref());
    add("--base-url", o.base_url.as_deref());
    add("--effort", o.effort.as_deref());
    add("--token-budget", o.token_budget.map(|t| t.to_string()).as_deref());
    if o.no_thinking {
        shared.push("--no-thinking".into());
    }
    let run = |args: &[String]| {
        let mut child = processes::Launch::itself(&program);
        child.args(args).args(&shared).current_dir(project).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null());
        if let Some(key) = &o.api_key {
            // Never on a command line, which others on the machine can read.
            let provider = Config::load_with_base_url(o.provider.as_deref(), None, None, None, false, None, false, None, None, None).provider;
            child.env(provider.key_variables()[0], key);
        }
        child.status().is_ok_and(|s| s.success())
    };
    let (mut whole, mut listed) = (true, Vec::new());
    for name in names.iter().take(plan.most.into()) {
        if cancel.load(Ordering::Relaxed) {
            processes::exit(130);
        }
        let known = store::runs(project).into_iter().next().map(|r| r.id);
        let mut prepare = vec!["fuzz".into(), "prepare".into(), name.clone()];
        prepare.extend(if from.no_analysis { Some("--no-analysis".to_string()) } else { from.slices.map(|s| format!("--slices={}", places::resolved(s).display())) });
        prepare.extend(from.engine.map(|e| format!("--engine={e}")));
        let works = store::load(project, name).is_ok() || run(&prepare);
        let ran = works && !cancel.load(Ordering::Relaxed) && {
            run(&["fuzz".into(), "run".into(), name.clone(), "--accept-harness".into(), format!("--time={}", plan.time)]);
            true
        };
        let latest = store::find_run(project, Some(name)).ok().filter(|r| ran && Some(&r.id) != known.as_ref());
        whole &= latest.is_some();
        match latest {
            Some(run) if as_json => listed.push(json!(run)),
            Some(run) => print!("\n{}", agent::markdown::visible(&words::run(project, &run))),
            None => eprintln!("[fuzz] {name} was not run, because its harness does not work."),
        }
    }
    if as_json {
        print(&json!({ "schema": "chennai.fuzz.hunt.v1", "hunt": hunt::kept(project), "targets": names, "runs": listed }));
    }
    ended(whole)
}

fn list_targets(project: &Path, since: Option<&str>, from: &From<'_>, all: bool, as_json: bool) -> Outcome {
    let only: Option<BTreeSet<String>> = since.map(|rev| {
        agent::change::Change::since(project, rev).unwrap_or_else(|e| refuse(&e)).info.files.into_iter().collect()
    });
    let (reach, note) = if from.slices.is_some() || from.no_analysis {
        reached(project, from)
    } else {
        begin(project);
        let _recording = session::Recording::start(project, &chennai::startup::default_reports_dir(project));
        reached(project, from)
    };
    let found = targets::find(project, &reach, only.as_ref()).unwrap_or_else(|e| refuse(&e));
    if as_json {
        print(&json!({ "schema": "chennai.fuzz.targets.v1", "targets": found, "note": note }));
        return Ok(());
    }
    if found.is_empty() {
        println!("No function that reads input was found in a language that chennai can fuzz. A program can be a target: chennai fuzz prepare NAME --program 'cmd {{file}}'");
    }
    let shown = if all { found.len() } else { 20 };
    for target in found.iter().take(shown) {
        println!("{}", words::target(target));
    }
    if found.len() > shown {
        println!("{} more are listed with --all.", found.len() - shown);
    }
    if let Some(note) = note {
        println!("{}", agent::markdown::visible(&note));
    }
    if let Some(first) = found.iter().find(|t| t.cannot.is_none()) {
        let next = if first.ready { format!("run {} --allow-fuzz", first.name) } else { format!("prepare {}", first.name) };
        println!("Next: chennai fuzz {next}");
    }
    Ok(())
}

struct How<'a> {
    template: bool,
    program: Option<&'a str>,
    build: Option<&'a str>,
    seed_dir: Option<&'a str>,
    repair: bool,
    replace: bool,
    attacker: &'a str,
    try_out: bool,
    image: Option<&'a str>,
    from: From<'a>,
}

/// Where the knowledge of untrusted input comes from.
struct From<'a> {
    no_analysis: bool,
    slices: Option<&'a Path>,
    engine: Option<&'a str>,
}

/// How often the model may correct what it wrote.
const REPAIRS: u32 = 3;

/// Build what the model wrote, and give it back with what is wrong until it works. Says whether it does.
fn corrected(ctx: &AgentCtx, project: &Path, asked: &prepare::Asked<'_>, how: &How<'_>, first: prepare::Prepared) -> Result<(prepare::Prepared, bool), String> {
    let options = run::Options { image: how.image.map(String::from), ..Default::default() };
    let mut prepared = first;
    // The version that worked when its doubts were told. A correction can make it worse.
    let mut worked = None;
    let put_back = |worked: Option<(_, _)>, writer| -> Result<Option<prepare::Prepared>, String> {
        let Some((spec, files)) = worked else { return Ok(None) };
        eprintln!("[fuzz] The version before that works, so it is kept. What was asked about it is still open.");
        prepare::save(project, &spec, &files, writer, true).map(Some)
    };
    for round in 0..=REPAIRS {
        let target = store::load(project, &prepared.name)?;
        let tried = run::try_out(project, target, &options, &ctx.cancel, &mut |what| eprintln!("[fuzz] {what}"))?;
        let wrong = match (tried.wrong, tried.doubts) {
            (Some(wrong), _) => wrong,
            // Asked once: whoever wrote it may have a reason.
            (None, Some(doubts)) if worked.is_none() && round < REPAIRS => {
                worked = Some(prepare::as_it_is(project, &prepared)?);
                doubts
            }
            _ => {
                eprintln!("[fuzz] It builds, and its valid files are read.");
                return Ok((prepared, true));
            }
        };
        let start: Vec<&str> = wrong.lines().filter(|l| !l.trim().is_empty()).take(6).collect();
        eprintln!("[fuzz] {}", agent::markdown::visible(&start.join("\n  ")));
        if round == REPAIRS {
            if let Some(back) = put_back(worked.take(), prepared.writer)? {
                return Ok((back, true));
            }
            eprintln!("[fuzz] The model did not get it right in {REPAIRS} tries. Correct it yourself, or try again with --repair.");
            break;
        }
        // chennai writes the project file for .NET, so no model can change which packages it needs.
        if wrong.contains("error NU110") && worked.is_none() {
            eprintln!("[fuzz] The build needs packages that are not on this computer, which a model cannot correct. `dotnet restore` in the project gets most of them, and then --repair tries again.");
            break;
        }
        eprintln!("[fuzz] The model corrects it ({} of {REPAIRS}).", round + 1);
        let next = prepare::by_model(ctx, project, &prepare::Asked { repair: Some(&wrong), ..*asked }, &mut |what| eprintln!("[fuzz] {what}"));
        prepared = match next {
            Ok(next) => next,
            Err(why) => {
                let back = put_back(worked.take(), prepared.writer)?.ok_or(why)?;
                return Ok((back, true));
            }
        };
    }
    Ok((prepared, false))
}

/// What the model starts from, for the person: the first facts, and how many there are.
fn told_lines(told: &str, source: &str) -> Vec<String> {
    const SHOWN: usize = 8;
    let facts: Vec<&str> = told.lines().collect();
    if facts.is_empty() {
        return vec!["The analysis says nothing of this function, so the model has the code and its tools only.".into()];
    }
    let mut out = vec![format!("The model starts from what {source} and the SBOM say:")];
    out.extend(facts.iter().take(SHOWN).map(|f| format!("  {}", chennai::views::one_line(&agent::markdown::clip(&agent::markdown::visible(f), 180)))));
    if facts.len() > SHOWN {
        out.push(format!("  and {} more", facts.len() - SHOWN));
    }
    out
}

fn write(project: &Path, asked: &str, how: &How<'_>, o: &FuzzModel, as_json: bool) -> Outcome {
    let mut works = true;
    let prepared = if let Some(program) = how.program {
        if !chennai::fuzz::spec::is_name(asked) {
            refuse("with --program, TARGET is a name of letters, digits, '-', '_' and '.'");
        }
        let spec = chennai::fuzz::templates::program(asked, program, how.build.unwrap_or_default(), how.seed_dir.unwrap_or_default());
        // The person gave the commands, so there is nothing that they have not seen.
        prepare::save(project, &spec, &Vec::new(), Writer::Chennai, how.replace)
    } else {
        let reach = match how.from.slices {
            Some(slices) => known::from_slices(project, slices).unwrap_or_else(|e| refuse(&e)),
            None => known::known_reach(project),
        };
        let found = targets::find(project, &reach, None).unwrap_or_else(|e| refuse(&e));
        let known = targets::meant(project, &found, asked);
        let known = known.as_ref();
        let name = known.map_or_else(|| prepare::name_of(asked), |k| k.name.clone());
        let ctx = (!how.template).then(|| model(project, o)).flatten();
        match (ctx, known) {
            // What the project has needs no harness.
            (_, Some(target)) if !target.existing.is_empty() => prepare::by_template(project, target, how.replace),
            (Some(mut ctx), known) => {
                processes::stop_softly(&ctx.cancel);
                let mut say = |what: &str| eprintln!("[fuzz] {what}");
                let (file, function) = known.map_or(("", ""), |k| (k.file.as_str(), k.function.as_str()));
                let facts = if how.from.no_analysis {
                    known::Facts::default()
                } else if how.from.slices.is_some() {
                    known::Facts { told: known::said(&reach, file, function), ..Default::default() }
                } else {
                    known::open(&mut ctx, project, how.from.engine, file, function, &mut say)
                };
                for missing in &facts.missing {
                    say(&format!("Not known: {}", agent::markdown::visible(missing)));
                }
                let source = if how.from.slices.is_some() {
                    "the slices"
                } else {
                    ctx.backend.as_ref().map_or("atom", |b| b.backend_name())
                };
                for line in told_lines(&facts.told, source) {
                    say(&line);
                }
                if ctx.cancel.load(Ordering::Relaxed) {
                    processes::exit(130);
                }
                eprintln!("[fuzz] A model reads the code and writes the harness, which can take some minutes.{}", if how.try_out { "" } else { " Nothing is run." });
                let log = how.repair.then(|| {
                    let path = store::folder(project).join(&name).join("build.log");
                    String::from_utf8_lossy(&store::read_back(&path, 1 << 20).unwrap_or_else(|e| refuse(&e))).into_owned()
                });
                let wanted = prepare::Asked { name: &name, text: asked, known, facts: &facts.told, attacker: how.attacker, repair: log.as_deref(), replace: how.replace };
                let written = prepare::by_model(&ctx, project, &wanted, &mut say);
                let written = match written {
                    Ok(first) if how.try_out => corrected(&ctx, project, &wanted, how, first).map(|(prepared, right)| {
                        works = right;
                        prepared
                    }),
                    written => written,
                };
                let used = ctx.token_ledger.lock().unwrap().snapshot();
                eprintln!("[fuzz] {} tokens.", agent::budget::weighted_tokens(&used));
                if ctx.cancel.load(Ordering::Relaxed) {
                    processes::exit(130);
                }
                written
            }
            (None, Some(target)) => {
                if !how.template {
                    eprintln!("[fuzz] No key for a model is set, so a template is used. It has no generator and no cases.");
                }
                prepare::by_template(project, target, how.replace)
            }
            (None, None) => Err(format!(
                "'{}' is not a target that chennai found, and describing one in words needs a model: set a key for one",
                agent::markdown::visible(asked)
            )),
        }
    };
    let prepared = prepared.unwrap_or_else(|e| refuse(&e));
    // What was asked in words can name the attacker, and the review of each result goes by it.
    let words = if how.program.is_none() && !chennai::fuzz::spec::is_name(asked) { asked } else { "" };
    if !(how.attacker.is_empty() && words.is_empty()) {
        store::keep_request(project, &prepared.name, how.attacker, words).unwrap_or_else(|e| refuse(&e));
    }
    if as_json {
        print(&json!({ "name": prepared.name, "folder": prepared.folder, "files": prepared.files, "written_by": prepared.writer.name(), "works": works }));
        return ended(works);
    }
    let state = if works { "is ready. Read it, and change what you like" } else { "is written and does not work yet. Its files" };
    println!("{} {state}:", prepared.name);
    for file in &prepared.files {
        println!("  {}", prepared.folder.join(file).display());
    }
    if works {
        println!("{}Next: chennai fuzz run {} --allow-fuzz", if how.try_out { "" } else { "Nothing was run. " }, prepared.name);
    } else {
        println!("Next: correct them, or run `chennai fuzz prepare {} --repair --allow-fuzz`", prepared.name);
    }
    ended(works)
}

/// A target that does not work is a failure for a script.
fn ended(works: bool) -> Outcome {
    if !works {
        processes::exit(1);
    }
    Ok(())
}

fn repeat(project: &Path, what: &str, target: Option<&str>, times: u32, o: &FuzzRun) -> Outcome {
    begin(project);
    let (name, bytes, known, usual) = match (target, store::find_result(project, what)) {
        (None, Ok((run, found))) => {
            let path = store::run_folder(project, &run.target, &run.id).join(found.best());
            let bytes = store::read_back(&path, 64 << 20).unwrap_or_else(|e| refuse(&e));
            (run.target.clone(), bytes, Some(found), run.usual_kb)
        }
        (Some(target), _) => {
            let bytes = store::read_back(&places::resolved(Path::new(what)), 64 << 20).unwrap_or_else(|e| refuse(&e));
            (target.to_string(), bytes, None, 0)
        }
        (None, Err(why)) => refuse(&format!("{why}. To try a file, name its target with --target")),
    };
    let target = loaded(project, &name);
    reviewed(&target, o.accept_harness);
    let cancel: Arc<AtomicBool> = Arc::default();
    processes::stop_softly(&cancel);
    let bench = run::build(project, target, &asked(o), &cancel, &mut |what| eprintln!("[fuzz] {what}")).unwrap_or_else(|e| refuse(&e));
    // A file of the person keeps the name that it has.
    let seen = known.as_ref().map_or_else(|| run::seen_name(&Path::new(what).file_name().unwrap_or_default().to_string_lossy()), |k| run::seen_name(&k.name));
    let hang = known.as_ref().is_some_and(|k| k.kind == "hang");
    let lost = known.as_ref().map(|k| k.lost.clone()).unwrap_or_default();
    let all = judge::repeat_one(&bench, usual, (&seen, &bytes), hang, &lost, times, &cancel).unwrap_or_else(|e| refuse(&e));
    let failed = all.iter().filter(|(ran, ..)| ran.kind.is_some()).count();
    let first = all.iter().find(|(ran, ..)| ran.kind.is_some());
    if o.json {
        let runs: Vec<_> = all
            .iter()
            .map(|(ran, stack, output)| json!({
                "kind": ran.kind, "summary": ran.summary, "exit": ran.exit, "milliseconds": ran.milliseconds,
                "memory_kb": ran.kilobytes, "stack": stack, "output": output,
            }))
            .collect();
        print(&json!({ "target": name, "failed": failed, "runs": runs }));
    } else if let Some((ran, _, output)) = first {
        println!("It fails in {failed} of {} processes: {}", all.len(), agent::markdown::visible(&ran.summary));
        println!("\n{output}");
    } else {
        let (ran, ..) = &all[0];
        println!("It does not fail. The program ended with {} after {} ms.", agent::markdown::visible(&ran.exit), ran.milliseconds);
        if known.is_some() {
            println!("The next run of {name} tries it again and then takes it off the findings.");
        }
    }
    let about = known.as_ref().map_or(name.clone(), |k| k.id.clone());
    told(&match first {
        Some((ran, ..)) => format!("{about} still fails, in {failed} of {} processes: {}", all.len(), ran.summary),
        None => format!("{about} does not fail any more"),
    });
    // An interface is told in words. The status is for scripts, and there it would look like an error.
    if failed > 0 && !chennai::events::enabled() {
        processes::exit(1);
    }
    Ok(())
}

fn minimize(project: &Path, id: &str, seconds: u64, o: &FuzzRun) -> Outcome {
    begin(project);
    let (mut run, mut found) = store::find_result(project, id).unwrap_or_else(|e| refuse(&e));
    if found.verdict != Verdict::Confirmed || !found.lost.is_empty() {
        refuse("only a confirmed failure of the program itself can be made smaller");
    }
    let target = loaded(project, &run.target);
    reviewed(&target, o.accept_harness);
    let cancel: Arc<AtomicBool> = Arc::default();
    processes::stop_softly(&cancel);
    let bench = run::build(project, target, &asked(o), &cancel, &mut |what| eprintln!("[fuzz] {what}")).unwrap_or_else(|e| refuse(&e));
    let folder = store::run_folder(project, &run.target, &run.id);
    eprintln!("[fuzz] Looking for a smaller input, for at most {}...", words::time(seconds));
    let done = judge::minimize(&bench, run.usual_kb, &folder, &mut found, seconds, &cancel).unwrap_or_else(|e| refuse(&e));
    if !done {
        refuse("the failure did not happen again, so there is nothing to make smaller");
    }
    let (now, before) = (found.minimized_bytes.unwrap_or(0), found.bytes);
    println!("{now} bytes, from {before}: {}", folder.join(found.best()).display());
    told(&format!("the input of {} has {now} bytes, from {before}", found.id));
    if let Some(known) = run.results.iter_mut().find(|r| r.id == found.id) {
        *known = found;
    }
    store::write_run(project, &run).unwrap_or_else(|e| refuse(&e));
    Ok(())
}

fn show(project: &Path, what: Option<&str>, as_json: bool) -> Outcome {
    if let Some(id) = what
        && let Ok((run, found)) = store::find_result(project, id)
    {
        if as_json {
            print(&json!({ "run": run.id, "target": run.target, "result": found }));
            return Ok(());
        }
        print!("{}", words::whole(project, &run, &found, usize::MAX));
        return Ok(());
    }
    let run = store::find_run(project, what).unwrap_or_else(|e| refuse(&e));
    if as_json {
        print(&json!(run));
    } else {
        print!("{}", words::run(project, &run));
    }
    Ok(())
}

fn write_up(project: &Path, results: &[String], options: &advisory::Options, o: Option<&FuzzModel>, as_json: bool) -> Outcome {
    let asked = || advisory::asked(project, results).unwrap_or_else(|e| refuse(&e));
    let mut found = asked();
    // Nothing is written up before someone tried to disprove it.
    let is_open = |f: &chennai::fuzz::Found| f.verdict == Verdict::Confirmed && f.review.is_none();
    if let Some(o) = o.filter(|_| found.iter().any(|(_, f)| is_open(f))) {
        disprove_all(project, found.into_iter().filter(|(_, f)| is_open(f)), None, o);
        found = asked();
    }
    if found.is_empty() {
        refuse("there is no confirmed result to write up");
    }
    let ctx = o.and_then(|o| model(project, o));
    if let Some(ctx) = &ctx {
        processes::stop_softly(&ctx.cancel);
    }
    let (mut all, mut failed) = (Vec::new(), Vec::new());
    let named = !results.is_empty();
    for (run, found) in &found {
        if !named && found.review.as_ref().is_some_and(refute::Review::refuted) {
            eprintln!("[fuzz] {} was refuted, so it is not written up. Name it to have it all the same.", found.id);
            continue;
        }
        let told = ctx.as_ref().filter(|_| found.review.is_some()).and_then(|ctx| {
            eprintln!("[fuzz] A model reads the code of {}.", found.id);
            let told = advisory::by_model(ctx, project, run, found, &mut |what| eprintln!("[fuzz] {what}"));
            if ctx.cancel.load(Ordering::Relaxed) {
                processes::exit(130);
            }
            told.map_err(|why| eprintln!("[fuzz] {}: {why}. It is written without that.", found.id)).ok()
        });
        match advisory::write(project, run, found, told.as_ref(), options) {
            Ok(written) => all.push(written),
            Err(why) => failed.push(why),
        }
    }
    if as_json {
        let listed: Vec<_> = all.iter().map(|w| { let mut one = json!(w); one["file"] = json!(w.file); one }).collect();
        print(&json!({ "schema": "chennai.fuzz.advisories.v1", "advisories": listed, "failed": failed }));
    } else {
        for one in &all {
            println!("{}", agent::markdown::visible(&words::written(project, one)));
        }
        println!("They are drafts. Read them before anyone gets them: nothing was sent.");
    }
    for why in &failed {
        eprintln!("error: {}", agent::markdown::visible(why));
    }
    ended(failed.is_empty())
}

fn ask(project: &Path, name: Option<&str>, what: Ask) -> Outcome {
    let going: Vec<Run> = store::runs(project).into_iter().filter(|r| !r.state.is_over()).collect();
    let run = match name {
        Some(name) => going.into_iter().find(|r| r.id == name || r.target == name),
        None => going.into_iter().next(),
    };
    let Some(run) = run else { refuse("no such run goes on") };
    store::ask(project, &run, what).unwrap_or_else(|e| refuse(&e));
    println!("{} was asked to {}.", run.id, if what == Ask::Pause { "pause" } else { "stop" });
    Ok(())
}
