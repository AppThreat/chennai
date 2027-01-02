//! Whether a failure happens again, which failures are one, and the smallest input that shows it.

use super::run::{Bench, lost};
use super::runner::{Ran, Said};
use super::{Found, HANG_MS, Place, Run, Verdict, store, templates};
use crate::agent::markdown::visible;
use crate::agent::redact::redact_secrets;
use chennai_fuzz::failure::{self, Kind};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// In how many new processes a failure has to happen.
pub const TIMES: u32 = 3;
/// How many inputs of one failure are tried.
const INPUTS: usize = 3;
/// How many hangs are judged at the same time.
const AT_ONCE: usize = 3;
const MINIMIZED: usize = 12;
const MINIMIZE_SECONDS: u64 = 10;
/// The time for all of them together. `chennai fuzz minimize` gives one more of it.
const MINIMIZE_ALL: Duration = Duration::from_secs(60);
const OUTPUT: usize = 6000;
/// Far more than a program holds that only goes round in a loop.
const FILLING_KB: u64 = 512 << 10;

/// An input that failed once.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Relative to the folder of the run.
    pub input: String,
    /// The name of the file as the reader got it.
    pub name: String,
    pub bytes: u64,
    pub origin: String,
    pub ran: Ran,
    pub output: String,
    pub records: Option<Vec<String>>,
    pub lost: Vec<String>,
    /// See [`Found::accepted`].
    pub accepted: Option<bool>,
}

pub fn end_of(output: &str) -> String {
    let clean = redact_secrets(&visible(output));
    let from = clean.char_indices().rev().nth(OUTPUT).map_or(0, |(at, _)| at);
    clean[from..].trim().to_string()
}

/// The beginning, which names the failure, and not its end.
fn start_of(output: &str) -> String {
    let clean = redact_secrets(&visible(output));
    let at = ["ERROR: AddressSanitizer", "runtime error:", "panic:", "' panicked at", "fatal error:", "SIGQUIT", "Uncaught ", "Still running:", "FATAL ERROR:"]
        .iter()
        .filter_map(|m| clean.find(m))
        .min()
        .map_or(0, |at| clean[..at].rfind('\n').map_or(0, |n| n + 1));
    clean[at..].chars().take(OUTPUT).collect::<String>().trim().to_string()
}

impl Candidate {
    /// Keep the input in the folder of the run. The name is its digest, so each is kept once.
    pub fn new(folder: &Path, bytes: &[u8], origin: &str, ran: &Ran, output: &str) -> Result<Self, String> {
        let input = format!("inputs/{}", &store::hex(&Sha256::digest(bytes))[..16]);
        let path = folder.join(&input);
        store::make(&folder.join("inputs"))?;
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Candidate {
            input,
            name: String::new(),
            bytes: bytes.len() as u64,
            origin: visible(origin),
            ran: ran.clone(),
            output: output.into(),
            records: None,
            lost: Vec::new(),
            accepted: None,
        })
    }

    pub fn named(mut self, name: &str) -> Self {
        self.name = name.into();
        self
    }

    /// The reader succeeded and left these records out.
    pub fn lose(&mut self, lost: Vec<String>, records: Option<Vec<String>>, said: &str) {
        self.ran.kind = Some(Kind::LostResult.name().into());
        self.ran.signature = format!("lost_result|{}", self.origin);
        self.ran.summary = lost_summary(&lost, records.as_deref().unwrap_or_default(), said);
        (self.lost, self.records) = (lost, records);
    }

    pub fn again(found: &Found, folder: &Path) -> Self {
        let _ = folder;
        Candidate {
            input: found.input.clone(),
            name: found.name.clone(),
            bytes: found.bytes,
            origin: found.origin.clone(),
            ran: Ran {
                kind: Some(found.kind.clone()).filter(|k| !k.is_empty()),
                signature: found.signature.clone(),
                summary: found.summary.clone(),
                ..Ran::default()
            },
            output: found.output.clone(),
            records: None,
            lost: found.lost.clone(),
            accepted: found.accepted,
        }
    }

    pub fn unjudged(&self) -> Found {
        Found {
            id: id(&self.input, &self.ran.signature),
            verdict: Verdict::Candidate,
            kind: self.ran.kind.clone().unwrap_or_default(),
            summary: visible(&self.ran.summary),
            cwe: String::new(),
            signature: self.ran.signature.clone(),
            stack: Vec::new(),
            origin: self.origin.clone(),
            input: self.input.clone(),
            name: self.name.clone(),
            bytes: self.bytes,
            minimized: None,
            minimized_bytes: None,
            repeated: (0, 0),
            milliseconds: self.ran.milliseconds,
            memory_kb: self.ran.kilobytes,
            output: start_of(&self.output),
            lost: self.lost.clone(),
            accepted: self.accepted,
            review: None,
        }
    }
}

/// What was lost, and what came back in its place. `expected` is all that had to come back, where it is known.
fn lost_summary(lost: &[String], expected: &[String], said: &str) -> String {
    // Some expected records are written as the whole line that the harness prints.
    let bare = |l: &str| l.strip_prefix("record ").unwrap_or(l).trim().to_string();
    let short = |l: &str| visible(l).chars().take(120).collect::<String>();
    let first = lost.first().map_or(String::new(), |l| bare(l));
    let other = (!expected.is_empty()).then(|| changed(&first, expected, said)).flatten();
    match (lost.len(), other) {
        (1, Some(other)) => format!("the reader reports success and gives back the record {} as {}", short(&first), short(&other)),
        (1, None) => format!("the reader reports success and leaves out the record {}", short(&first)),
        (n, _) => format!("the reader reports success and leaves out {n} records, such as {}", short(&first)),
    }
}

/// The printed record that nobody expects and that has most words of a lost one.
fn changed(lost: &str, expected: &[String], said: &str) -> Option<String> {
    let words: Vec<&str> = lost.split_whitespace().collect();
    let shared = |line: &str| line.split_whitespace().zip(&words).filter(|(a, b)| a == *b && *a != "-").count();
    let same = |line: &str| expected.iter().any(|e| e == line || e.strip_prefix("record ") == Some(line));
    said.lines()
        .filter_map(|l| l.strip_prefix("record ").map(str::trim))
        .filter(|l| !same(l) && shared(l) * 2 >= words.len())
        .max_by_key(|l| shared(l))
        .map(str::to_string)
}

fn id(target: &str, signature: &str) -> String {
    format!("fuzz-{}", &store::hex(&Sha256::digest(format!("{target}\0{signature}")))[..8])
}

/// The stack with the files as the project names them. Frames of the toolchain and the harness go.
pub fn stack(bench: &Bench, output: &str, ran: &Ran) -> Vec<Place> {
    let signal = ran.exit.strip_prefix("signal ").and_then(|s| s.parse().ok());
    let ended = failure::Ended { exit: ran.exit.parse().ok(), signal };
    let asked = output.find("SIGQUIT: quit").map(|at| format!("panic: stopped\n{}", &output[at..]));
    let mut frames = if ran.kind.as_deref() == Some("hang") { failure::asked(output) } else { Vec::new() };
    if frames.is_empty() {
        frames = failure::read(asked.as_deref().unwrap_or(output), ended).map(|f| f.frames).unwrap_or_default();
    }
    let not_own = templates::not_own(&bench.target.spec);
    let own = frames.into_iter().filter(|f| !f.file.is_empty() && !not_own.iter().any(|n| f.file.starts_with(n.as_str())));
    let mut out: Vec<Place> = own
        .map(|f| {
            let (file, package) = name_of(&f.file);
            Place { function: visible(&f.function), file: visible(&file), line: f.line, package }
        })
        .collect();
    out.dedup();
    out.truncate(20);
    out
}

/// A path in the container as the project names it, and the package when it is of one.
fn name_of(file: &str) -> (String, Option<String>) {
    // A package of Node can have others below it, and pnpm and Deno keep the version beside it.
    if let Some((before, inside)) = file.strip_prefix("/work/src/").and_then(|f| f.rsplit_once("node_modules/")) {
        let scoped = usize::from(inside.starts_with('@'));
        let end = inside.match_indices('/').nth(scoped).map_or(inside.len(), |(at, _)| at);
        let (name, path) = inside.split_at(end);
        let store = before.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
        let version = store.strip_prefix(&name.replace('/', "+")).and_then(|v| v.split(['_', '(']).next()).filter(|v| v.starts_with('@'));
        return (path.trim_start_matches('/').into(), Some(visible(&format!("{name}{}", version.unwrap_or_default()))));
    }
    if let Some((_, inside)) = file.strip_prefix("/work/src/").and_then(|f| f.rsplit_once("vendor/")).filter(|_| file.ends_with(".php")) {
        let end = inside.match_indices('/').nth(1).map_or(inside.len(), |(at, _)| at);
        let (name, path) = inside.split_at(end);
        return (path.trim_start_matches('/').into(), Some(visible(name)));
    }
    if let Some(own) = file.strip_prefix("/work/src/") {
        return (own.into(), None);
    }
    if let Some(inside) = file.strip_prefix("/work/packages/site/").filter(|f| f.contains('/')) {
        let (package, path) = inside.split_once('/').unwrap_or((inside, ""));
        return (path.into(), Some(visible(package)));
    }
    for packages in ["/work/packages/gems/", "/work/cache/mod/", "/work/crates/"] {
        let Some(inside) = file.strip_prefix(packages) else { continue };
        // A module of Go has its version after the last `@`, and a crate after the last `-`.
        let end = match inside.find('@') {
            Some(at) => inside[at..].find('/').map_or(inside.len(), |n| at + n),
            None => inside.find('/').unwrap_or(inside.len()),
        };
        let (package, path) = inside.split_at(end);
        return (path.trim_start_matches('/').into(), Some(visible(package)));
    }
    (file.into(), None)
}

/// Try each candidate again and say what is known about it.
pub fn judge(
    bench: &Bench,
    run: &Run,
    folder: &Path,
    candidates: Vec<Candidate>,
    cancel: &AtomicBool,
) -> Result<Vec<Found>, String> {
    // A few inputs of each failure are enough, the smallest first.
    let mut groups: BTreeMap<String, Vec<Candidate>> = BTreeMap::new();
    for candidate in candidates {
        let key = if candidate.ran.signature.is_empty() { candidate.input.clone() } else { candidate.ran.signature.clone() };
        groups.entry(key).or_default().push(candidate);
    }
    let mut chosen: Vec<Candidate> = Vec::new();
    // Two inputs are over their time at one place for two reasons when one of them is only slow.
    let mut others: BTreeMap<String, Vec<Candidate>> = BTreeMap::new();
    for (signature, group) in &mut groups {
        group.sort_by_key(|c| (c.bytes, c.input.clone()));
        group.dedup_by(|a, b| a.input == b.input);
        let most = if group[0].ran.kind.as_deref() == Some("hang") { 1 } else { INPUTS };
        let rest = group.split_off(most.min(group.len()));
        if most == 1 {
            others.insert(signature.clone(), rest.into_iter().take(INPUTS - 1).collect());
        }
        chosen.append(group);
    }
    if chosen.is_empty() {
        return Ok(Vec::new());
    }
    let (slow, quick): (Vec<Candidate>, Vec<Candidate>) =
        chosen.into_iter().partition(|c| c.ran.kind.as_deref() == Some("hang"));
    let mut tried = repeat(bench, run, folder, &quick, bench.limits.input_ms, "judge", cancel)?;
    // What took too long here gets the time that a hang is judged by.
    let mut late: Vec<Candidate> = Vec::new();
    // Where a hang is judged anyway, one more input for it says nothing new.
    let mut places: BTreeMap<String, usize> = slow.iter().filter(|c| !c.ran.signature.ends_with('|')).map(|c| (c.ran.signature.clone(), INPUTS)).collect();
    tried.retain(|(candidate, runs)| {
        let Some((ran, output)) = runs.iter().find(|(r, _)| r.kind.as_deref() == Some("hang")) else { return true };
        let seen = places.entry(ran.signature.clone()).or_default();
        *seen += 1;
        if *seen <= INPUTS {
            // A fuzzer that only says that it failed gives no kind and no place.
            late.push(Candidate { ran: ran.clone(), output: output.clone(), ..candidate.clone() });
        }
        false
    });
    // Most of their time is waiting, so a few are tried at once, each in a container of its own.
    let mut long = [slow, late].concat();
    while !long.is_empty() {
        let mut next = Vec::new();
        for some in long.chunks(AT_ONCE) {
            let one = |(n, candidate)| move || repeat(bench, run, folder, std::slice::from_ref(candidate), HANG_MS, &format!("judge-{n}"), cancel);
            let all: Vec<Result<Runs, String>> = std::thread::scope(|scope| {
                let started: Vec<_> = some.iter().enumerate().map(|c| scope.spawn(crate::shared::run::scoped(one(c)))).collect();
                started.into_iter().map(|s| s.join().unwrap_or_else(|_| Err("an input could not be judged".into()))).collect()
            });
            for runs in all {
                let runs = runs?;
                for (candidate, ran) in &runs {
                    let hangs = ran.iter().any(|(r, _)| r.kind.as_deref() == Some("hang"));
                    if let Some(other) = others.get_mut(&candidate.ran.signature).filter(|o| !hangs && !o.is_empty()) {
                        next.push(other.remove(0));
                    }
                }
                tried.extend(runs);
            }
        }
        long = next;
    }

    let mut out: BTreeMap<String, Found> = BTreeMap::new();
    for (candidate, runs) in tried {
        let found = verdict(bench, &candidate, &runs);
        match out.get(&found.signature) {
            Some(known) if (known.verdict, known.bytes) <= (found.verdict, found.bytes) => {}
            _ => drop(out.insert(found.signature.clone(), found)),
        }
    }
    let mut all: Vec<Found> = out.into_values().collect();
    // A failure that was confirmed with one input needs no second entry for an input that was not.
    let places: BTreeSet<String> = all.iter().filter(|f| f.verdict == Verdict::Confirmed).map(|f| f.signature.clone()).collect();
    all.retain(|f| f.verdict == Verdict::Confirmed || !places.contains(&f.signature));
    let mut smaller: Vec<&mut Found> = all.iter_mut().filter(|f| f.verdict == Verdict::Confirmed && f.lost.is_empty()).collect();
    // Each try of a hang takes as long as the program may run.
    smaller.sort_by_key(|f| f.kind == "hang");
    let began = Instant::now();
    for found in smaller.into_iter().take(MINIMIZED) {
        if began.elapsed() > MINIMIZE_ALL || cancel.load(Ordering::Relaxed) {
            break;
        }
        // The input as it is will do where this does not work.
        let _ = minimize(bench, run.usual_kb, folder, found, MINIMIZE_SECONDS, cancel);
    }
    Ok(all)
}

/// A loop without an end that also takes memory can fill it in the longer time that a hang gets. It is
/// still the loop that is wrong, and as a memory failure it would be taken for another one. A program that
/// only takes memory is over its time too on a busy machine, and then nothing says where it was.
fn as_loop(ran: &Ran, before: &Ran, input_ms: u64) -> Option<Ran> {
    let loops = before.kind.as_deref() == Some("hang") && ran.kind.as_deref() == Some("memory") && ran.milliseconds >= input_ms;
    let placed = !before.signature.ends_with('|');
    (loops && placed).then(|| Ran {
        kind: before.kind.clone(),
        signature: before.signature.clone(),
        summary: format!("still running after {input_ms} ms, and {} after {} ms", ran.summary, ran.milliseconds),
        ..ran.clone()
    })
}

type Runs = Vec<(Candidate, Vec<(Ran, String)>)>;

fn repeat(
    bench: &Bench,
    run: &Run,
    folder: &Path,
    candidates: &[Candidate],
    input_ms: u64,
    out: &str,
    cancel: &AtomicBool,
) -> Result<Runs, String> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let out = bench.out(out)?;
    let mut files = Vec::new();
    for (number, candidate) in candidates.iter().enumerate() {
        std::fs::create_dir_all(out.join("in")).map_err(|e| e.to_string())?;
        std::fs::copy(folder.join(&candidate.input), out.join(format!("in/{number}"))).map_err(|e| e.to_string())?;
        files.push((format!("/out/in/{number}"), candidate.name.clone()));
    }
    let mut runs: BTreeMap<u64, Vec<(Ran, String)>> = BTreeMap::new();
    bench.each(&files, TIMES, input_ms, run.usual_kb, &out, cancel, &mut |ran| {
        let text = |ending: &str| {
            let bytes = store::read_back(&out.join(format!("{}.{ending}", ran.kept)), 16 << 20).unwrap_or_default();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let mut ran = ran.clone();
        if let Some(candidate) = candidates.get(ran.number as usize)
            && ran.kind.is_none()
            && !candidate.lost.is_empty()
        {
            // A run that goes on after a pause knows what was lost, and not all that was to be there.
            let expected = candidate.records.as_ref().unwrap_or(&candidate.lost);
            let said = text("stdout");
            let missing = lost(Some(expected), &said);
            if !missing.is_empty() {
                ran.kind = Some(Kind::LostResult.name().into());
                (ran.signature, ran.summary) = (candidate.ran.signature.clone(), lost_summary(&missing, expected, &said));
            }
        }
        let mut output = text("output");
        if let Some(candidate) = candidates.get(ran.number as usize)
            && let Some(still) = as_loop(&ran, &candidate.ran, bench.limits.input_ms)
        {
            // Where it was is in what it said the first time.
            (ran, output) = (still, candidate.output.clone());
        }
        runs.entry(ran.number).or_default().push((ran, output));
    })?;
    Ok(candidates.iter().enumerate().map(|(n, c)| (c.clone(), runs.remove(&(n as u64)).unwrap_or_default())).collect())
}

/// Whether a reader unpacks what it gets, by the name of its input or its own.
fn unpacks(input: &str, function: &str) -> bool {
    const ENDINGS: [&str; 22] = [
        "zip", "jar", "war", "ear", "aar", "apk", "whl", "egg", "nupkg", "vsix", "gz", "tgz", "bz2", "xz", "zst", "br", "tar", "7z", "rpm", "deb", "cab", "gem",
    ];
    let ending = input.rsplit_once('.').map(|(_, e)| e.to_lowercase());
    let function = function.to_lowercase();
    ending.is_some_and(|e| ENDINGS.contains(&e.as_str())) || ["unzip", "extract", "inflate", "decompress", "unpack", "gunzip", "untar"].iter().any(|w| function.contains(w))
}

fn verdict(bench: &Bench, candidate: &Candidate, runs: &[(Ran, String)]) -> Found {
    let failed: Vec<&(Ran, String)> = runs.iter().filter(|(r, _)| r.kind.is_some()).collect();
    // The one that says most about where it was.
    let telling = failed.iter().max_by_key(|(r, _)| (r.signature.len(), std::cmp::Reverse(r.milliseconds)));
    // On a slow machine the time can be up before the memory is full.
    let filling = |r: &Ran| r.kind.as_deref() == Some("hang") && r.kilobytes > FILLING_KB;
    let telling = telling.filter(|(t, _)| !filling(t)).or_else(|| failed.iter().find(|(r, _)| r.kind.as_deref() == Some("memory"))).or(telling);
    let same = telling.map_or(0, |(t, _)| {
        let memory = t.kind.as_deref() == Some("memory");
        failed.iter().filter(|(r, _)| failure::same(&r.signature, &t.signature) || memory && filling(r)).count()
    });
    let verdict = match same {
        _ if runs.is_empty() => Verdict::Candidate,
        n if n == TIMES as usize => Verdict::Confirmed,
        0 => Verdict::NotRepeated,
        _ => Verdict::Flaky,
    };
    let (ran, output) = telling.map_or((&candidate.ran, &candidate.output), |(r, o)| (r, o));
    let mut found = candidate.unjudged();
    found.verdict = verdict;
    found.repeated = (same as u32, runs.len() as u32);
    found.kind = ran.kind.clone().unwrap_or_else(|| "crash".into());
    found.summary = visible(&ran.summary);
    if found.summary.is_empty() {
        found.summary = "it failed in the fuzzer, and in none of the new processes".into();
    }
    if verdict == Verdict::NotRepeated && found.kind == "hang" {
        let slowest = runs.iter().map(|(r, _)| r.milliseconds).max().unwrap_or(0);
        found.summary = format!("slow, and not a hang: it ended after {slowest} ms");
    }
    if verdict == Verdict::Confirmed && filling(ran) {
        found.summary.push_str(&format!(", and holds {} MB by then", ran.kilobytes / 1024));
    }
    if !ran.signature.is_empty() {
        found.signature = ran.signature.clone();
    }
    found.id = id(&bench.target.spec.name, &found.signature);
    let kind = Kind::parse(&found.kind).unwrap_or(Kind::Crash);
    found.cwe = failure::Failure { kind, summary: found.summary.clone(), frames: Vec::new() }.cwe().into();
    if kind == Kind::Writes && unpacks(&found.name, &bench.target.spec.function) {
        found.cwe = "CWE-409".into();
    }
    found.stack = stack(bench, output, ran);
    found.output = start_of(output);
    (found.milliseconds, found.memory_kb) = (ran.milliseconds, ran.kilobytes);
    found
}

/// Look for a smaller input with the same failure, and keep it beside the first.
pub fn minimize(
    bench: &Bench,
    usual_kb: u64,
    folder: &Path,
    found: &mut Found,
    seconds: u64,
    cancel: &AtomicBool,
) -> Result<bool, String> {
    if bench.target.spec.input == "other" {
        return Err("the input holds several values, which only the fuzzer of the test makes smaller".into());
    }
    let out = bench.out("minimize")?;
    std::fs::copy(folder.join(&found.input), out.join("input")).map_err(|e| e.to_string())?;
    let mut plan = bench.plan("minimize");
    plan.set("file", "/out/input");
    if !found.name.is_empty() {
        plan.set("file_name", &found.name);
    }
    plan.set("signature", &found.signature).set("seconds", seconds).set("usual_kb", usual_kb);
    bench.bases(&mut plan);
    let mut same = false;
    bench.step(&plan, &out, Duration::from_secs(seconds + 60), cancel, &mut |said| {
        if let Said::Found(ran) = said {
            same = failure::same(&ran.signature, &found.signature);
        }
    })?;
    if !same {
        return Ok(false);
    }
    let bytes = store::read_back(&out.join("minimized"), 16 << 20)?;
    if found.kind == "hang" {
        // It was made smaller with a short time for each try, so it is judged once by the long one.
        let mut still = false;
        let again = bench.out("judge")?;
        std::fs::write(again.join("input"), &bytes).map_err(|e| e.to_string())?;
        bench.each(&[("/out/input".into(), found.name.clone())], 1, HANG_MS, usual_kb, &again, cancel, &mut |ran| {
            let before = Ran { kind: Some("hang".into()), ..Ran::default() };
            still = ran.kind.as_deref() == Some("hang") || as_loop(ran, &before, bench.limits.input_ms).is_some();
        })?;
        if !still {
            return Ok(false);
        }
    }
    let name = format!("{}-small", found.input);
    std::fs::write(folder.join(&name), &bytes).map_err(|e| e.to_string())?;
    found.minimized = Some(name);
    found.minimized_bytes = Some(bytes.len() as u64);
    Ok(true)
}

/// Run one input in new processes and say how it ended.
pub fn repeat_one(
    bench: &Bench,
    usual_kb: u64,
    (name, bytes): (&str, &[u8]),
    hang: bool,
    lost_before: &[String],
    times: u32,
    cancel: &AtomicBool,
) -> Result<Vec<(Ran, Vec<Place>, String)>, String> {
    let out = bench.out("repeat")?;
    std::fs::write(out.join("input"), bytes).map_err(|e| e.to_string())?;
    let mut all = Vec::new();
    let input_ms = if hang { HANG_MS } else { bench.limits.input_ms };
    let step = bench.each(&[("/out/input".into(), name.into())], times, input_ms, usual_kb, &out, cancel, &mut |ran| {
        let text = |ending: &str| {
            let bytes = store::read_back(&out.join(format!("{}.{ending}", ran.kept)), 16 << 20).unwrap_or_default();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let output = text("output");
        let mut ran = ran.clone();
        if ran.kind.is_none() && !lost_before.is_empty() {
            let missing = lost(Some(&lost_before.to_vec()), &text("stdout"));
            if !missing.is_empty() {
                (ran.kind, ran.summary) = (Some(Kind::LostResult.name().into()), lost_summary(&missing, &[], ""));
            }
        }
        all.push((ran.clone(), stack(bench, &output, &ran), start_of(&output)));
    })?;
    if all.is_empty() {
        return Err(format!("the input was not run: {}", step.error.unwrap_or(step.output)));
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_record_is_named_once_with_what_came_back() {
        for record in ["demo 1.0 MIT", "record demo 1.0 MIT"] {
            let (lost, expected) = ([record.to_string()], [record.to_string(), "other 1.0 MIT".into()]);
            let said = |said| lost_summary(&lost, &expected, said);
            assert!(said("record other 1.0 MIT\nok").ends_with("leaves out the record demo 1.0 MIT"));
            assert!(said("record other 1.0 MIT\nrecord demo 1.0 -\nok").ends_with("gives back the record demo 1.0 MIT as demo 1.0 -"));
            assert!(said("record noise\nok").ends_with("leaves out the record demo 1.0 MIT"));
        }
    }

    #[test]
    fn a_loop_that_fills_the_memory_is_still_a_loop() {
        let ran = |kind: &str, signature: &str, milliseconds: u64| Ran {
            kind: Some(kind.into()),
            signature: signature.into(),
            summary: "held 1500 MB for an input of 62 bytes".into(),
            milliseconds,
            ..Ran::default()
        };
        let hang = ran("hang", "hang||read_pages", 2000);
        let still = as_loop(&ran("memory", "memory|held|", 6291), &hang, 2000).unwrap();
        assert_eq!((still.kind.as_deref(), still.signature.as_str()), (Some("hang"), "hang||read_pages"));
        assert!(still.summary.starts_with("still running after 2000 ms, and held 1500 MB"), "{}", still.summary);
        // It took the memory at once, or never ran for long.
        assert!(as_loop(&ran("memory", "m", 300), &hang, 2000).is_none());
        assert!(as_loop(&ran("memory", "m", 3877), &ran("hang", "hang||", 2000), 2000).is_none());
        assert!(as_loop(&ran("memory", "m", 6291), &ran("memory", "m", 200), 2000).is_none());
        assert!(as_loop(&ran("panic", "p", 6291), &hang, 2000).is_none());
    }
}
