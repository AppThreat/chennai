//! Proofs that a check can be passed or that an access rule is missing, made by running the
//! project's own code in the container of the reproducer.
//!
//! A model writes the test, names the check and chooses the inputs. The verdict comes only from
//! chennai's comparison of the runs: which of them printed the marker chosen for that run, and
//! which were expected to. A run that did not end by itself is an error and never counts as an
//! input that was stopped.
//!
//! The runs cannot show that the marker came out of the claimed weakness: a test can be written to
//! notice which case it is in, and what stands in place of a check is the test writer's. The test's
//! files are kept for a reader to judge.

use super::container::{run_sandbox, valid_image, RunOutput, Runtime};
use super::finding::Finding;
use super::record::{ProofRun, Reproduction, ReproductionMethod, ReproductionState};
use super::reproduce::{mount_safe, Bench, Options, Prepared};
use super::review::check_citation;
use super::AgentCtx;
use crate::shared::programs::RealPath;
use crate::shared::run;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_CHECK_LINES: u64 = 40;
const MAX_WITHOUT_BYTES: usize = 4 * 1024;
const MAX_REASON_BYTES: usize = 16 * 1024;
/// Each run has 512 MB and one processor.
const PARALLEL: usize = 2;

/// One run of a proof and what it has to show.
struct Case {
    name: &'static str,
    expects_marker: bool,
    /// Whether the test has to say that it came to its end. It stands for a refusal then, and not
    /// for a test that broke off. With the sink emptied a test often cannot get that far.
    has_to_end: bool,
    /// Why the claim is not reproduced when the run shows the opposite.
    failed: String,
    overlay: Option<(PathBuf, String)>,
    input: Option<PathBuf>,
    /// The value of `$CHENNAI_CASE`.
    role: Option<&'static str>,
}

impl Case {
    fn new(name: &'static str, expects_marker: bool, failed: impl Into<String>) -> Case {
        Case { name, expects_marker, has_to_end: !expects_marker, failed: failed.into(), overlay: None, input: None, role: None }
    }
}

/// How one run ended.
#[derive(Debug, Clone, Copy)]
struct Ended {
    exit: Option<i32>,
    timed_out: bool,
    cancelled: bool,
    printed_marker: bool,
    printed_done: bool,
}

impl From<&RunOutput> for Ended {
    fn from(out: &RunOutput) -> Self {
        Ended {
            exit: out.exit,
            timed_out: out.timed_out,
            cancelled: out.cancelled,
            printed_marker: out.printed_marker,
            printed_done: out.printed_done,
        }
    }
}

/// What one run says about its expectation.
#[derive(Debug, PartialEq, Eq)]
enum Judged {
    Held,
    Failed,
    /// The run says nothing, for this reason.
    Broken(String),
}

fn judge(case: &Case, ended: Ended, seconds: u64) -> Judged {
    let expects_marker = case.expects_marker;
    if ended.cancelled {
        return Judged::Broken("the run was cancelled".into());
    }
    // A marker that was printed counts however the run ended after it.
    if ended.printed_marker {
        return if expects_marker { Judged::Held } else { Judged::Failed };
    }
    match ended.exit {
        _ if ended.timed_out => Judged::Broken(format!("the test ran longer than {seconds} seconds")),
        None => Judged::Broken("the test was killed".into()),
        // Not started (125 to 127), or ended by a signal.
        Some(code @ 125..) => Judged::Broken(format!("the test did not end by itself (exit {code})")),
        Some(_) if expects_marker => Judged::Failed,
        Some(code) if case.has_to_end && !ended.printed_done => Judged::Broken(format!(
            "the test ended with exit {code} and did not print $CHENNAI_DONE as its last thing, so it may have \
             broken off before the project's code answered"
        )),
        Some(_) => Judged::Held,
    }
}

/// The state that the runs give, why, and the run that shows it. A run that showed the opposite of
/// what was expected settles the claim, whatever happened to the others.
fn verdict(runs: &[(&Case, Ended)], seconds: u64) -> (ReproductionState, Option<String>, Option<usize>) {
    let judged: Vec<Judged> =
        runs.iter().map(|(case, ended)| judge(case, *ended, seconds)).collect();
    if let Some(at) = judged.iter().position(|j| *j == Judged::Failed) {
        return (ReproductionState::NotReproduced, Some(runs[at].0.failed.clone()), Some(at));
    }
    let broken = judged.iter().enumerate().find_map(|(at, j)| match j {
        Judged::Broken(why) => Some((at, why)),
        _ => None,
    });
    match broken {
        Some((at, why)) => (
            ReproductionState::Error,
            Some(format!("in the run \"{}\", {why}, which says nothing about the finding", runs[at].0.name)),
            Some(at),
        ),
        None => (ReproductionState::Reproduced, None, None),
    }
}

/// A text argument of at most `limit` bytes.
fn text<'a>(input: &'a Value, key: &str, limit: usize) -> Result<&'a str, String> {
    let value = input.get(key).and_then(Value::as_str).ok_or_else(|| format!("'{key}' is required"))?;
    if value.len() > limit {
        return Err(format!("'{key}' may have {} KiB", limit / 1024));
    }
    Ok(value)
}

/// The check of a `run_bypass` call, and the copy of its file without it.
struct Replaced {
    /// Relative to the source root.
    file: String,
    copy: Vec<u8>,
    /// The permissions of the file.
    #[cfg(unix)]
    mode: u32,
}

/// Check that the named lines are what the call says, and make the file without them.
fn replaced(source: &Path, check: &Value) -> Result<Replaced, String> {
    if !check.is_object() {
        return Err("'check' is required".into());
    }
    let file = text(check, "file", 1024)?;
    let code = text(check, "code", MAX_WITHOUT_BYTES * 2)?;
    let without = text(check, "without", MAX_WITHOUT_BYTES)?;
    let line = check.get("line").and_then(Value::as_u64).ok_or("'check.line' is required")?;
    let end = match check.get("end_line") {
        None | Some(Value::Null) => line,
        Some(end) => end.as_u64().ok_or("'check.end_line' is not a line number")?,
    };
    if line == 0 || end < line || end - line >= MAX_CHECK_LINES {
        return Err(format!("the check is from 'line' to 'end_line', at most {MAX_CHECK_LINES} lines"));
    }
    let root = source.to_str().ok_or("the source root has a name that is not text")?;
    let place = check_citation(Some(root), file, end).map_err(|e| format!("check.file: {e}"))?;
    let path = source.join(&place.file);
    let bytes = std::fs::read(&path).map_err(|_| "check.file: the file cannot be read")?;
    let lines: Vec<&[u8]> = bytes.split_inclusive(|b| *b == b'\n').collect();
    let (from, to) = (line as usize - 1, end as usize);
    let named = lines.get(from..to).ok_or("the check is past the end of the file")?;

    let trimmed = |s: &str| s.trim().to_string();
    let in_file: Vec<String> = named.iter().map(|l| trimmed(&String::from_utf8_lossy(l))).collect();
    let claimed: Vec<String> = code.trim().lines().map(trimmed).collect();
    if in_file.join("\n").trim() != claimed.join("\n") {
        let differs = in_file.iter().zip(&claimed).position(|(a, b)| a != b);
        let at = match differs {
            Some(at) => format!("they differ from line {}", from + at + 1),
            None => format!("'code' has {} line(s) and 'line' to 'end_line' has {}", claimed.len(), in_file.len()),
        };
        return Err(format!(
            "'check.code' is not what {} has at lines {line} to {end}: {at}. Read them and give them as they are",
            place.file
        ));
    }

    let mut copy = lines[..from].concat();
    copy.extend_from_slice(without.as_bytes());
    let ended = named.last().is_some_and(|l| l.ends_with(b"\n"));
    if ended && !without.is_empty() && !without.ends_with('\n') {
        copy.push(b'\n');
    }
    copy.extend(lines[to..].concat());
    if copy == bytes {
        return Err("'check.without' leaves the file as it is".into());
    }
    #[cfg(unix)]
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &path.metadata().map_err(|_| "check.file: the file cannot be read")?.permissions(),
    );
    Ok(Replaced {
        file: place.file,
        copy,
        #[cfg(unix)]
        mode,
    })
}

impl Bench<'_> {
    /// Make the runs, two at a time, until one of them does not show what it has to.
    fn prove(
        &self,
        method: ReproductionMethod,
        prepared: &Prepared,
        cases: &[Case],
        shown: &str,
        reproduced: String,
        cancel: &AtomicBool,
    ) -> Result<Reproduction, String> {
        let seconds = self.timeout.as_secs();
        let mut outputs: Vec<RunOutput> = Vec::new();
        for pair in cases.chunks(PARALLEL) {
            let sandboxes = pair
                .iter()
                .map(|case| {
                    let mut sandbox = self.sandbox(prepared)?;
                    sandbox.overlay = case.overlay.clone();
                    sandbox.input = case.input.clone();
                    sandbox.case = case.role;
                    Ok(sandbox)
                })
                .collect::<Result<Vec<_>, String>>()?;
            let runtime = self.runtime;
            let ended: Vec<Result<RunOutput, String>> = std::thread::scope(|scope| {
                let started: Vec<_> = sandboxes
                    .iter()
                    .map(|sandbox| scope.spawn(run::scoped(move || run_sandbox(runtime, sandbox, cancel))))
                    .collect();
                started
                    .into_iter()
                    .map(|t| t.join().unwrap_or_else(|_| Err("the run could not be watched".into())))
                    .collect()
            });
            for out in ended {
                outputs.push(out?);
            }
            let settled = cases
                .iter()
                .zip(&outputs)
                .any(|(case, out)| judge(case, out.into(), seconds) != Judged::Held);
            if settled {
                break;
            }
        }

        let ran: Vec<(&Case, Ended)> = cases.iter().zip(&outputs).map(|(c, o)| (c, o.into())).collect();
        let (state, why, at) = verdict(&ran, seconds);
        let runs = ran
            .iter()
            .map(|(case, ended)| ProofRun {
                case: case.name.into(),
                expected_marker: case.expects_marker,
                printed_marker: ended.printed_marker,
                exit: ended.exit,
            })
            .collect();
        // The run that decided, or else the one that shows the effect.
        let at = at.or_else(|| cases.iter().position(|c| c.name == shown)).unwrap_or(0);
        let output = outputs
            .get(at)
            .map(|out| format!("--- run: {} ---\n{}", cases[at].name, out.output))
            .unwrap_or_default();
        Ok(prepared.result(method, state, why.unwrap_or(reproduced), runs, &output))
    }

    /// Run one `run_bypass` call.
    pub(super) fn bypass(&self, input: &Value, cancel: &AtomicBool) -> Result<Reproduction, String> {
        let plain = text(input, "plain", MAX_INPUT_BYTES)?;
        let bypass = text(input, "bypass", MAX_INPUT_BYTES)?;
        if plain == bypass {
            return Err("'plain' and 'bypass' must differ".into());
        }
        let check = replaced(self.source, &input["check"])?;
        let reasons = input.get("reasons").cloned().unwrap_or_else(|| json!([]));
        if !reasons.is_array() || reasons.to_string().len() > MAX_REASON_BYTES {
            return Err(format!("'reasons' is a list of at most {} KiB", MAX_REASON_BYTES / 1024));
        }
        if !mount_safe(Path::new(&check.file)) {
            return Err("a path holds a comma or quote, which a container mount cannot express".into());
        }

        let mut prepared = self.prepare(input)?;
        let record = json!({
            "check": input["check"],
            "plain": plain,
            "bypass": bypass,
            "reasons": reasons,
        });
        prepared.keep("check.json", format!("{record:#}").as_bytes())?;
        let name = Path::new(&check.file).file_name().unwrap_or_default().to_string_lossy();
        let copy = prepared.keep(&format!("replaced-{name}"), &check.copy)?;
        // A script that the test starts stays one that can be started.
        #[cfg(unix)]
        std::fs::set_permissions(
            &copy,
            std::os::unix::fs::PermissionsExt::from_mode(check.mode & 0o777 | 0o644),
        )
        .map_err(|e| format!("cannot write the copy: {e}"))?;
        let plain = prepared.keep("input-plain", plain.as_bytes())?;
        let bypass = prepared.keep("input-bypass", bypass.as_bytes())?;

        let cases = bypass_cases(
            &self.sink,
            (copy, check.file),
            (prepared.empty.clone(), self.sink.clone()),
            plain,
            bypass,
        );
        let reproduced = format!(
            "the check stopped the plain input, which got through with the check replaced; the bypass \
             input got through the code as it is, and did not with {} emptied. This is shown for these \
             two inputs. A test can be written to notice which case it is in, and what replaced the \
             check is the test writer's: read the test's files and check.json",
            self.sink
        );
        self.prove(ReproductionMethod::Bypass, &prepared, &cases, "bypass", reproduced, cancel)
    }

    /// Run one `run_access` call.
    pub(super) fn access(&self, input: &Value, cancel: &AtomicBool) -> Result<Reproduction, String> {
        let kind = text(input, "kind", 16)?;
        let logic = match kind {
            "owner" | "role" | "anonymous" => false,
            "logic" => true,
            _ => return Err("'kind' is owner, role, anonymous or logic".into()),
        };
        let reference = match input.get("reference") {
            None | Some(Value::Null) => None,
            Some(_) if logic => return Err("a proof of kind logic takes no 'reference'".into()),
            Some(place) => {
                let file = text(place, "file", 1024)?;
                let line = place.get("line").and_then(Value::as_u64).ok_or("'reference.line' is required")?;
                let root = self.source.to_str().ok_or("the source root has a name that is not text")?;
                let place = check_citation(Some(root), file, line).map_err(|e| format!("reference: {e}"))?;
                Some(format!("{}:{line}", place.file))
            }
        };
        let route = self.route_of(input, reference.as_deref().and_then(|r| r.rsplit_once(':')).map(|(file, _)| file))?;
        let mut prepared = self.prepare(input)?;
        if let Some(route) = &route {
            prepared.keep("route.json", format!("{route:#}").as_bytes())?;
        }
        let cases = access_cases(&self.sink, logic, reference.as_deref(), (prepared.empty.clone(), self.sink.clone()));
        let mut reproduced = access_reason(&self.sink, logic, reference.as_deref());
        reproduced.push_str(&before::words_of(route.as_ref()));
        self.prove(ReproductionMethod::Access, &prepared, &cases, "attack", reproduced, cancel)
    }
}

fn bypass_cases(
    sink: &str,
    without_check: (PathBuf, String),
    emptied: (PathBuf, String),
    plain: PathBuf,
    bypass: PathBuf,
) -> [Case; 4] {
    let mut blocked = Case::new("plain", false, "the plain input also got through, so nothing was bypassed");
    blocked.input = Some(plain.clone());
    let mut open = Case::new(
        "plain_without_check",
        true,
        "without the check the plain input does no harm, so this check is not what stops it",
    );
    open.input = Some(plain);
    open.overlay = Some(without_check);
    let mut through = Case::new("bypass", true, "the bypass input did not get through the code as it is");
    through.input = Some(bypass.clone());
    let mut control = Case::new(
        "bypass_sink_emptied",
        false,
        format!(
            "the bypass input also printed the marker with {sink} emptied, so it does not show what \
             that code does"
        ),
    );
    control.has_to_end = false;
    control.input = Some(bypass);
    control.overlay = Some(emptied);
    [blocked, open, through, control]
}

fn access_cases(sink: &str, logic: bool, reference: Option<&str>, emptied: (PathBuf, String)) -> Vec<Case> {
    let case = |name, role, expects, failed: String| {
        let mut case = Case::new(name, expects, failed);
        case.role = Some(role);
        case
    };
    let mut cases = if logic {
        vec![
            case(
                "normal",
                "normal",
                false,
                "the normal use also printed the marker, so it does not show that the attack did anything".into(),
            ),
            case("attack", "attack", true, "the attack did not print the marker".into()),
        ]
    } else {
        vec![
            case(
                "allowed",
                "allowed",
                true,
                "the rightful user did not get the marker, so the test does not show that the route works".into(),
            ),
            case(
                "attack",
                "attack",
                true,
                "the attacker did not get the marker, so the code did not let them in".into(),
            ),
        ]
    };
    if let Some(reference) = reference {
        cases.push(case(
            "reference",
            "reference",
            false,
            format!(
                "the attacker also got the marker through the reference at {reference}, so the test does \
                 not show that a check is missing"
            ),
        ));
    }
    let mut control = case(
        "attack_sink_emptied",
        "attack",
        false,
        format!("the attack also printed the marker with {sink} emptied, so it does not show what that code does"),
    );
    control.has_to_end = false;
    control.overlay = Some(emptied);
    cases.push(control);
    cases
}

fn access_reason(sink: &str, logic: bool, reference: Option<&str>) -> String {
    let limit = "A test can be written to notice which case it is in, so read its files";
    if logic {
        return format!(
            "the normal use printed no marker, the attack printed it, and did not with {sink} emptied. {limit}"
        );
    }
    let compared = match reference {
        Some(place) => format!("The same attacker got no marker through the reference at {place}"),
        None => "No reference was run, so it is not shown that a protected route refuses this attacker".into(),
    };
    format!(
        "the rightful user got the marker, the attacker got it too, and did not with {sink} emptied. \
         {compared}. {limit}"
    )
}

/// Keep the result of a proof on its finding. A later attempt that fails takes nothing away from
/// one that reproduced it.
fn keep(ctx: &AgentCtx, id: &str, reproduction: &Reproduction) {
    let mut findings = ctx.findings.lock().unwrap();
    for finding in findings.findings.iter_mut().filter(|f| f.id == id) {
        let reproduced = |r: &Reproduction| r.state == ReproductionState::Reproduced;
        if !finding.reproduction.as_ref().is_some_and(reproduced) || reproduced(reproduction) {
            finding.reproduction = Some(reproduction.clone());
        }
    }
}

/// The proof tools of the MCP server, for a finding of the session. `image` is
/// the one that the person who started the server named; nothing is pulled.
pub fn for_client(ctx: &AgentCtx, name: &str, input: &Value, image: Option<&str>) -> Result<String, String> {
    let id = input.get("finding_id").and_then(Value::as_str).unwrap_or_default();
    let finding: Option<Finding> = ctx.findings.lock().unwrap().findings.iter().find(|f| f.id == id).cloned();
    let finding = finding.ok_or_else(|| format!("there is no finding {id}; report_finding records one"))?;
    let root = ctx.source_root.as_deref().ok_or("there is no source root to test")?;
    let source = Path::new(root).real_path().map_err(|_| "there is no source root to test")?;
    let reports = ctx.reports_dir.clone().ok_or("there is no reports directory for the test")?;
    let sink = check_citation(Some(root), &finding.sink.file, finding.sink.line.unwrap_or(1).into())
        .map_err(|_| "the sink of the finding is not a file of the source root")?;
    let runtime = Runtime::find(&source)
        .ok_or("neither docker nor podman is available, and nothing runs outside a container")?;
    let images = match image {
        Some(image) if !valid_image(image) || !runtime.has_image(image) => {
            return Err(format!("the image {image}, which --exploit-image names, is not present"));
        }
        Some(image) => vec![image.to_string()],
        None => runtime.official_images(),
    };
    if images.is_empty() {
        return Err("no local image can be used; pull one and name it with --exploit-image".into());
    }
    let bench = Bench {
        runtime: &runtime,
        reports: &reports,
        source: &source,
        sink: sink.file,
        finding_id: finding.id.clone(),
        images: &images,
        timeout: Options::default().timeout,
        engine: ctx.engine.as_deref(),
    };
    let outcome = match name {
        "prove_finding" => bench.attempt(input, &ctx.cancel),
        "prove_bypass" => bench.bypass(input, &ctx.cancel),
        _ => bench.access(input, &ctx.cancel),
    }
    .map_err(|why| format!("not run: {why}. Images that can be used: {}", images.join(", ")))?;
    keep(ctx, &finding.id, &outcome);
    Ok(json!({
        "state": outcome.state,
        "reason": outcome.reason,
        "runs": outcome.runs,
        "image": outcome.image,
        "images": images,
        "files": outcome.files,
        "output": outcome.output,
    })
    .to_string())
}

pub(super) mod before;
#[cfg(test)]
mod tests;
