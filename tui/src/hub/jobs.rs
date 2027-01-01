//! The workflows of a hub: how one is asked for, what command it becomes, the queue, and what a
//! finished one puts into its session.

use super::workflow::{self, Atom, Command, Kind, Record, Status, Workflow};
use super::{Hub, Request, Session, SessionId, State};
use crate::agent::finding::Finding;
use crate::agent::report::Report;
use crate::app::{App, InitPhase};
use crate::config::{Config, ProviderKind};
use crate::driver::Driver;
use crate::shared::programs::RealPath;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::sync::atomic::Ordering;

/// What kind of workflow is asked for. The finding of a patch is the chosen one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    Scan,
    Audit { objective: Option<String>, token_budget: Option<u64> },
    Patch,
    Question(String),
    Bom,
    /// Of a pull request, a commit or a range, or with no words of the changes that are checked out.
    Review(String),
    /// The page of the fuzz runs asks the person before it says that a run is allowed.
    Fuzz { job: crate::fuzz::page::Job, allowed: bool },
}

const USAGE: &str = "use :run scan, :run audit [--budget N] [objective], :run patch, :run ask <question>, :run review [what], \
                     :run fuzz [target --allow-fuzz] or :run bom";

/// What a line of the REPL asks of the workflows: `:run ...`, `:review ...` or `:workflows`. `None`
/// for another line.
pub fn parse_command(line: &str) -> Option<Result<Request, String>> {
    let line = line.trim();
    if line == ":workflows" {
        return Some(Ok(Request::Workflows));
    }
    if let Some(name) = line.strip_prefix(":theme").filter(|rest| rest.is_empty() || rest.starts_with(' ')) {
        let name = name.trim();
        return Some(Ok(Request::Theme((!name.is_empty()).then(|| name.into()))));
    }
    if let Some(file) = line.strip_prefix(":compare").filter(|rest| rest.is_empty() || rest.starts_with(' ')) {
        let file = file.trim();
        return Some(Ok(Request::Compare((!file.is_empty()).then(|| file.into()))));
    }
    if let Some(what) = line.strip_prefix(":review").filter(|rest| rest.is_empty() || rest.starts_with(' ')) {
        return Some(Ok(Request::Start(Start::Review(what.trim().into()))));
    }
    if line == ":fuzz" || line == ":run fuzz" {
        return Some(Ok(Request::Fuzz));
    }
    if line == ":projects" {
        return Some(Ok(Request::Projects));
    }
    if line == ":agent-pane" {
        return Some(Ok(Request::AgentPane));
    }
    let rest = line.strip_prefix(":run")?;
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    let (word, rest) = rest.trim().split_once(' ').unwrap_or((rest.trim(), ""));
    let rest = rest.trim();
    let start = match word {
        "scan" if rest.is_empty() => Start::Scan,
        "patch" if rest.is_empty() => Start::Patch,
        "bom" if rest.is_empty() => Start::Bom,
        "review" => Start::Review(rest.into()),
        "fuzz" => {
            let words: Vec<&str> = rest.split_whitespace().collect();
            let allowed = words.contains(&"--allow-fuzz");
            let [target] = words.into_iter().filter(|w| *w != "--allow-fuzz").collect::<Vec<_>>()[..] else {
                return Some(Err(USAGE.into()));
            };
            Start::Fuzz { job: crate::fuzz::page::Job::Run { target: target.into(), seconds: None }, allowed }
        }
        "ask" if !rest.is_empty() => Start::Question(rest.into()),
        "audit" => {
            let (token_budget, objective) = match rest.strip_prefix("--budget ") {
                Some(rest) => {
                    let (number, objective) = rest.trim().split_once(' ').unwrap_or((rest.trim(), ""));
                    let Ok(number) = number.parse() else { return Some(Err(USAGE.into())) };
                    (Some(number), objective.trim())
                }
                None => (None, rest),
            };
            Start::Audit { objective: (!objective.is_empty()).then(|| objective.into()), token_budget }
        }
        _ => return Some(Err(USAGE.into())),
    };
    Some(Ok(Request::Start(start)))
}

/// A run of an earlier time, as it is listed beside the workflows of now.
#[derive(Debug, Clone, PartialEq)]
pub struct Past {
    /// The name of its folder, which begins with the time.
    pub name: String,
    pub folder: PathBuf,
    pub record: Record,
    /// Whether another interface still follows it.
    pub running: bool,
}

/// When the run of the folder `name` started, in the words of a list: the time, with `today` or
/// the day. A name without a time is given back.
pub fn when(name: &str, today: chrono::NaiveDate) -> String {
    use chrono::Datelike;
    let time = name.get(..15).and_then(|t| chrono::NaiveDateTime::parse_from_str(t, "%Y%m%d-%H%M%S").ok());
    let Some(time) = time else { return name.to_string() };
    let day = match time.date() {
        day if day == today => "today".to_string(),
        day if day.year() == today.year() => day.format("%-d %b").to_string(),
        day => day.format("%-d %b %Y").to_string(),
    };
    format!("{day} {}", time.format("%H:%M"))
}

impl Past {
    pub fn kind(&self) -> &str {
        // Records of before the kind was kept have what the run said.
        if self.record.kind.is_empty() { &self.record.workflow } else { &self.record.kind }
    }

    /// When it started, in local time.
    pub fn when(&self) -> String {
        when(&self.name, chrono::Local::now().date_naive())
    }

    /// What it was asked about, if anything.
    pub fn about(&self) -> String {
        crate::views::one_line(&self.record.about)
    }

    pub fn status(&self) -> &'static str {
        match (self.record.result.as_deref(), &self.record.error) {
            (Some("done"), _) => "done",
            (Some("partial"), _) => "partial",
            (Some(_), _) => "stopped",
            (None, Some(_)) => "failed",
            (None, None) if self.running => "running elsewhere",
            (None, None) => "ended without a result",
        }
    }

    pub fn seconds(&self) -> f64 {
        self.record.stages.iter().filter_map(|s| s.seconds).sum()
    }
}

/// The options of a run that the settings of the sessions stand for.
fn model_options(config: &Config) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["--provider".into(), config.provider.to_string().into()];
    args.extend(["--model".into(), config.model.clone().into()]);
    if let Some(url) = &config.base_url {
        args.extend(["--base-url".into(), url.into()]);
    }
    args.extend(["--effort".into(), config.effort.clone().into()]);
    if config.no_thinking {
        args.push("--no-thinking".into());
    }
    for (option, roles) in [("--role-model", &config.role_models), ("--role-effort", &config.role_efforts)] {
        for (role, value) in roles {
            args.extend([option.into(), format!("{role}={value}").into()]);
        }
    }
    args
}

/// The key of the model, which goes to a run by its environment and never by its command line.
fn key_environment(config: &Config) -> Vec<(String, String)> {
    let provider: &ProviderKind = &config.provider;
    config.api_key.iter().map(|key| (provider.key_variables()[0].to_string(), key.clone())).collect()
}

/// The atom that the session shows, for a run that would else make or lock one.
fn atom_of(app: &App, only_current: bool) -> Option<PathBuf> {
    if app.non_atom || app.analysis.is_running() && only_current || app.analysis.note.is_some() && only_current {
        return None;
    }
    let atom = PathBuf::from(&app.atom_path);
    atom.is_file().then_some(atom)
}

impl Hub {
    /// Say which chennai runs the workflows.
    pub fn set_program(&mut self, program: PathBuf) {
        self.program = Some(program);
    }

    pub fn workflows(&self) -> &[Workflow] {
        &self.workflows
    }

    fn workflow_at(&self, number: u32) -> Option<usize> {
        self.workflows.iter().position(|w| w.number == number)
    }

    /// Queue a workflow for the session at `at` and start it when its turn has come. Returns what
    /// to say about it, or why there is none.
    pub fn start(&mut self, at: usize, what: Start) -> Result<String, String> {
        self.queue(at, what, None)
    }

    /// [`Hub::start`] of a patch for each of the findings that `ids` name, of the session at `at`.
    /// Each is a workflow of its own. None is queued when one of them is not a finding of the session.
    pub fn patch(&mut self, at: usize, ids: &[String]) -> Result<String, String> {
        let driver = self.sessions.get(at).and_then(Session::driver).ok_or("the session is not open yet")?;
        let found = ids.iter().map(|id| {
            let finding = driver.app.findings.all.iter().find(|f| f.id == *id);
            finding.cloned().ok_or_else(|| format!("there is no finding {id}"))
        });
        let mut found = found.collect::<Result<Vec<_>, _>>()?.into_iter();
        let mut said = self.queue(at, Start::Patch, Some(found.next().ok_or("no finding was named")?))?;
        for finding in found {
            self.queue(at, Start::Patch, Some(finding))?;
        }
        if ids.len() > 1 {
            said = format!("{} patches asked for; Ctrl+T j shows them", ids.len());
        }
        Ok(said)
    }

    /// `of` is the finding of a patch, which otherwise is the chosen one.
    fn queue(&mut self, at: usize, what: Start, of: Option<Finding>) -> Result<String, String> {
        let program = self.program.clone().ok_or("this interface cannot run workflows")?;
        let session = self.sessions.get(at).ok_or("no session is open")?;
        let State::Open(driver) = &session.state else { return Err("the session is not open yet".into()) };
        let app = &driver.app;
        let config = &self.template.config;
        let needs_model = matches!(what, Start::Audit { .. } | Start::Patch | Start::Question(_));
        if needs_model && !config.enabled {
            return Err("there is no key of a model; set ANTHROPIC_API_KEY or OPENAI_API_KEY".into());
        }
        if app.init_phase == InitPhase::Starting && !app.engine_slept && !matches!(what, Start::Bom | Start::Review(_) | Start::Fuzz { .. }) {
            return Err("the project is still being analyzed".into());
        }
        let root = driver.source_root().map(PathBuf::from).unwrap_or_else(|| session.path.clone());
        let kind = match what {
            Start::Scan => Kind::Scan,
            Start::Audit { objective, token_budget } => Kind::Audit { objective, token_budget },
            Start::Patch => {
                let finding = of.as_ref().or_else(|| app.findings.selected());
                let finding = finding.ok_or("choose a finding first (press f and move to it)")?;
                if !root.is_dir() {
                    return Err("a patch needs the source code of the project".into());
                }
                Kind::Patch(Box::new(finding.clone()))
            }
            Start::Question(question) if app.backend.is_none() && atom_of(app, false).is_none() && !app.non_atom => {
                return Err(format!("there is no atom to ask about: {question}"));
            }
            Start::Question(question) => Kind::Question(question),
            Start::Bom => Kind::Bom,
            Start::Review(target) => {
                crate::reviews::Target::parse(&target)?;
                Kind::Review(target.trim().into())
            }
            Start::Fuzz { job, allowed } => {
                crate::fuzz::page::check(&job, allowed)?;
                if !root.is_dir() {
                    return Err("fuzzing needs the source code of the project".into());
                }
                Kind::Fuzz(job)
            }
        };
        self.next_workflow += 1;
        let number = self.next_workflow;
        let folder = run_folder(driver, &kind, number)?;
        let command = self.command(program, driver, &session.path, &root, &kind, &folder)?;
        let workflow = Workflow::new(number, session.id, session.name(), kind, folder, command);
        let name = workflow.kind.name();
        self.workflows.push(workflow);
        self.start_queued();
        let queued = self.workflows.iter().any(|w| w.number == number && w.status == Status::Queued);
        let mut said = match queued {
            true => format!("{name} is queued; Ctrl+T j shows the workflows"),
            false => format!("{name} started; Ctrl+T j shows its progress"),
        };
        if self.template.system_prompt.is_some() && matches!(name, "audit" | "patch") {
            said.push_str("; --system-prompt is not used by it");
        }
        Ok(said)
    }

    /// The command of chennai that does what `kind` says, with the options of the session.
    fn command(
        &self,
        program: PathBuf,
        driver: &Driver,
        path: &Path,
        root: &Path,
        kind: &Kind,
        folder: &Path,
    ) -> Result<Command, String> {
        let template = &self.template;
        let config = &template.config;
        let context = driver.app.context.clone();
        let mode = clap::ValueEnum::to_possible_value(&context.mode()).map(|v| v.get_name().to_string());
        let mut args: Vec<OsString> = vec!["--sandbox".into(), mode.unwrap_or_else(|| "off".into()).into()];
        let mut add = |values: &[&dyn AsRef<std::ffi::OsStr>]| args.extend(values.iter().map(|v| v.as_ref().to_os_string()));
        let engine = template.engine.as_deref();
        let source = (root != path).then_some(root);
        match kind {
            Kind::Scan => add(&[&"scan", &path]),
            Kind::Audit { .. } => add(&[&"audit", &path]),
            Kind::Patch(finding) => {
                let chosen = folder.join("chosen.json");
                let report = serde_json::json!({
                    "schema": crate::agent::report::SCHEMA,
                    "tool": {"name": "chennai", "version": env!("CARGO_PKG_VERSION")},
                    "findings": [finding],
                });
                std::fs::create_dir_all(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
                std::fs::write(&chosen, report.to_string()).map_err(|e| format!("{}: {e}", chosen.display()))?;
                add(&[&"patch", &finding.id, &root, &"--report", &chosen]);
            }
            Kind::Question(question) => {
                // Joined to the option, so that a question is never taken for one.
                add(&[&path, &format!("--ask={question}"), &"--orchestrate", &"--source", &root]);
            }
            Kind::Bom => add(&[&"make-bom", &root]),
            Kind::Review(target) => {
                add(&[&"review", &"--path", &root]);
                if !target.is_empty() {
                    add(&[target]);
                }
            }
            Kind::Fuzz(_) => {}
        }
        if let Kind::Fuzz(job) = kind {
            for word in job.args(&root.real_path().unwrap_or_else(|_| root.to_path_buf())) {
                add(&[&word]);
            }
        }
        // Writing a target makes no report, and neither does trying one input again.
        let reports = !matches!(kind, Kind::Fuzz(job) if !job.reports());
        if reports {
            add(&[&"--reports-dir", &folder]);
        }
        if let (Kind::Scan | Kind::Audit { .. }, Some(source)) = (kind, source) {
            add(&[&"--source", &source]);
        }
        if let (false, Some(engine)) = (matches!(kind, Kind::Bom | Kind::Review(_) | Kind::Fuzz(_)), engine) {
            add(&[&"--engine", &engine]);
        }
        if matches!(kind, Kind::Scan | Kind::Audit { .. } | Kind::Question(_)) {
            if let Some(minimum) = template.min_severity.as_ref().and_then(clap::ValueEnum::to_possible_value) {
                add(&[&"--min-severity", &minimum.get_name()]);
            }
            let exports: Vec<String> = template
                .export
                .iter()
                .filter_map(|e| clap::ValueEnum::to_possible_value(e).map(|v| v.get_name().to_string()))
                .collect();
            if !exports.is_empty() {
                add(&[&"--export", &exports.join(",")]);
            }
        }
        if let Kind::Audit { objective, token_budget } = kind {
            if let Some(objective) = objective {
                add(&[&format!("--objective={objective}")]);
            }
            if let Some(budget) = token_budget.or(config.requested_token_budget) {
                add(&[&"--token-budget", &budget.to_string()]);
            }
        }
        if let (Kind::Question(_), Some(prompt)) = (kind, &template.system_prompt) {
            add(&[&"--system-prompt", prompt]);
        }
        let mut environment = Vec::new();
        let asks_model = matches!(kind, Kind::Audit { .. } | Kind::Patch(_) | Kind::Question(_));
        if asks_model || matches!(kind, Kind::Review(_)) && config.enabled {
            args.extend(model_options(config));
            environment = key_environment(config);
        }
        if let (Kind::Fuzz(job), true) = (kind, config.enabled)
            && job.asks_model()
        {
            let own = Config { role_models: Default::default(), role_efforts: Default::default(), ..config.clone() };
            args.extend(model_options(&own));
            environment = key_environment(config);
        }
        Ok(Command { program, args, environment, context })
    }

    /// Start the queued workflows whose turn has come.
    pub(super) fn start_queued(&mut self) {
        let mut going =
            self.workflows.iter().filter(|w| matches!(w.status, Status::Running | Status::Stopping)).count();
        for at in 0..self.workflows.len() {
            if going >= self.limits.workflows {
                return;
            }
            if self.workflows[at].status != Status::Queued {
                continue;
            }
            let driver = self.index_of(self.workflows[at].session).and_then(|i| self.sessions[i].driver());
            let atom = driver.and_then(|driver| match self.workflows[at].kind {
                // The atom is compared with the code when the run starts.
                Kind::Scan | Kind::Audit { .. } => {
                    let mut check = driver.app.analysis.spec.clone();
                    let path = atom_of(&driver.app, check.is_none())?;
                    // The one that the session has open, which may not be the one that it began with.
                    if let Some(spec) = &mut check {
                        spec.atom = Some(path.real_path().unwrap_or_else(|_| path.clone()));
                    }
                    Some(Atom { path, check })
                }
                // A question is about the analysis that the session shows.
                Kind::Question(_) => atom_of(&driver.app, false).map(|path| Atom { path, check: None }),
                Kind::Patch(_) | Kind::Bom | Kind::Review(_) | Kind::Fuzz(_) => None,
            });
            self.workflows[at].start(atom, &self.waker);
            going += 1;
        }
    }

    /// Stop a workflow: a queued one will not run, a running one stops in order, and a second time
    /// ends it at once.
    pub fn stop(&mut self, number: u32) {
        if let Some(at) = self.workflow_at(number) {
            self.workflows[at].stop();
            self.start_queued();
            self.look_again(self.workflows[at].session);
        }
    }

    /// Take a workflow that is over or queued from the list.
    pub fn remove(&mut self, number: u32) -> bool {
        let Some(at) = self.workflow_at(number) else { return false };
        let status = self.workflows[at].status;
        if !status.is_over() && status != Status::Queued {
            return false;
        }
        let session = self.workflows.remove(at).session;
        self.look_again(session);
        true
    }

    /// Run a workflow that is over once more.
    pub fn again(&mut self, number: u32) -> Result<(), String> {
        let at = self.workflow_at(number).ok_or("there is no such workflow")?;
        let old = &self.workflows[at];
        if !old.status.is_over() {
            return Err("it has not ended".into());
        }
        let session = self.index_of(old.session).ok_or("its session was closed")?;
        let driver = self.sessions[session].driver().ok_or("its session is not open")?;
        self.next_workflow += 1;
        let folder = run_folder(driver, &old.kind, self.next_workflow)?;
        let new = old.once_more(self.next_workflow, folder);
        // A patch reads its finding from the folder of its run.
        let chosen = old.folder.join("chosen.json");
        if chosen.is_file() {
            std::fs::create_dir_all(&new.folder)
                .and_then(|()| std::fs::copy(&chosen, new.folder.join("chosen.json")))
                .map_err(|e| format!("{}: {e}", new.folder.display()))?;
        }
        self.workflows.push(new);
        self.start_queued();
        Ok(())
    }

    fn look_again(&mut self, session: SessionId) {
        if let Some(at) = self.index_of(session) {
            let seen = at == self.current;
            self.sessions[at].look(seen, &self.workflows);
        }
    }

    /// Take what the workflows said, put what the ended ones made into their sessions and start
    /// the next ones. Returns whether something changed.
    pub(super) fn tick_workflows(&mut self) -> bool {
        let mut changed = false;
        let mut ended = false;
        for at in 0..self.workflows.len() {
            if !self.workflows[at].poll() {
                continue;
            }
            changed = true;
            let session = self.workflows[at].session;
            if self.workflows[at].status.is_over() {
                ended = true;
                self.take_results(at);
                if let Some(i) = self.index_of(session) {
                    self.with(i, Driver::load_trend);
                }
                // The session takes the new analysis. One that sleeps compares when it wakes.
                if self.workflows[at].analyzed
                    && let Some(i) = self.index_of(session)
                    && !self.sessions[i].asleep
                {
                    self.with(i, |driver| {
                        driver.app.analysis.reopen = true;
                        driver.app.analysis.due = true;
                    });
                }
                if let Some(i) = self.index_of(session)
                    && i != self.current
                {
                    self.sessions[i].row.unread = true;
                }
            }
            self.look_again(session);
        }
        if ended {
            self.start_queued();
        }
        changed
    }

    /// Put what an ended workflow made into its session.
    fn take_results(&mut self, at: usize) {
        let workflow = &self.workflows[at];
        let (session, folder, kind) = (workflow.session, workflow.folder.clone(), workflow.kind.name());
        let words = format!("{kind} {}", workflow.status.words());
        let Some(i) = self.index_of(session) else { return };
        // A link in the folder could bring in a file that the run did not make.
        let entries = std::fs::read_dir(&folder).into_iter().flatten().flatten();
        if entries.into_iter().any(|e| e.file_type().is_ok_and(|t| t.is_symlink())) {
            let said = format!("{words}; its folder holds a link, so nothing was taken from it");
            self.with(i, |driver| driver.app.status = said);
            return;
        }
        let message = match workflow.status {
            Status::Done if !workflow.record.message.is_empty() => Some(workflow.record.message.clone()),
            _ => None,
        };
        let said = self.with(i, |driver| {
            let context = driver.app.context.clone();
            context.run(|| match kind {
                "scan" | "audit" | "fuzz" => match Report::read(&folder.join("report.json")) {
                    Ok((report, _)) => {
                        let (added, updated) = driver.app.merge_findings(report.findings);
                        format!("{words}: {added} new and {updated} updated findings")
                    }
                    Err(_) if kind == "fuzz" => message.unwrap_or_else(|| format!("{words}; :fuzz shows it")),
                    Err(_) => words.clone(),
                },
                "bom" => {
                    let store = crate::bom::find_existing_boms(&folder);
                    if store.loaded {
                        driver.app.set_bom(store);
                        format!("{words}; type bom to see it")
                    } else {
                        words.clone()
                    }
                }
                _ => format!("{words}; Ctrl+T j shows it"),
            })
        });
        if let Some(said) = said {
            self.with(i, |driver| driver.app.status = said);
            self.workflows[at].taken = true;
        }
    }

    /// The workflows of a session that is closed.
    pub(super) fn take_workflows(&mut self, session: SessionId) -> Vec<Workflow> {
        let (mine, others) = std::mem::take(&mut self.workflows).into_iter().partition(|w| w.session == session);
        self.workflows = others;
        mine
    }

    /// End every workflow and wait for it, before chennai ends.
    pub fn end(&mut self) {
        self.workflows.iter_mut().for_each(Workflow::end_now);
        // What a session still analyzes is ended first, since a workflow may wait for it.
        self.sessions.iter().for_each(|session| session.scope.end());
        self.workflows.iter_mut().for_each(Workflow::wait);
        // Also what sessions that were closed a moment ago still end.
        for closing in self.closing.drain(..) {
            let _ = closing.join();
        }
    }

    /// The entries of the palette that start a workflow.
    pub(super) fn workflow_entries(&self) -> Vec<(String, String, Request)> {
        if self.program.is_none() {
            return Vec::new();
        }
        let start = |name: &str, what: &str, start| (name.to_string(), what.to_string(), Request::Start(start));
        vec![
            start("start a scan", "Apply the rules in a run of its own (Ctrl+T s)", Start::Scan),
            start(
                "start an audit",
                "Agents audit the project in the background (Ctrl+T a; :run audit for an objective)",
                Start::Audit { objective: None, token_budget: None },
            ),
            start("start a patch", "Fixes for the chosen finding, as diffs to read (Ctrl+T r)", Start::Patch),
            start("make the SBOM", "Run cdxgen in the background (Ctrl+T b)", Start::Bom),
            start("review your changes", "A few remarks on what differs from the default branch (Ctrl+T c for a pull request or a commit)", Start::Review(String::new())),
            ("workflows".into(), "What runs and what ran, with the results (Ctrl+T j)".into(), Request::Workflows),
        ]
    }

    /// The runs of earlier times of the project of the session at `at`, the latest first, as
    /// [`Hub::load_past`] found them.
    pub fn past(&self, at: usize) -> Vec<Past> {
        let Some(session) = self.sessions.get(at) else { return Vec::new() };
        let past = self.past.lock().unwrap_or_else(PoisonError::into_inner);
        let found = past.get(&session.id).into_iter().flatten();
        found.filter(|p| !self.workflows.iter().any(|w| w.folder == p.folder)).cloned().collect()
    }

    /// List `past` as the earlier runs of the session at `at`, as [`Hub::load_past`] does with
    /// what it read. For tests of an interface, which cannot seal records.
    #[doc(hidden)]
    pub fn set_past(&mut self, at: usize, past: Vec<Past>) {
        let Some(session) = self.sessions.get(at) else { return };
        self.past.lock().unwrap_or_else(PoisonError::into_inner).insert(session.id, past);
    }

    /// Read the runs of earlier times of the session at `at` on a thread. [`Hub::tick`] says when
    /// they are there.
    pub fn load_past(&self, at: usize) {
        let Some(session) = self.sessions.get(at) else { return };
        let Some(driver) = session.driver() else { return };
        let (folder, id) = (driver.reports_dir().join(workflow::RUNS), session.id);
        let (past, loaded, waker) = (self.past.clone(), self.past_loaded.clone(), self.waker.clone());
        std::thread::spawn(move || {
            let found = read_past(&folder, PAST_LISTED, |_| true);
            past.lock().unwrap_or_else(PoisonError::into_inner).insert(id, found);
            loaded.store(true, Ordering::SeqCst);
            waker.wake();
        });
    }
}

/// The most folders of earlier runs that are listed, and that are looked at.
const PAST_LISTED: usize = 30;
const PAST_LOOKED_AT: usize = 10_000;

/// Whether the run folder `name` is that of a scan or an audit, which leave a report.
pub fn reports(name: &str) -> bool {
    // The time has a dash of its own, and the kind comes after it.
    matches!(name.split('-').nth(2), Some("scan" | "audit"))
}

/// The sealed records of the newest `most` run folders in `runs` whose name is `wanted`, the latest
/// first. It reads files.
pub fn read_past(runs: &Path, most: usize, wanted: impl Fn(&str) -> bool) -> Vec<Past> {
    if !runs.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Vec::new();
    }
    let entries = std::fs::read_dir(runs).into_iter().flatten().flatten().take(PAST_LOOKED_AT);
    let mut folders: Vec<_> = entries
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| wanted(&e.file_name().to_string_lossy()))
        .map(|e| (e.file_name(), e.path()))
        .collect();
    // A name begins with the time.
    folders.sort_by(|a, b| b.0.cmp(&a.0));
    let read = |(name, folder): (OsString, PathBuf)| {
        let record = Record::read(&folder)?;
        let running = workflow::is_followed(&folder);
        Some(Past { name: crate::views::one_line(&name.to_string_lossy()), folder, record, running })
    };
    folders.into_iter().take(most).filter_map(read).collect()
}

/// A folder for a new run below the reports of the session.
fn run_folder(driver: &Driver, kind: &Kind, number: u32) -> Result<PathBuf, String> {
    let time = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let runs = driver.reports_dir().join(workflow::RUNS);
    // A link in the reports directory of a project could lead anywhere.
    if runs.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
        return Err(format!("{} is a link", runs.display()));
    }
    let name = format!("{time}-{}-{}-{number}", kind.name(), std::process::id());
    std::path::absolute(runs.join(name)).map_err(|e| e.to_string())
}
