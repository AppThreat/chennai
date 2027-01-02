//! The plan of a run, and the running of the program.

pub mod canary;
mod search;

use chennai_fuzz::failure::{self, Ended, Failure, Kind};
use chennai_fuzz::mutate::{Base, base_of, mutate};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What is kept of the output of a run: its beginning, where a stack trace starts, and its end.
const HEAD: usize = 96 * 1024;
const TAIL: usize = 32 * 1024;
/// How many inputs with the same failure are kept.
const SAME: usize = 3;
/// How many failures are told apart before the run ends.
const MOST: usize = 60;
/// The time that a batch is to take. A batch grows and shrinks towards it.
const BATCH: Duration = Duration::from_millis(250);
/// How long a batch has where hangs are known.
const SHORT: Duration = Duration::from_millis(400);
const KEPT_STDOUT: usize = 8 << 20;
/// How many inputs that reach new code are kept to start from.
const MUCH: usize = 5000;

#[derive(Default, Clone)]
struct Plan {
    mode: String,
    command: Vec<String>,
    /// The program that has to give the same results.
    other: Vec<String>,
    directory: Option<PathBuf>,
    /// Where the inputs of a batch are put.
    inputs: PathBuf,
    ending: String,
    /// The inputs are files of the corpus of `go test`.
    go: bool,
    out: PathBuf,
    bases: Vec<PathBuf>,
    files: Vec<PathBuf>,
    /// The names under which the program gets what comes of `bases` and `files`, where they have one.
    base_names: BTreeMap<usize, String>,
    file_names: BTreeMap<usize, String>,
    times: u32,
    seed: u64,
    from: u64,
    until: u64,
    seconds: u64,
    input_ms: u64,
    batch: usize,
    memory_kb: u64,
    memory_ratio: u64,
    /// A program that holds more than this is ended.
    most_kb: u64,
    /// How long the program takes before it reads the first input.
    start_ms: u64,
    /// What the program holds for a small valid input.
    usual_kb: u64,
    /// Where the files of the toolchain and of the harness are. Their frames tell nothing.
    not_own: Vec<String>,
    signature: String,
    keep_stdout: bool,
    /// The signal that makes the program say where it is when it runs too long.
    ask: i32,
    /// The type of the value in a corpus file of `go test`. Empty when the inputs are such files.
    go_type: String,
    /// Folders with the code of the project, and the endings of its files, for the words in them.
    words: Vec<PathBuf>,
    word_endings: Vec<String>,
}

pub fn escaped(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n").replace('\r', "\\r")
}

/// Write a file that is read on the host. The program under test can write into the same folder, so
/// whatever it put at that name goes first, and no link is followed.
fn put(path: &std::path::Path, bytes: impl AsRef<[u8]>) -> std::io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|there| there.is_dir()) {
        fs::remove_dir_all(path)?;
    }
    // A new file that takes the place of the old one. Opening the name right after a link there was
    // removed still met the link on a folder that the host shares.
    for n in 0.. {
        let new = path.with_file_name(format!("new-{n}"));
        match fs::OpenOptions::new().write(true).create_new(true).open(&new) {
            Ok(mut file) => {
                file.write_all(bytes.as_ref())?;
                return fs::rename(&new, path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => {}
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn is_name(text: &str) -> bool {
    !matches!(text, "" | "." | "..") && !text.contains(['/', '\0'])
}

fn say(parts: &[&str]) {
    let line: Vec<String> = parts.iter().map(|p| escaped(p)).collect();
    let mut out = std::io::stdout().lock();
    // When chennai is gone there is nobody to tell, and nothing to go on for.
    if writeln!(out, "{}", line.join("\t")).and_then(|()| out.flush()).is_err() {
        std::process::exit(3);
    }
}

fn read_plan(path: &str) -> Result<Plan, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("the plan cannot be read: {e}"))?;
    let mut plan = Plan { batch: 1, times: 1, input_ms: 2000, until: u64::MAX, ask: libc::SIGQUIT, ..Default::default() };
    for line in text.lines() {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        let number = || value.parse::<u64>().map_err(|_| format!("the plan has no number for {key}"));
        match key {
            "mode" => plan.mode = value.into(),
            "arg" => plan.command.push(value.into()),
            "other" => plan.other.push(value.into()),
            "directory" => plan.directory = Some(value.into()),
            "inputs" => plan.inputs = value.into(),
            "ending" => plan.ending = value.into(),
            "go" => (plan.go, plan.go_type) = (true, value.into()),
            "ask" => plan.ask = number()? as i32,
            "out" => plan.out = value.into(),
            "base" => plan.bases.push(value.into()),
            "file" => plan.files.push(value.into()),
            // Each follows the line that it belongs to.
            "base_name" if is_name(value) => drop(plan.base_names.insert(plan.bases.len().wrapping_sub(1), value.into())),
            "file_name" if is_name(value) => drop(plan.file_names.insert(plan.files.len().wrapping_sub(1), value.into())),
            "base_name" | "file_name" => return Err("the plan has a name that is a path".into()),
            "times" => plan.times = number()? as u32,
            "seed" => plan.seed = number()?,
            "from" => plan.from = number()?,
            "until" => plan.until = number()?,
            "seconds" => plan.seconds = number()?,
            "input_ms" => plan.input_ms = number()?.max(1),
            "start_ms" => plan.start_ms = number()?.min(20_000),
            "batch" => plan.batch = (number()? as usize).clamp(1, 512),
            "memory_kb" => plan.memory_kb = number()?,
            "memory_ratio" => plan.memory_ratio = number()?,
            "most_kb" => plan.most_kb = number()?,
            "usual_kb" => plan.usual_kb = number()?,
            "not_own" => plan.not_own.push(value.into()),
            "words" => plan.words.push(value.into()),
            "word_ending" => plan.word_endings.push(value.into()),
            "signature" => plan.signature = value.into(),
            "keep_stdout" => plan.keep_stdout = true,
            "" => {}
            other => return Err(format!("the plan has an unknown line: {other}")),
        }
    }
    if plan.command.is_empty() || plan.inputs.as_os_str().is_empty() || plan.out.as_os_str().is_empty() {
        return Err("the plan is not complete".into());
    }
    Ok(plan)
}

pub fn plan(path: &str) -> Result<(), String> {
    // The program runs as the same user. This keeps it from writing into the output of this one
    // through /proc, and from reading its memory.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0)
    };
    let plan = read_plan(path)?;
    fs::create_dir_all(&plan.inputs).map_err(|e| format!("{}: {e}", plan.inputs.display()))?;
    fs::create_dir_all(&plan.out).map_err(|e| format!("{}: {e}", plan.out.display()))?;
    canary::lay_out();
    match plan.mode.as_str() {
        "each" => each(&plan),
        "mutate" => many(&plan),
        "minimize" => minimize(&plan),
        "search" => search::search(&plan),
        other => Err(format!("unknown mode {other}")),
    }
}

// ---------------------------------------------------------------------------
// One run of the program
// ---------------------------------------------------------------------------

struct Ran {
    ended: Ended,
    timed_out: bool,
    too_large: bool,
    took: Duration,
    peak_kb: u64,
    output: String,
    /// What the input did that only it can have asked for.
    did: Option<String>,
    /// Over all of standard output.
    hash: u64,
    stdout: Vec<u8>,
}

#[derive(Default)]
struct Kept {
    head: Vec<u8>,
    tail: Vec<u8>,
    left_out: bool,
}

impl Kept {
    fn add(&mut self, bytes: &[u8]) {
        let room = HEAD.saturating_sub(self.head.len()).min(bytes.len());
        self.head.extend_from_slice(&bytes[..room]);
        self.tail.extend_from_slice(&bytes[room..]);
        if self.tail.len() > 2 * TAIL {
            self.left_out = true;
            self.tail.drain(..self.tail.len() - TAIL);
        }
    }

    fn text(&self) -> String {
        let between: &[u8] = if self.left_out { b"\n[...]\n" } else { b"" };
        String::from_utf8_lossy(&[&self.head, between, &self.tail].concat()).into_owned()
    }
}

fn nonblocking(fd: RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

/// Read what there is. Returns false at the end of the stream.
fn take(from: &mut impl Read, mut to: impl FnMut(&[u8])) -> bool {
    let mut buffer = [0; 16384];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return false,
            Ok(n) => to(&buffer[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

fn held_kb(pid: i32) -> u64 {
    let text = fs::read_to_string(format!("/proc/{pid}/statm")).unwrap_or_default();
    text.split_whitespace().nth(1).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 4
}

/// End everything that the program started, also what left its group.
fn end_all(group: i32) {
    unsafe {
        if libc::getpid() == 1 {
            libc::kill(-1, libc::SIGKILL);
        } else {
            libc::kill(-group, libc::SIGKILL);
        }
        while libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) > 0 {}
    }
}

fn run(plan: &Plan, command: &[String], files: &[PathBuf], limit: Duration) -> Result<Ran, String> {
    let mut args: Vec<String> = Vec::new();
    for arg in command {
        match arg.as_str() {
            "{files}" => args.extend(files.iter().map(|f| f.to_string_lossy().into_owned())),
            arg => args.push(arg.replace("{file}", &files[0].to_string_lossy())),
        }
    }
    let mut command = Command::new(&args[0]);
    // For a program that can tell where it is, which has to do so before it is ended.
    command.env("CHENNAI_INPUT_MS", plan.input_ms.min(limit.as_millis() as u64).to_string());
    command.env("PATH", canary::path());
    command.args(&args[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(dir) = &plan.directory {
        command.current_dir(dir);
    }
    let seconds = limit.as_secs() + 2;
    unsafe {
        command.pre_exec(move || {
            libc::setsid();
            let set = |what, to: u64| {
                let limit = libc::rlimit { rlim_cur: to as _, rlim_max: to as _ };
                libc::setrlimit(what, &limit);
            };
            set(libc::RLIMIT_CORE, 0);
            set(libc::RLIMIT_FSIZE, failure::MAX_FILE);
            // Several processors can be busy, so this only ends what the clock did not.
            set(libc::RLIMIT_CPU, seconds * 4);
            Ok(())
        });
    }
    let start = Instant::now();
    let mut child = command.spawn().map_err(|e| format!("{} cannot be started: {e}", args[0]))?;
    let pid = child.id() as i32;
    let (mut stdout, mut stderr) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    nonblocking(stdout.as_raw_fd());
    nonblocking(stderr.as_raw_fd());
    let (mut out, mut err) = (Kept::default(), Kept::default());
    let (mut hash, mut whole) = (0xcbf2_9ce4_8422_2325_u64, Vec::new());
    let (mut out_open, mut err_open) = (true, true);
    let (mut timed_out, mut too_large) = (false, false);
    let mut looked = Instant::now();
    let mut status = 0;
    let mut used: libc::rusage = unsafe { std::mem::zeroed() };
    loop {
        let mut fds = [
            libc::pollfd { fd: if out_open { stdout.as_raw_fd() } else { -1 }, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: if err_open { stderr.as_raw_fd() } else { -1 }, events: libc::POLLIN, revents: 0 },
        ];
        // Once both are closed the program is about to end, or it goes on without them.
        let wait = if out_open || err_open { 20 } else { 1 };
        unsafe { libc::poll(fds.as_mut_ptr(), 2, wait) };
        let mut add = |bytes: &[u8]| {
            out.add(bytes);
            for b in bytes {
                hash = (hash ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
            }
            if plan.keep_stdout && whole.len() < KEPT_STDOUT {
                whole.extend_from_slice(&bytes[..bytes.len().min(KEPT_STDOUT - whole.len())]);
            }
        };
        out_open = out_open && take(&mut stdout, &mut add);
        err_open = err_open && take(&mut stderr, |b| err.add(b));
        let ended = unsafe { libc::wait4(pid, &mut status, libc::WNOHANG, &mut used) };
        if ended == pid || ended < 0 {
            take(&mut stdout, &mut add);
            take(&mut stderr, |b| err.add(b));
            break;
        }
        if start.elapsed() > limit {
            timed_out = true;
        } else if looked.elapsed() > Duration::from_millis(15) {
            looked = Instant::now();
            too_large = plan.most_kb > 0 && held_kb(pid) > plan.most_kb;
        }
        if timed_out || too_large {
            if timed_out {
                // A Go program says where it is when it is asked to quit, and one with a sanitizer when
                // it is told to abort. Names are looked up for that, which takes a moment.
                unsafe { libc::kill(pid, plan.ask) };
                let asked = Instant::now();
                // One that is short of memory takes longer to say it.
                while asked.elapsed() < Duration::from_millis(3000) {
                    err_open = err_open && take(&mut stderr, |b| err.add(b));
                    // A driver goes on after it said where it is, and it writes that in one piece.
                    let said = err.text();
                    if said.contains("Still running:\n    at ") || said.contains("(most recent call first):\n  File") {
                        std::thread::sleep(Duration::from_millis(20));
                        break;
                    }
                    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
                    unsafe { libc::waitid(libc::P_PID, pid as _, &mut info, flags) };
                    if info.si_signo != 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = err_open && take(&mut stderr, |b| err.add(b));
            }
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::wait4(pid, &mut status, 0, &mut used);
            }
            break;
        }
    }
    let took = start.elapsed();
    end_all(pid);
    let ended = Ended {
        exit: libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)),
        signal: libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status)),
    };
    let peak = used.ru_maxrss as u64;
    let peak_kb = if cfg!(target_os = "macos") { peak / 1024 } else { peak };
    let mut output = err.text();
    output.push_str(&out.text());
    Ok(Ran { ended, timed_out, too_large, took, peak_kb, output, did: canary::seen(), hash, stdout: whole })
}

impl Plan {
    fn is_own(&self, file: &str) -> bool {
        !file.is_empty() && !self.not_own.iter().any(|o| file.starts_with(o.as_str()))
    }

    fn judge(&self, ran: &Ran, input: u64) -> Option<Failure> {
        let failed = self.read(ran, input);
        // What an input got done says more than how the program ended after it. A driver that saw it says where.
        match &ran.did {
            Some(did) if failed.as_ref().is_none_or(|f| f.kind != Kind::Check) => {
                Some(Failure { kind: Kind::Check, summary: did.clone(), frames: failed.map(|f| f.frames).unwrap_or_default() })
            }
            _ => failed,
        }
    }

    fn read(&self, ran: &Ran, input: u64) -> Option<Failure> {
        if ran.timed_out {
            let mut frames = Vec::new();
            // What a program says when it is asked where it is.
            if let Some(said) = ran.output.find("SIGQUIT: quit") {
                frames = failure::go_asked(&ran.output[said..]);
            } else if ran.output.contains("AddressSanitizer: ABRT") {
                frames = failure::read(&ran.output, ran.ended).map(|f| f.frames).unwrap_or_default();
            }
            if frames.is_empty() {
                frames = failure::asked(&ran.output);
            }
            let mut failure = Failure { kind: Kind::Hang, summary: format!("still running after {} ms", self.input_ms), frames };
            if failure.in_expression() {
                failure.summary.push_str(", in a regular expression");
            }
            return Some(failure);
        }
        let most = self.memory_kb.max(input.saturating_mul(self.memory_ratio) / 1024);
        let more = ran.peak_kb.saturating_sub(self.usual_kb);
        let memory = |ran: &Ran| {
            let held = ran.peak_kb / 1024;
            let frames = failure::read(&ran.output, ran.ended).map(|f| f.frames).unwrap_or_default();
            Failure { kind: Kind::Memory, summary: format!("held {held} MB for an input of {input} bytes"), frames }
        };
        if ran.too_large {
            return Some(memory(ran));
        }
        let failed = failure::read(&ran.output, ran.ended);
        // The system ends what takes all memory of the container before its size was looked at.
        if ran.ended.signal == Some(libc::SIGKILL) && self.memory_kb > 0 && more > most {
            return Some(memory(ran));
        }
        if failed.is_none() && self.memory_kb > 0 && more > most {
            return Some(memory(ran));
        }
        failed.map(|f| match f.kind {
            Kind::Writes => Failure { summary: format!("{}, for an input of {input} bytes", f.summary), ..f },
            _ => f,
        })
    }

    fn signature(&self, failure: &Failure) -> String {
        failure.signature(|file| self.is_own(file))
    }

    fn limit(&self) -> Duration {
        Duration::from_millis(self.input_ms + self.start_ms)
    }

    /// Put `bytes` where the program finds them, as input `number`. Many a reader goes by the name of its
    /// file, so one that has a name keeps it, in a folder of its own.
    fn place(&self, number: &str, name: Option<&String>, bytes: &[u8]) -> Result<PathBuf, String> {
        let path = match name.filter(|n| !self.go && n.ends_with(&self.ending)) {
            Some(name) => {
                let folder = self.inputs.join(number);
                fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
                folder.join(name)
            }
            None => self.inputs.join(format!("{number}{}", self.ending)),
        };
        let written = if self.go && !self.go_type.is_empty() { put(&path, go_corpus(bytes, &self.go_type)) } else { put(&path, bytes) };
        written.map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(path)
    }

    fn clear(&self) {
        for entry in fs::read_dir(&self.inputs).into_iter().flatten().flatten() {
            let path = entry.path();
            let _ = if entry.file_type().is_ok_and(|t| t.is_dir()) { fs::remove_dir_all(&path) } else { fs::remove_file(&path) };
        }
    }

    /// Run one input by itself and say whether it fails.
    fn one(&self, name: Option<&String>, bytes: &[u8]) -> Result<(Ran, Option<Failure>), String> {
        self.clear();
        let file = self.place("i-0", name, bytes)?;
        let files = [file];
        let ran = run(self, &self.command, &files, self.limit())?;
        let mut failure = self.judge(&ran, bytes.len() as u64);
        if failure.is_none() && !self.other.is_empty() {
            let other = run(self, &self.other, &files, self.limit())?;
            if self.judge(&other, bytes.len() as u64).is_none() && other.hash != ran.hash {
                failure = Some(difference(&ran, &other));
            }
        }
        Ok((ran, failure))
    }
}

fn difference(one: &Ran, other: &Ran) -> Failure {
    let (a, b) = (one.output.lines(), other.output.lines());
    let differs = a.zip(b).enumerate().find(|(_, (a, b))| a != b).map(|(n, (a, b))| (n, a, b));
    let summary = match differs {
        Some((n, a, b)) => {
            let short = |t: &str| t.chars().take(80).collect::<String>();
            format!("the results differ from line {}: {:?} and {:?}", n + 1, short(a), short(b))
        }
        None => "one result is longer than the other".into(),
    };
    Failure { kind: Kind::Difference, summary, frames: Vec::new() }
}

/// The file format of a corpus of `go test` with one value of the type `kind`.
fn go_corpus(bytes: &[u8], kind: &str) -> String {
    let mut out = format!("go test fuzz v1\n{kind}(\"");
    for b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(*b as char),
            b => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push_str("\")\n");
    out
}

// ---------------------------------------------------------------------------
// The modes
// ---------------------------------------------------------------------------

/// Run each file by itself, `times` times, and say how each run ended.
fn each(plan: &Plan) -> Result<(), String> {
    for (number, file) in plan.files.iter().enumerate() {
        let bytes = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
        for time in 0..plan.times {
            let (ran, failure) = plan.one(plan.file_names.get(&number), &bytes)?;
            let kept = format!("{number}-{time}");
            if plan.keep_stdout {
                put(&plan.out.join(format!("{kept}.stdout")), &ran.stdout).map_err(|e| format!("{kept}: {e}"))?;
            }
            put(&plan.out.join(format!("{kept}.output")), &ran.output).map_err(|e| format!("{kept}: {e}"))?;
            tell("ran", &number.to_string(), plan, &ran, failure.as_ref(), &kept);
        }
    }
    say(&["end", "done"]);
    Ok(())
}

/// A line about a run: what it was about, the kind of its failure or `-`, its signature and summary,
/// the exit status, the milliseconds, the kilobytes and the name of what is kept of it.
fn tell(word: &str, about: &str, plan: &Plan, ran: &Ran, failure: Option<&Failure>, kept: &str) {
    let exit = match (ran.ended.exit, ran.ended.signal) {
        (Some(exit), _) => exit.to_string(),
        (_, Some(signal)) => format!("signal {signal}"),
        _ => "-".into(),
    };
    let kind = failure.map_or("-", |f| f.kind.name());
    let signature = failure.map(|f| plan.signature(f)).unwrap_or_default();
    let summary = failure.map(|f| f.summary.clone()).unwrap_or_default();
    let (ms, kb) = (ran.took.as_millis().to_string(), ran.peak_kb.to_string());
    say(&[word, about, kind, &signature, &summary, &exit, &ms, &kb, kept]);
}

fn bases(plan: &Plan) -> Result<Vec<Base>, String> {
    let read = |path: &PathBuf| {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut map = path.clone().into_os_string();
        map.push(".map");
        Ok(Base::new(bytes, fs::read_to_string(map).ok().as_deref()))
    };
    plan.bases.iter().map(read).collect()
}

/// Which of `files` the program read when it ended, if it says so: `Running: <file>`, as libFuzzer
/// does, or `=== RUN   <test>/<name>`, as `go test -v` does.
fn reading(output: &str, files: &[PathBuf]) -> Option<usize> {
    let named = |mark: &str| Some(output[output.rfind(mark)? + mark.len()..].lines().next()?.trim().to_string());
    if let Some(path) = named("Running: ") {
        return files.iter().position(|f| f.to_str() == Some(path.as_str()));
    }
    let test = named("=== RUN   ")?;
    let name = test.rsplit('/').next()?;
    files.iter().position(|f| f.file_name().and_then(|n| n.to_str()) == Some(name))
}

/// Change the valid inputs until the time or the number of inputs is used up.
fn many(plan: &Plan) -> Result<(), String> {
    let bases = bases(plan)?;
    if bases.is_empty() {
        return Err("there is no valid input to start from".into());
    }
    let mut quick = plan.clone();
    let name_of = |number: u64| plan.base_names.get(&base_of(bases.len(), plan.seed, number));
    let start = Instant::now();
    let mut said = Instant::now();
    let mut known: HashMap<String, usize> = HashMap::new();
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let (mut number, mut done, mut unstable) = (plan.from, 0u64, 0u64);
    let mut batch = plan.batch.min(8);
    // Where a program is slow to start, each batch has to be worth it.
    let enough_work = BATCH.max(Duration::from_millis(plan.start_ms * 2));
    let progress = |number: u64, done: u64, unstable: u64, counts: &BTreeMap<&str, u64>| {
        let failing: u64 = counts.values().sum();
        say(&["at", &number.to_string(), &done.to_string(), &failing.to_string(), &unstable.to_string()]);
    };
    let why = loop {
        if number >= plan.until {
            break "inputs";
        }
        if start.elapsed().as_secs() >= plan.seconds {
            break "time";
        }
        let count = batch.min((plan.until - number) as usize).max(1);
        let inputs: Vec<Vec<u8>> = (0..count as u64).map(|n| mutate(&bases, plan.seed, number + n)).collect();
        plan.clear();
        let files = inputs
            .iter()
            .enumerate()
            .map(|(n, bytes)| plan.place(&format!("i-{n:03}"), name_of(number + n as u64), bytes))
            .collect::<Result<Vec<_>, _>>()?;
        let largest = inputs.iter().map(Vec::len).max().unwrap_or(0) as u64;
        // Where one hang is known, waiting as long for each further one would take most of the time.
        let hangs = counts.get(Kind::Hang.name()).copied().unwrap_or(0);
        let limit = if hangs < SAME as u64 { plan.limit() } else { plan.limit().min(SHORT.max(plan.limit() / 5) + Duration::from_millis(plan.start_ms)) };
        // The same holds for filling the memory of the container again and again.
        let filled = counts.get(Kind::Memory.name()).copied().unwrap_or(0) >= SAME as u64;
        let enough = plan.memory_kb.max(largest.saturating_mul(plan.memory_ratio) / 1024) + plan.usual_kb;
        let ran = run(if filled && enough < plan.most_kb { quick.most_kb = enough; &quick } else { plan }, &plan.command, &files, limit)?;
        let mut failure = plan.judge(&ran, largest);
        if failure.is_none() && !plan.other.is_empty() {
            let other = run(plan, &plan.other, &files, plan.limit())?;
            if other.hash != ran.hash {
                failure = Some(difference(&ran, &other));
            }
        }
        let took = ran.took;
        let (mut tried, mut stable) = (count, true);
        if let Some(whole) = &failure {
            // A program that says which input it reads has one suspect. Those before it were read, and
            // those after it get their turn in the next batch.
            let last = reading(&ran.output, &files);
            tried = last.map_or(count, |n| n + 1);
            let signature = plan.signature(whole);
            if last.is_some() && known.get(&signature).is_some_and(|seen| *seen >= SAME) {
                *counts.entry(whole.kind.name()).or_default() += 1;
            } else {
                let mut found = false;
                for n in last.into_iter().chain((0..tried).filter(|n| Some(*n) != last)) {
                    if found && last.is_some() {
                        break;
                    }
                    let bytes = &inputs[n];
                    let (ran, failure) = plan.one(name_of(number + n as u64), bytes)?;
                    let Some(failure) = failure else { continue };
                    found = true;
                    *counts.entry(failure.kind.name()).or_default() += 1;
                    let seen = known.entry(plan.signature(&failure)).or_default();
                    *seen += 1;
                    if *seen > SAME {
                        continue;
                    }
                    let input = number + n as u64;
                    let kept = format!("m-{input}");
                    let write =
                        |name: String, bytes: &[u8]| put(&plan.out.join(name), bytes).map_err(|e| format!("{kept}: {e}"));
                    write(kept.clone(), bytes)?;
                    write(format!("{kept}.output"), ran.output.as_bytes())?;
                    tell("found", &input.to_string(), plan, &ran, Some(&failure), &kept);
                }
                // It took several inputs together, which nobody could repeat.
                stable = found;
                unstable += u64::from(!found);
            }
        }
        number += tried as u64;
        done += tried as u64;
        if (failure.is_some() && tried == count) || !stable || took > enough_work * 2 {
            batch = (batch / 2).max(1);
        } else if took < enough_work {
            batch = (batch * 2).min(plan.batch);
        }
        if said.elapsed() > Duration::from_millis(500) {
            said = Instant::now();
            progress(number, done, unstable, &counts);
        }
        if known.len() >= MOST {
            break "failures";
        }
    };
    progress(number, done, unstable, &counts);
    say(&["end", why]);
    Ok(())
}

/// Make the one file smaller, and closer to a valid one, while it still fails in the same way.
fn minimize(plan: &Plan) -> Result<(), String> {
    let file = plan.files.first().ok_or("there is no input to make smaller")?;
    let mut best = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let end = Instant::now() + Duration::from_secs(plan.seconds.max(1));
    let mut tried = 0;
    let mut fails = |bytes: &[u8]| -> Result<bool, String> {
        tried += 1;
        let (_, failure) = plan.one(plan.file_names.get(&0), bytes)?;
        Ok(failure.is_some_and(|f| failure::same(&plan.signature(&f), &plan.signature)))
    };
    if !fails(&best)? {
        say(&["end", "gone"]);
        return Ok(());
    }
    // A change to a valid file is understood at once when nothing else differs from that file.
    let same_length = bases(plan)?.into_iter().map(|b| b.bytes).filter(|b| b.len() == best.len());
    let differing = |base: &[u8], other: &[u8]| (0..base.len()).filter(|n| base[*n] != other[*n]).collect::<Vec<_>>();
    if let Some(base) = same_length.min_by_key(|b| differing(b, &best).len()) {
        let mut left = differing(&base, &best);
        let mut size = left.len().div_ceil(2);
        while size > 0 && Instant::now() < end {
            let mut at = 0;
            while at < left.len() && Instant::now() < end {
                let part = at..(at + size).min(left.len());
                let mut less = best.clone();
                left[part.clone()].iter().for_each(|n| less[*n] = base[*n]);
                if fails(&less)? {
                    best = less;
                    left.drain(part);
                } else {
                    at += size;
                }
            }
            size = if size == 1 { 0 } else { size.div_ceil(2) };
        }
    }
    let mut size = best.len().div_ceil(2);
    while size > 0 && Instant::now() < end {
        // From the end, where removing moves nothing else.
        let mut to = best.len();
        while to > 0 && Instant::now() < end {
            let from = to.saturating_sub(size);
            let less = [&best[..from], &best[to..]].concat();
            if fails(&less)? {
                best = less;
            }
            to = from.min(best.len());
        }
        size = if size == 1 { 0 } else { size.div_ceil(2) };
    }
    let out = plan.out.join("minimized");
    put(&out, &best).map_err(|e| format!("{}: {e}", out.display()))?;
    let (ran, failure) = plan.one(plan.file_names.get(&0), &best)?;
    put(&plan.out.join("minimized.output"), &ran.output).map_err(|e| e.to_string())?;
    tell("found", &tried.to_string(), plan, &ran, failure.as_ref(), "minimized");
    say(&["end", if Instant::now() < end { "done" } else { "time" }]);
    Ok(())
}

