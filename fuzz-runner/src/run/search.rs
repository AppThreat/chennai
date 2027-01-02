//! The search for inputs that reach new code, with a program that says which code each input reached.
//!
//! The program is a driver of chennai for one language. It is started once with `--serve` and gets the
//! path of an input on each line of its standard input. It answers into the pipe that `CHENNAI_ANSWERS`
//! names, one line for each input with tabs between the parts: `ok` and the places in the code that it
//! reached for the first time, or `fail`, a word for the way in which it failed, and the places. The
//! first line is `ready`, or `no` and the reason. A program that ends or takes too long is started again.

use super::{Kept, MOST, MUCH, Plan, SAME, bases, canary, held_kb, nonblocking, put, take};
use chennai_fuzz::mutate::mutate;
use chennai_fuzz::rng::Rng;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStderr, Command, Stdio};
use std::time::{Duration, Instant};

/// The most of an input, and of one that is kept to start from.
const LONGEST: usize = 1 << 20;
const TO_START_FROM: usize = 64 << 10;
/// How long a program may take until it is ready.
const START: Duration = Duration::from_secs(60);
const ANSWERS: &str = "/tmp/.chennai/answers";

/// What does harm where a program takes its input for a path, a command, an option, a host or an object.
const DANGEROUS: &[&str] = &[
    "/chennai-mark", "/tmp/chennai-mark", "../../../../../../../../../../tmp/chennai-mark", "$(chennai-mark)", "`chennai-mark`",
    ";chennai-mark;", "|chennai-mark", "&chennai-mark&", "\nchennai-mark\n", "';chennai-mark;'", "\";chennai-mark;\"", "--chennai-mark=1",
    "https://chennai-mark.invalid/", "file:///chennai-mark", "chennai-mark", "!!python/object/apply:os.system [chennai-mark]",
    "cos\nsystem\n(S'chennai-mark'\ntR.", "<!DOCTYPE a [<!ENTITY b SYSTEM \"file:///tmp/chennai-mark\">]><a>&b;</a>", "#{`chennai-mark`}",
    "${jndi:ldap://chennai-mark.invalid/a}", "__proto__", "constructor", "\0", "\u{feff}", "\u{2028}", "\r\n", "9007199254740993", "-1", "0",
    "1e999", "NaN", "null", "None", "true", "[]", "{}", "\"\"", "%s%n", "٣", "\u{fffd}", "ß",
];

/// The texts that the code of the project compares its input with.
fn words(root: &Path, endings: &[String]) -> Vec<Vec<u8>> {
    let mut out: BTreeSet<Vec<u8>> = BTreeSet::new();
    let (mut open, mut left) = (vec![root.to_path_buf()], 16usize << 20);
    while let Some(folder) = open.pop() {
        let mut there: Vec<PathBuf> = fs::read_dir(folder).into_iter().flatten().flatten().map(|e| e.path()).collect();
        there.sort();
        for path in there {
            let Ok(metadata) = path.symlink_metadata() else { continue };
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if metadata.is_dir() {
                if !name.starts_with('.') && !matches!(name, "vendor" | "node_modules" | "test" | "tests" | "target" | "build" | "obj" | "bin") {
                    open.push(path);
                }
                continue;
            }
            if !metadata.is_file() || metadata.len() > 1 << 20 || !endings.iter().any(|e| name.ends_with(e.as_str())) {
                continue;
            }
            let text = fs::read(&path).unwrap_or_default();
            left = left.saturating_sub(text.len());
            quoted(&text, &mut out);
            if left == 0 || out.len() > 4000 {
                return out.into_iter().collect();
            }
        }
    }
    out.into_iter().collect()
}

/// The short texts between quotes, each on one line.
fn quoted(text: &[u8], out: &mut BTreeSet<Vec<u8>>) {
    for line in text.split(|b| *b == b'\n') {
        let mut at = 0;
        while let Some(start) = line[at..].iter().position(|b| matches!(b, b'"' | b'\'')).map(|n| at + n) {
            let Some(length) = line[start + 1..].iter().position(|b| *b == line[start]) else { break };
            let word = &line[start + 1..start + 1 + length];
            if (1..=40).contains(&length) && !word.contains(&b'\\') {
                out.insert(word.to_vec());
            }
            at = start + length + 2;
        }
    }
}

/// How one input went.
struct Went {
    /// In which way it failed.
    failed: Option<String>,
    places: Vec<String>,
    took: Duration,
}

/// The program, as long as it runs.
struct Server {
    child: Child,
    input: ChildStdin,
    errors: ChildStderr,
    said: Kept,
    answers: fs::File,
    /// What was read of the answers and is no whole line yet.
    rest: Vec<u8>,
}

enum Answer {
    Line(String),
    Ended,
    Late,
    Large,
}

impl Server {
    fn start(plan: &Plan) -> Result<Server, String> {
        let pipe = CString::new(ANSWERS).expect("the path has no zero");
        fs::create_dir_all("/tmp/.chennai").map_err(|e| e.to_string())?;
        let _ = fs::remove_file(ANSWERS);
        // SAFETY: the path ends with a zero.
        if unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) } != 0 {
            return Err(format!("{ANSWERS}: {}", std::io::Error::last_os_error()));
        }
        // For both, so that opening does not wait for the other side.
        let answers = fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK).open(ANSWERS).map_err(|e| e.to_string())?;
        let mut command = Command::new(&plan.command[0]);
        command.args(plan.command[1..].iter().filter(|a| *a != "{files}")).arg("--serve");
        command.env("CHENNAI_ANSWERS", ANSWERS).env("CHENNAI_INPUT_MS", plan.input_ms.to_string()).env("PATH", canary::path());
        command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped());
        if let Some(dir) = &plan.directory {
            command.current_dir(dir);
        }
        // SAFETY: setsid and setrlimit can be called between fork and exec.
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                for (what, to) in [(libc::RLIMIT_CORE, 0), (libc::RLIMIT_FSIZE, super::failure::MAX_FILE)] {
                    libc::setrlimit(what, &libc::rlimit { rlim_cur: to, rlim_max: to });
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|e| format!("{} cannot be started: {e}", plan.command[0]))?;
        let (input, errors) = (child.stdin.take().expect("it is piped"), child.stderr.take().expect("it is piped"));
        nonblocking(errors.as_raw_fd());
        let mut server = Server { child, input, errors, said: Kept::default(), answers, rest: Vec::new() };
        match server.answer(START, 0) {
            Answer::Line(line) if line == "ready" => Ok(server),
            other => {
                let why = if let Answer::Line(line) = other { line } else { server.said.text() };
                server.end();
                Err(format!("the harness was not loaded: {}", why.trim()))
            }
        }
    }

    fn end(&mut self) {
        super::end_all(self.child.id() as i32);
        let _ = self.child.wait();
    }

    /// Wait for the next line. `most_kb` is what the program may hold, or 0.
    fn answer(&mut self, limit: Duration, most_kb: u64) -> Answer {
        let (start, mut looked) = (Instant::now(), Instant::now());
        loop {
            if let Some(end) = self.rest.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.rest.drain(..=end).collect();
                return Answer::Line(String::from_utf8_lossy(&line[..end]).into_owned());
            }
            let mut fds = [
                libc::pollfd { fd: self.answers.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: self.errors.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            // SAFETY: both are open for as long as `self`.
            unsafe { libc::poll(fds.as_mut_ptr(), 2, 10) };
            let (rest, said) = (&mut self.rest, &mut self.said);
            take(&mut self.errors, |b| said.add(b));
            let before = rest.len();
            take(&mut self.answers, |b| rest.extend_from_slice(b));
            if rest.len() > before {
                continue;
            }
            if !matches!(self.child.try_wait(), Ok(None)) {
                return Answer::Ended;
            }
            if start.elapsed() > limit {
                return Answer::Late;
            }
            if most_kb > 0 && looked.elapsed() > Duration::from_millis(20) {
                looked = Instant::now();
                if held_kb(self.child.id() as i32) > most_kb {
                    return Answer::Large;
                }
            }
        }
    }
}

struct Search<'a> {
    plan: &'a Plan,
    server: Option<Server>,
    /// Where the last input is.
    last: PathBuf,
    count: u64,
    hangs: usize,
    /// The longest that an input took which came to an end.
    slowest: Duration,
    seen: HashSet<String>,
    ways: BTreeMap<String, usize>,
}

impl Search<'_> {
    fn run(&mut self, name: &str, bytes: &[u8]) -> Result<Went, String> {
        self.count += 1;
        let ending = &self.plan.ending;
        let name = if !name.is_empty() && name.ends_with(ending.as_str()) { name.to_string() } else { format!("input{ending}") };
        let path = self.plan.inputs.join(name);
        if self.last != path {
            let _ = fs::remove_file(&self.last);
            self.last.clone_from(&path);
        }
        put(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        let server = match &mut self.server {
            Some(server) => server,
            none => none.insert(Server::start(self.plan)?),
        };
        // Where hangs are known, waiting as long for each further one would take most of the time. What takes
        // many times as long as the slowest input that ended is taken for one more of them.
        let most = Duration::from_millis(self.plan.input_ms);
        let limit = if self.hangs < SAME { most } else { (self.slowest * 10).clamp(most / 20, most / 4) };
        let start = Instant::now();
        let asked = writeln!(server.input, "{}", path.display()).and_then(|()| server.input.flush());
        let answer = if asked.is_ok() { server.answer(limit, self.plan.most_kb) } else { Answer::Ended };
        let took = start.elapsed();
        let way = match answer {
            Answer::Line(line) => {
                let mut parts = line.split('\t').map(String::from);
                let failed = (parts.next().as_deref() == Some("fail")).then(|| parts.next().unwrap_or_default());
                let failed = failed.or_else(|| canary::seen());
                self.slowest = self.slowest.max(took);
                let places = parts.take(100_000).filter(|p| self.seen.insert(p.clone())).collect();
                return Ok(Went { failed, places, took });
            }
            Answer::Ended => "ended",
            Answer::Large => "memory",
            Answer::Late => {
                self.hangs += 1;
                "hang"
            }
        };
        if let Some(mut server) = self.server.take() {
            server.end();
        }
        Ok(Went { failed: Some(way.into()), places: Vec::new(), took })
    }

    /// Run an input and keep it when it fails. Says whether it did, whether it reached new code, and the time.
    fn tried(&mut self, name: &str, bytes: &[u8]) -> Result<(bool, bool, Duration), String> {
        let went = self.run(name, bytes)?;
        if let Some(way) = &went.failed {
            let number = self.ways.len();
            let times = self.ways.entry(way.clone()).or_default();
            *times += 1;
            if *times <= SAME {
                let suffix = if name.is_empty() { String::new() } else { format!("~{name}") };
                let to = self.plan.out.join("failed").join(format!("f{number}-{}-{times}{suffix}", self.count));
                put(&to, bytes).map_err(|e| format!("{}: {e}", to.display()))?;
            }
        }
        Ok((went.failed.is_some(), !went.places.is_empty(), went.took))
    }
}

fn is_word(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || b"_.@/-".contains(b)
}

/// One to four changes that leave most of an input as it is, with the words of the project.
fn change(bytes: &[u8], all: &[(String, Vec<u8>)], known: &[Vec<u8>], rng: &mut Rng) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(out.len() + 1);
        let width = *rng.pick(&[4, 32, 256]);
        let to = (at + 1 + rng.below(width)).min(out.len());
        match rng.below(9) {
            0 => drop(out.drain(at..to)),
            1 => drop(out.splice(at..at, rng.pick(known).iter().copied())),
            2 => {
                // A word takes the place of a word.
                let Some(start) = out[at..].iter().position(is_word).map(|n| at + n) else { continue };
                let end = out[start..].iter().position(|b| !is_word(b)).map_or(out.len(), |n| start + n);
                let start = out[..start].iter().rposition(|b| !is_word(b)).map_or(0, |n| n + 1);
                drop(out.splice(start..end, rng.pick(known).iter().copied()));
            }
            3 => {
                let piece = out[at..to].to_vec();
                drop(out.splice(to..to, piece));
            }
            4 => {
                let (_, other) = rng.pick(all);
                let from = rng.below(other.len() + 1);
                let end = (from + 1 + rng.below(400)).min(other.len());
                drop(out.splice(at..at, other[from..end].iter().copied()));
            }
            5 => {
                let mut lines: Vec<&[u8]> = out.split(|b| *b == b'\n').collect();
                let line = rng.below(lines.len());
                if rng.below(2) == 0 {
                    lines.remove(line);
                } else {
                    lines.insert(rng.below(lines.len() + 1), lines[line]);
                }
                out = lines.join(&b'\n');
            }
            6 => out.insert(at, *rng.pick(b"{}[]()\"'<>,:=\n #\\/@-\t;|&")),
            7 if !out.is_empty() => {
                let at = at % out.len();
                out[at] = rng.draw() as u8;
            }
            _ => {
                let piece = if to > at { out[at..to].to_vec() } else { b"a".to_vec() };
                let times = *rng.pick(&[2, 30, 1000]) / piece.len().min(8);
                drop(out.splice(at..at, piece.repeat(times.max(1))));
            }
        }
        out.truncate(LONGEST);
    }
    out
}

/// A part of an input many times over. The time has to grow with the length and not faster.
fn stretch(search: &mut Search<'_>, all: &[(String, Vec<u8>)], known: &[Vec<u8>], rng: &mut Rng, end: Instant) -> Result<(), String> {
    let (name, bytes) = rng.pick(all).clone();
    let at = rng.below(bytes.len() + 1);
    let width = *rng.pick(&[2, 12, 80]);
    let to = (at + 1 + rng.below(width)).min(bytes.len());
    let mut unit = if rng.below(3) > 0 { bytes[at..to].to_vec() } else { rng.pick(known).clone() };
    if unit.is_empty() {
        unit.push(*rng.pick(b" a([\n<\\/.0"));
    }
    let after: &[u8] = match rng.below(3) {
        0 => &bytes[at..],
        1 => b"\0",
        _ => b"",
    };
    let room = LONGEST - (at + after.len()).min(LONGEST);
    if room < LONGEST / 2 {
        return Ok(());
    }
    let of = |size: usize| [&bytes[..at], &unit.repeat(size.min(room) / unit.len()), after].concat();
    let mut size = 8 << 10;
    let (failed, _, mut last) = search.tried(&name, &of(size))?;
    // Four times the length in more than seven times the time is worth following to the end.
    while !failed && size < LONGEST / 2 && last > Duration::from_millis(1) && Instant::now() < end {
        size *= 4;
        let (failed, _, took) = search.tried(&name, &of(size))?;
        if failed || (took < last * 7 && took < Duration::from_millis(search.plan.input_ms / 4)) {
            break;
        }
        last = took;
    }
    Ok(())
}

/// Some lines over and over, where each copy has a name of its own and refers to the one before more than
/// once: `class b1(b0, b0)`. What follows such names without remembering them does twice the work, or four
/// times, with each layer.
struct Layers {
    before: Vec<u8>,
    lines: Vec<u8>,
    after: Vec<u8>,
    name: Vec<u8>,
    other: Vec<u8>,
    between: &'static [u8],
    times: usize,
}

fn is_name(word: &[u8]) -> bool {
    !word.is_empty() && !word[0].is_ascii_digit() && word.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// `text` with `to` in the place of each whole word `from`.
fn renamed(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let part = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    text.chunk_by(|a, b| part(a) == part(b)).flat_map(|w| if w == from { to } else { w }).copied().collect()
}

impl Layers {
    fn of(bytes: &[u8], rng: &mut Rng) -> Option<Layers> {
        let all: Vec<&[u8]> = bytes.split_inclusive(|b| *b == b'\n').collect();
        let from = rng.below(all.len().max(1));
        let to = (from + 1 + rng.below(3)).min(all.len());
        let lines = all.get(from..to)?.concat();
        let part = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        let words: Vec<&[u8]> = lines.chunk_by(|a, b| part(a) == part(b)).filter(|w| is_name(w)).collect();
        if words.is_empty() || lines.len() > 400 {
            return None;
        }
        let (name, other) = (rng.pick(&words).to_vec(), rng.pick(&words).to_vec());
        Some(Layers {
            before: all[..from].concat(),
            after: all[to..].concat(),
            between: *rng.pick::<&[u8]>(&[b", ", b", ", b" ", b" + ", b" | ", b"\n"]),
            times: 2 + rng.below(3),
            name,
            other,
            lines,
        })
    }

    fn deep(&self, count: usize) -> Vec<u8> {
        let name = |n: usize| [&self.name[..], format!("{n}").as_bytes()].concat();
        let mut out = [&self.before[..], &self.lines].concat();
        for n in 1..=count {
            let last = if n == 1 { self.name.clone() } else { name(n - 1) };
            let refers = vec![last; self.times].join(self.between);
            // A line that names only itself gets what it refers to after its name.
            let layer = if self.name == self.other {
                renamed(&self.lines, &self.name, &[&name(n)[..], self.between, &refers].concat())
            } else {
                // Each word by itself, so that one is not taken for the other.
                let layer = renamed(&self.lines, &self.other, b"\x01");
                let layer = renamed(&layer, &self.name, &name(n));
                let at = layer.iter().position(|b| *b == 1).unwrap_or(layer.len());
                let rest: Vec<u8> = layer[at..].iter().flat_map(|b| if *b == 1 { self.other.clone() } else { vec![*b] }).skip(self.other.len()).collect();
                [&layer[..at], &refers, &rest].concat()
            };
            out.extend(layer);
        }
        out.extend(renamed(&self.after, &self.name, &name(count)));
        out
    }
}

/// More layers have to take more time in the same measure, and not many times as much.
fn layer(search: &mut Search<'_>, all: &[(String, Vec<u8>)], rng: &mut Rng, end: Instant) -> Result<(), String> {
    let (name, bytes) = rng.pick(all).clone();
    let Some(layers) = Layers::of(&bytes, rng) else { return Ok(()) };
    let (mut failed, _, mut last) = search.tried(&name, &layers.deep(5))?;
    for count in [9, 13, 17, 21, 25] {
        let input = layers.deep(count);
        if failed || input.len() > LONGEST || Instant::now() > end {
            break;
        }
        let took;
        (failed, _, took) = search.tried(&name, &input)?;
        if took < last * 3 {
            break;
        }
        last = took;
    }
    Ok(())
}

pub fn search(plan: &Plan) -> Result<(), String> {
    let end = Instant::now() + Duration::from_secs(plan.seconds);
    for folder in ["failed", "corpus"] {
        fs::create_dir_all(plan.out.join(folder)).map_err(|e| e.to_string())?;
    }
    let maps = bases(plan)?;
    let names = |n: usize| plan.base_names.get(&n).cloned().unwrap_or_default();
    let mut all: Vec<(String, Vec<u8>)> = maps.iter().enumerate().map(|(n, b)| (names(n), b.bytes.clone())).filter(|(_, b)| b.len() <= LONGEST).collect();
    if all.is_empty() {
        all.push((String::new(), b"{}".to_vec()));
    }
    let mut known: Vec<Vec<u8>> = DANGEROUS.iter().map(|d| d.as_bytes().to_vec()).collect();
    for root in &plan.words {
        known.extend(words(root, &plan.word_endings));
    }
    let mut search =
        Search { plan, server: None, last: PathBuf::new(), count: 0, hangs: 0, slowest: Duration::ZERO, seen: HashSet::new(), ways: BTreeMap::new() };
    let first = all.len();
    for (name, bytes) in all.clone() {
        search.tried(&name, &bytes)?;
    }
    let mut dearest = 0.0;
    let mut told = Instant::now();
    let mut number = 0u64;
    while Instant::now() < end && search.ways.len() < MOST {
        number += 1;
        let mut rng = Rng::of(plan.seed ^ 0x7365_6172_6368, number);
        if rng.below(12) == 0 {
            stretch(&mut search, &all, &known, &mut rng, end)?;
        } else if rng.below(12) == 0 {
            layer(&mut search, &all, &mut rng, end)?;
        } else {
            let (name, bytes) = if rng.below(4) == 0 && !maps.is_empty() {
                // The changes to numbers, which know the fields that the generator named.
                let base = chennai_fuzz::mutate::base_of(maps.len(), plan.seed, number);
                (names(base), mutate(&maps, plan.seed, number))
            } else {
                // Half of the time one that was found lately.
                let recent = all.len() > 20 && rng.below(2) == 0;
                let (name, bytes) = rng.pick(if recent { &all[all.len() - 20..] } else { &all });
                (name.clone(), change(bytes, &all, &known, &mut rng))
            };
            let (failed, new, took) = search.tried(&name, &bytes)?;
            // One that takes much longer for its size is worth going on with, though it reaches nothing new.
            let cost = took.as_secs_f64() / (bytes.len() + 200) as f64;
            let costly = took > Duration::from_millis(3) && cost > 2.0 * dearest;
            dearest = if costly { cost } else { dearest };
            if (new || costly) && !failed && bytes.len() < TO_START_FROM && all.len() < first + MUCH {
                all.push((name, bytes));
            }
        }
        if told.elapsed() > Duration::from_secs(1) {
            told = Instant::now();
            println!("#{} cov: {} corp: {}", search.count, search.seen.len(), all.len());
        }
    }
    if let Some(mut server) = search.server.take() {
        server.end();
    }
    println!("#{} cov: {} corp: {}", search.count, search.seen.len(), all.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layers_refer_to_the_one_before_more_than_once() {
        let text = b"import x\nclass B(A): pass\nuse(B)\n";
        let of = |n: u64| Layers::of(text, &mut Rng::of(3, n));
        let found = (0..5000).filter_map(of).find(|l| l.lines == b"class B(A): pass\n" && l.name == b"B" && l.other == b"A" && l.between == b", " && l.times == 2);
        let out = String::from_utf8(found.expect("a combination of two words comes up").deep(2)).unwrap();
        assert_eq!(out, "import x\nclass B(A): pass\nclass B1(B, B): pass\nclass B2(B1, B1): pass\nuse(B2)\n");
    }

    #[test]
    fn words_of_the_project_are_the_short_texts_in_quotes() {
        let dir = std::env::temp_dir().join(format!("chennai-words-{}", std::process::id()));
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(dir.join("a.py"), "if a == \"magic\": b = 'x y' # don't\nc = \"open\nd = \"a\\n\"").unwrap();
        fs::write(dir.join("tests/b.py"), "\"of a test\"").unwrap();
        fs::write(dir.join("c.txt"), "\"no code\"").unwrap();
        let found = words(&dir, &[".py".into()]);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found, [b"magic".to_vec(), b"x y".to_vec()]);
    }

    #[test]
    fn changes_are_made_again_from_the_seed_and_never_too_long() {
        let all = vec![(String::new(), b"name = 1\nother = two\n".to_vec()), (String::new(), Vec::new())];
        let known = vec![b"word".to_vec()];
        let of = |seed: u64| (0..3000).map(|n| change(&all[n as usize % 2].1, &all, &known, &mut Rng::of(seed, n))).collect::<Vec<_>>();
        let one = of(1);
        assert_eq!(one, of(1));
        assert!(one.iter().any(|o| o.starts_with(b"word = 1")) && one.iter().all(|o| o.len() <= LONGEST));
    }
}
