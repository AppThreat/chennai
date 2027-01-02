//! How a run failed, read from its end and from what it printed.
//!
//! What a program prints is the word of that program. It decides which failures are counted as one and
//! which line a report names, and nothing else.

/// The end of a process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ended {
    pub exit: Option<i32>,
    pub signal: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Ended by a signal, without a report of its own.
    Crash,
    Panic,
    Sanitizer,
    Hang,
    Memory,
    /// It wrote more to the disk than a program may here.
    Writes,
    /// A condition that the harness checks did not hold.
    Check,
    /// Valid records are missing from a result that the program calls a success.
    LostResult,
    /// Two programs, or two versions of one, give different results.
    Difference,
}

impl Kind {
    pub const ALL: [Kind; 9] = [
        Kind::Crash,
        Kind::Panic,
        Kind::Sanitizer,
        Kind::Hang,
        Kind::Memory,
        Kind::Writes,
        Kind::Check,
        Kind::LostResult,
        Kind::Difference,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Crash => "crash",
            Kind::Panic => "panic",
            Kind::Sanitizer => "sanitizer",
            Kind::Hang => "hang",
            Kind::Memory => "memory",
            Kind::Writes => "writes",
            Kind::Check => "check",
            Kind::LostResult => "lost_result",
            Kind::Difference => "difference",
        }
    }

    pub fn parse(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == name)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frame {
    pub function: String,
    pub file: String,
    pub line: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub kind: Kind,
    /// One line, in the words of the program where it has some.
    pub summary: String,
    /// The innermost first.
    pub frames: Vec<Frame>,
}

/// Whether two signatures are of one failure, for the same input. A program that hangs does not always
/// get to say where it is.
pub fn same(one: &str, other: &str) -> bool {
    let nameless = |s: &str| s == "hang||";
    // How a program ends that fills its memory is up to the moment: by itself, by the limit or by the system.
    let filled = |s: &str| s.starts_with("memory|");
    let placed = |s: &str| !s.ends_with('|');
    one == other
        || (one.starts_with("hang|") && other.starts_with("hang|") && (nameless(one) || nameless(other)))
        || (filled(one) && filled(other) && !(placed(one) && placed(other)))
}

/// The last line that a driver of chennai prints about a defect.
const DRIVER: &str = "chennai driver";
const MAX_FRAMES: usize = 64;
const MAX_SUMMARY: usize = 300;
/// The frames that tell failures apart.
const TELLING: usize = 3;

fn cut(text: &str) -> String {
    text.trim().chars().take(MAX_SUMMARY).collect()
}

/// The largest file that a program may write. None of the inputs comes near it.
pub const MAX_FILE: u64 = 64 << 20;
const LARGE_FILE: &str = "made a file larger than 64 MB";
const FULL_DISK: &str = "filled the space that it may write to";

/// What a failed write says of the limits here. Most programs get an error and not the signal.
fn limit_of_writes(summary: &str) -> Option<&'static str> {
    let has = |words: &[&str]| words.iter().any(|w| summary.contains(w));
    if has(&["EFBIG", "Errno 27]", "(os error 27)", "IOException: File too large"]) {
        Some(LARGE_FILE)
    } else if has(&["ENOSPC", "Errno 28]", "(os error 28)", "No space left on device", "no space left on device"]) {
        Some(FULL_DISK)
    } else {
        None
    }
}

fn signal_name(signal: i32) -> String {
    match signal {
        4 => "SIGILL".into(),
        5 => "SIGTRAP".into(),
        6 => "SIGABRT".into(),
        7 => "SIGBUS".into(),
        8 => "SIGFPE".into(),
        9 => "SIGKILL".into(),
        11 => "SIGSEGV".into(),
        24 => "SIGXCPU".into(),
        31 => "SIGSYS".into(),
        n => format!("signal {n}"),
    }
}

/// How the run failed, or `None` when it did not. An error that the program reports with an exit status
/// of its own is an answer and no failure.
pub fn read(output: &str, ended: Ended) -> Option<Failure> {
    let failure = first(output, ended)?;
    // A check of the harness speaks of the result, so it stays one.
    match limit_of_writes(&failure.summary).filter(|_| matches!(failure.kind, Kind::Panic | Kind::Crash)) {
        Some(what) => Some(Failure { kind: Kind::Writes, summary: what.into(), frames: failure.frames }),
        None => Some(failure),
    }
}

fn first(output: &str, ended: Ended) -> Option<Failure> {
    let lines: Vec<&str> = output.lines().collect();
    let found = |kind, summary: &str, frames| Some(Failure { kind, summary: cut(summary), frames });
    for (at, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let rest = &lines[at..];
        if let Some((_, what)) = line.split_once("ERROR: AddressSanitizer: ") {
            let class = what.split_whitespace().next().unwrap_or(what);
            let kind = if what.starts_with("requested allocation size") || what.starts_with("allocator is out of memory") {
                Kind::Memory
            } else if class == "ABRT" {
                // The program ended itself, as a failed assertion does.
                Kind::Crash
            } else {
                Kind::Sanitizer
            };
            let access = rest.iter().take(4).find_map(|l| {
                let l = l.trim();
                let of = l.find(" of size ").filter(|_| l.starts_with("READ") || l.starts_with("WRITE"))?;
                Some(format!(", {}", l[..(of + 9 + l[of + 9..].find(' ').unwrap_or(l.len() - of - 9)).min(l.len())].trim()))
            });
            let zero = rest.iter().take(8).any(|l| l.contains("address points to the zero page"));
            let summary = match class {
                "requested" | "allocator" => what.to_string(),
                "SEGV" if zero => "SEGV at an address near zero".into(),
                class => format!("{class}{}", access.unwrap_or_default()),
            };
            return found(kind, &format!("AddressSanitizer: {summary}"), native_frames(rest));
        }
        // Go says `panic: runtime error:`, which names no place.
        if let Some((place, what)) = line.split_once(": runtime error: ")
            && let Some((file, line)) = place_of(place)
        {
            let mut frames = native_frames(rest);
            if frames.is_empty() {
                frames.push(Frame { function: String::new(), file, line });
            }
            return found(Kind::Sanitizer, &format!("UndefinedBehaviorSanitizer: {what}"), frames);
        }
        if let Some((_, what)) = line.split_once("ERROR: libFuzzer: ") {
            let kind = match what {
                w if w.starts_with("timeout") => Kind::Hang,
                w if w.starts_with("out-of-memory") => Kind::Memory,
                _ => Kind::Crash,
            };
            // A panic that came before says more.
            return found(kind, &format!("libFuzzer: {what}"), native_frames(rest));
        }
        if trimmed.starts_with("thread '") && trimmed.contains("' has overflowed its stack") {
            return found(Kind::Panic, "stack overflow", native_frames(rest));
        }
        if let Some(what) = trimmed.strip_prefix("memory allocation of ").filter(|w| w.contains("bytes failed")) {
            return found(Kind::Memory, &format!("memory allocation of {what}"), rust_frames(rest));
        }
        if trimmed.starts_with("thread '") && trimmed.contains(" panicked at ") {
            return Some(rust_panic(trimmed, rest));
        }
        // A harness that checks something says so, in any language.
        if let Some(what) = trimmed.strip_prefix("Uncaught ").unwrap_or(trimmed).strip_prefix("CHECK FAILED: ")
            && ended.exit != Some(0)
        {
            return found(Kind::Check, what, node_frames(&rest[1..]));
        }
        if trimmed.starts_with("FATAL ERROR: ") && trimmed.contains("JavaScript heap out of memory") {
            return found(Kind::Memory, "JavaScript heap out of memory", Vec::new());
        }
        if let Some(what) = node_defect(trimmed)
            && rest.iter().any(|l| l.starts_with("Node.js v"))
        {
            return found(Kind::Panic, what, node_frames(&rest[1..]));
        }
        // A driver of chennai for another language has decided already that it is a defect.
        if let Some(what) = trimmed.strip_prefix("Uncaught ")
            && rest.iter().any(|l| l.trim_end() == DRIVER)
        {
            let class = what.split([':', ' ']).next().unwrap_or(what);
            let memory = ["MemoryError", "OutOfMemoryError", "OutOfMemoryException"].iter().any(|e| class.ends_with(e));
            return found(if memory { Kind::Memory } else { Kind::Panic }, what, node_frames(&rest[1..]));
        }
        if let Some(what) = trimmed.strip_prefix("Fatal Python error: ") {
            return found(Kind::Crash, what, python_frames(rest));
        }
        // .NET ends the program itself, and names no files.
        if trimmed == "Stack overflow." {
            return found(Kind::Panic, "stack overflow", node_frames(&rest[1..]));
        }
        let go = trimmed.strip_prefix("panic: ").map(|w| (Kind::Panic, w)).or_else(|| {
            trimmed.strip_prefix("fatal error: ").map(|w| {
                (if w.contains("out of memory") || w.contains("cannot allocate memory") { Kind::Memory } else { Kind::Panic }, w)
            })
        });
        if let Some((kind, what)) = go
            && rest.iter().any(|l| l.starts_with("goroutine ") || l.starts_with("runtime stack:"))
        {
            let what = what.split(" [recovered").next().unwrap_or(what);
            return found(kind, what, go_frames(rest));
        }
    }
    if ended.exit == Some(1)
        && let Some(at) = lines.iter().position(|l| l.trim_start().starts_with("--- FAIL: Fuzz"))
    {
        // `    x_test.go:12: message`, after the line that names the test.
        let said = lines[at + 1..].iter().map(|l| l.trim()).find(|l| l.contains("_test.go:"));
        // The file is not one of this test, such as one with other values. The test did not see it.
        if said.is_none() && lines[at + 1..].iter().any(|l| l.contains(": unmarshal: ")) {
            return None;
        }
        let (place, what) = said.and_then(|s| s.split_once(": ")).unwrap_or(("", "the fuzz test failed"));
        let frames = place_of(place).map(|(file, line)| Frame { function: String::new(), file, line });
        return found(Kind::Check, what, frames.into_iter().collect());
    }
    match ended.signal.or_else(|| ended.exit.filter(|e| (129..=159).contains(e)).map(|e| e - 128)) {
        // SIGXFSZ of Linux. Only a limit of the file size sends it, and the program did not cause the limit.
        Some(25) => found(Kind::Writes, LARGE_FILE, Vec::new()),
        Some(9) => found(Kind::Memory, "the system ended the program, as it does when memory runs out", Vec::new()),
        // Asked to end, which is not a defect.
        Some(1 | 2 | 15) | None => None,
        Some(signal) => found(Kind::Crash, &format!("ended by {}", signal_name(signal)), Vec::new()),
    }
}

fn rust_panic(first: &str, rest: &[&str]) -> Failure {
    let place = first.split(" panicked at ").nth(1).unwrap_or_default();
    // Before Rust 1.73 the message stood on the same line, in quotes.
    let (place, summary) = match place.strip_suffix(':') {
        Some(place) => (place, rest.get(1).copied().unwrap_or_default()),
        None => place.rsplit_once(", ").map_or((place, ""), |(what, place)| (place, what)),
    };
    let mut frames = rust_frames(rest);
    if let Some((file, line)) = place_of(place) {
        // The backtrace names the file with its folder, and the message need not.
        let known = frames.iter().position(|f| f.line == line && (f.file.ends_with(&file) || file.ends_with(&f.file)));
        match known {
            Some(at) => drop(frames.drain(..at)),
            None if file.starts_with("/rustc/") || file.contains("/library/") => {}
            None => frames.insert(0, Frame { function: String::new(), file, line }),
        }
    }
    Failure { kind: Kind::Panic, summary: cut(summary), frames }
}

/// `file:line` or `file:line:column`.
fn place_of(text: &str) -> Option<(String, Option<u32>)> {
    let text = text.trim().trim_end_matches(')').trim_end_matches(':');
    let mut parts = text.rsplitn(3, ':');
    let (last, before, first) = (parts.next()?, parts.next()?, parts.next());
    match (before.parse::<u32>(), first) {
        (Ok(line), Some(file)) if last.parse::<u32>().is_ok() => Some((file.to_string(), Some(line))),
        _ => {
            let line = last.parse().ok()?;
            let file = first.map_or_else(|| before.to_string(), |first| format!("{first}:{before}"));
            (!file.is_empty()).then_some((file, Some(line)))
        }
    }
}

/// `    #1 0x55d0 in parse /src/a.c:12:3`
fn native_frames(lines: &[&str]) -> Vec<Frame> {
    let mut out: Vec<Frame> = Vec::new();
    for line in lines {
        let Some(rest) = line.trim_start().strip_prefix('#') else {
            // The stack of the access comes first. Those of the allocation and the release follow it.
            if !out.is_empty() && (line.trim().is_empty() || line.contains("SUMMARY: ")) {
                break;
            }
            continue;
        };
        let Some((number, rest)) = rest.split_once(' ') else { continue };
        if number.parse::<u32>().is_err() {
            continue;
        }
        if number == "0" && !out.is_empty() {
            break;
        }
        let Some((_, named)) = rest.split_once(" in ") else { continue };
        let (function, place) = named.rsplit_once(' ').unwrap_or((named, ""));
        let (file, line) = place_of(place).unwrap_or_default();
        out.push(Frame { function: without_hash(function), file, line });
        if out.len() == MAX_FRAMES {
            break;
        }
    }
    out
}

/// A number and a function on one line, and ` at file:line:column` on the next.
fn rust_frames(lines: &[&str]) -> Vec<Frame> {
    let Some(at) = lines.iter().position(|l| l.trim() == "stack backtrace:") else { return Vec::new() };
    let mut out: Vec<Frame> = Vec::new();
    for line in &lines[at + 1..] {
        let line = line.trim();
        if let Some(place) = line.strip_prefix("at ") {
            if let (Some(frame), Some((file, line))) = (out.last_mut(), place_of(place)) {
                (frame.file, frame.line) = (file.trim_start_matches("./").to_string(), line);
            }
        } else if let Some((_, function)) = line.split_once(": ").filter(|(n, _)| n.parse::<u32>().is_ok()) {
            if out.len() == MAX_FRAMES {
                break;
            }
            let function = function.split_once(" - ").filter(|(a, _)| a.starts_with("0x")).map_or(function, |(_, f)| f);
            out.push(Frame { function: without_hash(function), ..Default::default() });
        } else {
            break;
        }
    }
    out
}

fn without_hash(function: &str) -> String {
    let hash = |h: &str| h.len() == 17 && h.starts_with('h') && h[1..].bytes().all(|b| b.is_ascii_hexdigit());
    match function.rsplit_once("::") {
        Some((name, last)) if hash(last) => name.to_string(),
        _ => function.to_string(),
    }
}

/// An error of JavaScript that no code throws on purpose about its input.
fn node_defect(line: &str) -> Option<&str> {
    let line = line.strip_prefix("Uncaught ").unwrap_or(line);
    let class = line.split([':', ' ']).next()?;
    let meant = !["TypeError", "RangeError", "ReferenceError", "EvalError", "InternalError", "AssertionError"].contains(&class);
    let full = line.starts_with("Error: EFBIG: ") || line.starts_with("Error: ENOSPC: ");
    (full || !meant && line.contains(": ")).then_some(line)
}

/// Lines such as `    at parse (file:///work/src/a.js:3:9)` and `    at async file:///work/src/a.js:3:9`.
pub fn node_frames(lines: &[&str]) -> Vec<Frame> {
    let mut out = Vec::new();
    for line in lines.iter().take_while(|l| l.trim_start().starts_with("at ")) {
        let line = line.trim_start().trim_start_matches("at ").trim_start_matches("async ");
        let (function, place) = match line.strip_suffix(')').and_then(|l| l.rsplit_once(" (")) {
            Some((function, place)) => (function, place),
            None => ("", line),
        };
        let (file, line) = place_of(place).unwrap_or_default();
        let file = file.trim_start_matches("file://").to_string();
        let function = if function.contains("<anonymous>") { "" } else { function };
        out.push(Frame { function: function.trim_start_matches("new ").to_string(), file, line });
        if out.len() == MAX_FRAMES {
            break;
        }
    }
    out
}

/// `  File "/work/src/a.py", line 3 in parse`, after a line that ends with `(most recent call first):`.
fn python_frames(lines: &[&str]) -> Vec<Frame> {
    let Some(at) = lines.iter().position(|l| l.ends_with("(most recent call first):")) else { return Vec::new() };
    let frame = |line: &&str| {
        let (file, rest) = line.trim_start().strip_prefix("File \"")?.split_once("\", line ")?;
        let (number, function) = rest.split_once(" in ")?;
        Some(Frame { function: function.to_string(), file: file.to_string(), line: number.parse().ok() })
    };
    lines[at + 1..].iter().map_while(frame).take(MAX_FRAMES).collect()
}

/// Where a program was when its time was up, as its driver or the runtime of its language says it.
pub fn asked(output: &str) -> Vec<Frame> {
    let Some(at) = output.rfind("Still running:\n") else {
        let lines: Vec<&str> = output.lines().collect();
        let last = lines.iter().rposition(|l| l.ends_with("(most recent call first):"));
        return last.map_or(Vec::new(), |at| python_frames(&lines[at..]));
    };
    node_frames(&output[at..].lines().skip(1).collect::<Vec<_>>())
}

/// Where a Go program is that was asked to stop: the goroutine that works, and then the one that the
/// program began with, which names the function that was entered. Those of Go itself are left out.
pub fn go_asked(output: &str) -> Vec<Frame> {
    let lines: Vec<&str> = output.lines().collect();
    let mut all: Vec<(bool, Vec<Frame>)> = Vec::new();
    for (at, line) in lines.iter().enumerate().filter(|(_, l)| l.starts_with("goroutine ")) {
        let frames = go_frames(&lines[at..]);
        if frames.iter().any(|f| !f.file.contains("/src/runtime/")) {
            let state = line.rsplit_once('[').map_or("", |(_, s)| s);
            all.push((["running", "runnable", "syscall"].iter().any(|s| state.starts_with(s)), frames));
        }
    }
    let busy = all.iter().position(|(busy, _)| *busy).filter(|at| *at > 0);
    let mut out = busy.map(|at| all[at].1.clone()).unwrap_or_default();
    out.extend(all.into_iter().next().map(|(_, frames)| frames).unwrap_or_default());
    out.truncate(MAX_FRAMES);
    out
}

/// The function with its arguments on one line, and the file on the next, which begins with a tab.
fn go_frames(lines: &[&str]) -> Vec<Frame> {
    let Some(at) = lines.iter().position(|l| l.starts_with("goroutine ")) else { return Vec::new() };
    let mut out = Vec::new();
    let mut function = None;
    for line in &lines[at + 1..] {
        if line.trim().is_empty() {
            break;
        }
        match line.strip_prefix('\t') {
            None => {
                let name = line.strip_prefix("created by ").map(|n| n.split(" in goroutine").next().unwrap_or(n));
                function = Some(name.unwrap_or_else(|| without_arguments(line)).to_string());
            }
            Some(place) => {
                let place = place.split(" +0x").next().unwrap_or(place);
                if let (Some(function), Some((file, line))) = (function.take(), place_of(place)) {
                    out.push(Frame { function, file, line });
                }
            }
        }
        if out.len() == MAX_FRAMES {
            break;
        }
    }
    out
}

/// `pkg.(*T).Read(0xc000, {0x1, 0x2})` without the last pair of parentheses.
fn without_arguments(call: &str) -> &str {
    let mut depth = 0;
    for (at, c) in call.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    return &call[..at];
                }
            }
            _ if depth == 0 => return call,
            _ => {}
        }
    }
    call
}

/// A summary without what differs from one input to the next.
fn general(summary: &str) -> String {
    let mut out = String::new();
    let mut in_number = false;
    for word in summary.split_inclusive(|c: char| !c.is_ascii_alphanumeric()) {
        let number = word.starts_with(|c: char| c.is_ascii_digit());
        if number {
            if !in_number {
                out.push('#');
            }
            out.extend(word.chars().last().filter(|c| !c.is_ascii_alphanumeric()));
        } else {
            out.push_str(word);
        }
        in_number = number && word.ends_with(|c: char| c.is_ascii_alphanumeric());
    }
    out
}

/// The words of a check of a harness, without the paths of this one input.
fn without_paths(summary: &str) -> String {
    let word = |word: &str| if word.contains(['/', '\\']) { "a path".to_string() } else { word.to_string() };
    summary.split_whitespace().map(word).collect::<Vec<_>>().join(" ")
}

impl Failure {
    /// The frames in code of the project, which `is_project` tells by the file.
    pub fn own<'a>(&'a self, is_project: impl Fn(&str) -> bool + 'a) -> impl Iterator<Item = &'a Frame> {
        self.frames.iter().filter(move |f| is_project(&f.file))
    }

    /// Whether the program was in a regular expression, by the innermost function.
    pub fn in_expression(&self) -> bool {
        let of = ["Regexp#", "String#match", "String#=~", "java.util.regex.", "System.Text.RegularExpressions."];
        let matches = |f: &Frame| {
            // In JavaScript it is a function without a file, and in Python one of the module `re`.
            (f.file.is_empty() && ["RegExp.", "String."].iter().any(|s| f.function.starts_with(s)))
                || ["/re/__init__.py", "/re.py", "/sre_compile.py"].iter().any(|e| f.file.ends_with(e))
                || of.iter().any(|s| f.function.starts_with(s))
        };
        self.frames.first().is_some_and(matches)
    }

    /// What is the same for two inputs that fail for one reason: the kind, and the innermost functions
    /// of the project. Without any the summary stands in, and it always does for a difference.
    pub fn signature(&self, is_project: impl Fn(&str) -> bool) -> String {
        // Where in its loop a program is when it is asked differs from one time to the next. The function
        // that the project was entered by does not.
        if self.kind == Kind::Hang {
            // A regular expression that does not end is at one place, and that place tells it apart.
            if self.in_expression()
                && let Some(frame) = self.own(&is_project).find(|f| !f.function.is_empty())
            {
                return format!("hang|expression|{}", frame.function);
            }
            let entry = self.own(is_project).filter(|f| !f.function.is_empty()).last();
            return format!("hang||{}", entry.map_or("", |f| f.function.as_str()));
        }
        let mut named: Vec<String> = Vec::new();
        for frame in self.own(is_project) {
            let name = if frame.function.is_empty() {
                format!("{}:{}", frame.file, frame.line.unwrap_or_default())
            } else {
                frame.function.clone()
            };
            // A function that calls itself is named once, however deep it got.
            if !named.contains(&name) {
                named.push(name);
            }
            if named.len() == TELLING {
                break;
            }
        }
        let class = match self.kind {
            Kind::Check => general(&without_paths(&self.summary)),
            _ => general(&self.summary),
        };
        let class = class.split(": \"").next().unwrap_or(&class);
        format!("{}|{}|{}", self.kind.name(), if named.is_empty() || self.frames.is_empty() { class } else { short(class) }, named.join("|"))
    }

    /// The weakness that fits the failure best.
    pub fn cwe(&self) -> &'static str {
        let what = self.summary.to_lowercase();
        let has = |words: &[&str]| words.iter().any(|w| what.contains(w));
        match self.kind {
            Kind::LostResult => return "CWE-755",
            Kind::Difference => return "CWE-436",
            Kind::Check if has(&[".prototype"]) => return "CWE-1321",
            Kind::Check if has(&["command run by a shell", "command executed", "names the program"]) => return "CWE-78",
            Kind::Check if has(&["is run as code"]) => return "CWE-94",
            Kind::Check if has(&["gives an option to the program"]) => return "CWE-88",
            Kind::Check if has(&["file outside of"]) => return "CWE-22",
            Kind::Check if has(&["names the host"]) => return "CWE-918",
            Kind::Check => return "CWE-20",
            Kind::Hang if has(&["regular expression"]) => return "CWE-1333",
            Kind::Hang => return "CWE-835",
            Kind::Writes => return "CWE-400",
            _ => {}
        }
        if has(&["stack overflow", "stack-overflow", "maximum call stack", "recursion depth", "stackoverflow", "stack level too deep"]) {
            "CWE-674"
        } else if self.kind == Kind::Memory || has(&["makeslice", "capacity overflow", "cap out of range", "invalid string length", "invalid array length", "allocation failed"]) {
            "CWE-789"
        } else if has(&["use-after"]) {
            "CWE-416"
        } else if has(&["double-free", "attempting double"]) {
            "CWE-415"
        } else if has(&["overflow, write", "underflow, write"]) {
            "CWE-787"
        } else if has(&["buffer-overflow", "buffer-underflow"]) {
            "CWE-125"
        } else if has(&["divide by zero", "division by zero", "divisor of zero", "/ by zero", "divided by 0", "dividebyzero", "modulo by zero"]) {
            "CWE-369"
        } else if has(&["nil pointer", "null pointer", "near zero", "nullpointer", "nullreference", "nonetype", " on null", "for nil"]) {
            "CWE-476"
        } else if has(&["out of range", "out of bounds", "slice index", "range end index", "range start index", "outofbounds", "outside the bounds", "argumentoutofrange"]) {
            "CWE-129"
        } else if has(&["overflow"]) {
            "CWE-190"
        } else if has(&["assert", "abrt"]) {
            "CWE-617"
        } else if matches!(self.kind, Kind::Panic) {
            "CWE-248"
        } else {
            "CWE-119"
        }
    }

    /// Whether memory was read or written where it must not be.
    pub fn corrupts_memory(&self) -> bool {
        matches!(self.cwe(), "CWE-416" | "CWE-415" | "CWE-787")
    }
}

/// The first words of a summary, which name the class of the failure where the place is known too.
fn short(class: &str) -> &str {
    let end = class.char_indices().filter(|(_, c)| matches!(c, ' ' | ',')).nth(3).map_or(class.len(), |(at, _)| at);
    &class[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXIT: Ended = Ended { exit: Some(2), signal: None };

    #[test]
    fn a_check_with_another_path_is_the_same_failure() {
        let check = |summary: &str| Failure { kind: Kind::Check, summary: summary.into(), frames: Vec::new() }.signature(|_| true);
        let leaves = check("the path ../../x.js escapes the package with .. (/tmp/inputs/i-0)");
        assert_eq!(leaves, check("the path ../../../mark/b2.js escapes the package with .. (/tmp/inputs/i-7)"));
        assert_ne!(leaves, check("the path /a.txt is absolute, not inside the package (/tmp/inputs/i-0)"));
        assert_ne!(check("Object.prototype gained a from /tmp/i"), check("Object.prototype.toString was overwritten from /tmp/i"));
    }

    #[test]
    fn a_file_that_a_go_fuzz_test_cannot_read_is_no_failure() {
        let ended = Ended { exit: Some(1), signal: None };
        let text = "--- FAIL: FuzzPair (0.00s)\n    \"testdata/fuzz/FuzzPair/s2\": unmarshal: unknown encoding version: {\nFAIL\n";
        assert!(read(text, ended).is_none());
        let text = "--- FAIL: FuzzPair (0.00s)\n    --- FAIL: FuzzPair/s2 (0.00s)\n        pair_test.go:12: not the same\nFAIL\n";
        assert_eq!(read(text, ended).unwrap().kind, Kind::Check);
    }

    fn own(file: &str) -> bool {
        file.starts_with("/work/src/")
    }

    #[test]
    fn a_panic_of_go() {
        let text = "panic: runtime error: index out of range [-1]\n\ngoroutine 1 [running]:\n\
                    github.com/k/rpmdb/pkg.(*PackageInfo).InstalledFileNames(0xc0001, {0x1, 0x2})\n\
                    \t/work/src/pkg/package.go:347 +0x1d4\nmain.main()\n\t/work/src/chennaifuzz/main.go:20 +0x85\nexit status 2\n";
        let failure = read(text, EXIT).unwrap();
        assert_eq!((failure.kind, failure.cwe()), (Kind::Panic, "CWE-129"));
        assert_eq!(failure.frames[0].function, "github.com/k/rpmdb/pkg.(*PackageInfo).InstalledFileNames");
        assert_eq!((failure.frames[0].file.as_str(), failure.frames[0].line), ("/work/src/pkg/package.go", Some(347)));
        // Another index is the same failure, and another function is not.
        let other = read(&text.replace("[-1]", "[77] with length 3"), EXIT).unwrap();
        assert_eq!(failure.signature(own), other.signature(own));
        let other = read(&text.replace("InstalledFileNames", "Files"), EXIT).unwrap();
        assert_ne!(failure.signature(own), other.signature(own));
    }

    #[test]
    fn a_go_program_that_hangs_says_where_it_works_and_where_it_was_entered() {
        let text = "SIGQUIT: quit\nPC=0x9 m=0\n\ngoroutine 0 gp=0x2 [idle]:\nruntime.futex(0x1)\n\t/usr/local/go/src/runtime/sys.s:665 +0x1c\n\n\
                    goroutine 1 gp=0x1 m=nil [chan receive]:\nruntime.gopark(0x1)\n\t/usr/local/go/src/runtime/proc.go:474 +0xb8\n\
                    app.ReadFile({0x1, 0x2})\n\t/work/src/app/app.go:16 +0x60 fp=0x12\n\n\
                    goroutine 6 gp=0x3 m=nil [runnable]:\ndb.slice(0x1)\n\t/work/src/db/db.go:40 +0x60\ncreated by db.Read in goroutine 1\n\t/work/src/db/db.go:67 +0x80\n";
        let frames = go_asked(text);
        assert_eq!(frames[0].function, "db.slice");
        let failure = Failure { kind: Kind::Hang, summary: String::new(), frames };
        assert_eq!(failure.signature(own), "hang||app.ReadFile");
        // The same when the first goroutine happens to be the one at work.
        let frames = go_asked(&text.replace("[chan receive]", "[running]").replace("[runnable]", "[chan send]"));
        assert_eq!(Failure { frames, ..failure }.signature(own), "hang||app.ReadFile");
        assert!(go_asked("goroutine [").is_empty());
    }

    #[test]
    fn a_panic_of_rust_in_another_thread_counts_though_the_program_ends_well() {
        let text = "\nthread '<unnamed>' (12) panicked at src/lib.rs:7:5:\nindex out of bounds: the len is 3 but the index is 9\n\
                    stack backtrace:\n   0: __rustc::rust_begin_unwind\n             at /rustc/abc/library/std/src/panicking.rs:689:5\n\
                    \x20  1: demo::parse::h0123456789abcdef\n             at /work/src/src/lib.rs:7:5\n\
                    \x20  2: chennai_harness::main\n             at ./main.rs:3:1\nnote: Some details are omitted\n";
        let failure = read(text, Ended { exit: Some(0), signal: None }).unwrap();
        assert_eq!((failure.kind, failure.cwe()), (Kind::Panic, "CWE-129"));
        assert_eq!(failure.frames[0], Frame { function: "demo::parse".into(), file: "/work/src/src/lib.rs".into(), line: Some(7) });
    }

    #[test]
    fn reports_of_sanitizers() {
        let text = "=================================================================\n\
                    ==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602 at pc 0x1 bp 0x2 sp 0x3\n\
                    WRITE of size 4 at 0x602 thread T0\n    #0 0x1 in memcpy (/usr/lib/libasan.so+0x1)\n\
                    \x20   #1 0x55 in parse /work/src/a.c:12:3\n    #2 0x56 in main /work/harness/h.c:9\n\n\
                    0x602 is located 0 bytes after 4-byte region\nallocated by thread T0 here:\n    #0 0x1 in malloc (/x)\n";
        let failure = read(text, Ended { exit: Some(1), signal: None }).unwrap();
        assert_eq!((failure.kind, failure.cwe(), failure.corrupts_memory()), (Kind::Sanitizer, "CWE-787", true));
        assert_eq!(failure.summary, "AddressSanitizer: heap-buffer-overflow, WRITE of size 4");
        assert_eq!(failure.frames.len(), 3);
        assert_eq!(failure.own(own).next().unwrap().line, Some(12));

        let text = "/work/src/a.c:4:9: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented\n\
                    \x20   #0 0x1 in total /work/src/a.c:4\n";
        let failure = read(text, Ended { exit: Some(1), signal: None }).unwrap();
        assert_eq!((failure.kind, failure.cwe()), (Kind::Sanitizer, "CWE-190"));
    }

    #[test]
    fn an_error_with_a_status_of_its_own_is_no_failure() {
        for exit in [0, 1, 2, 3, 101] {
            assert_eq!(read("error: bad header at 12\n", Ended { exit: Some(exit), signal: None }), None, "{exit}");
        }
        assert_eq!(read("panic: this is only text\n", EXIT), None);
        assert_eq!(read("", Ended { exit: None, signal: Some(15) }), None);
    }

    #[test]
    fn a_signal_is_a_crash_and_kill_means_memory() {
        let of = |exit, signal| read("", Ended { exit, signal }).unwrap();
        assert_eq!(of(None, Some(11)).summary, "ended by SIGSEGV");
        assert_eq!(of(Some(139), None).kind, Kind::Crash);
        assert_eq!(of(None, Some(9)).kind, Kind::Memory);
    }

    #[test]
    fn memory_that_fills_up_is_one_failure_however_it_ends() {
        let (held, heap) = ("memory|held # MB for an input of # bytes|", "memory|JavaScript heap out of memory|");
        assert!(same(held, heap) && same(held, "memory|java.lang.OutOfMemoryError|read"));
        assert!(!same("memory|a|read", "memory|a|write") && !same(held, "hang||") && !same(held, "panic|a|"));
    }

    #[test]
    fn a_write_past_the_limits_is_no_crash() {
        let signal = read("", Ended { exit: None, signal: Some(25) }).unwrap();
        assert_eq!((signal.kind, signal.cwe()), (Kind::Writes, "CWE-400"));
        assert_eq!(read("", Ended { exit: Some(153), signal: None }).unwrap(), signal);
        // What the drivers say, each in the words of its language.
        let of = |what: &str| read(&format!("Uncaught {what}\n    at unpack (/work/src/a.py:4)\n\nchennai driver\n"), Ended { exit: Some(70), signal: None }).unwrap();
        for what in ["OSError: [Errno 27] File too large", "Errno::EFBIG: File too large", "java.io.IOException: File too large", "System.IO.IOException: [Errno 27] The file is too large."] {
            let large = of(what);
            assert_eq!((large.kind, large.summary.as_str(), large.frames.len()), (Kind::Writes, LARGE_FILE, 1), "{what}");
        }
        assert_eq!(of("java.io.IOException: No space left on device").summary, FULL_DISK);
        let node = "Uncaught Error: EFBIG: file too large, write\n    at unpack (file:///work/src/a.js:4:3)\n\nNode.js v26.0.0\n";
        assert_eq!(read(node, Ended { exit: Some(70), signal: None }).unwrap().kind, Kind::Writes);
        // A limit of the reader itself is none of these.
        assert_eq!(of("IndexError: File too large").kind, Kind::Panic);
    }

    #[test]
    fn recursion_is_one_failure_at_every_depth() {
        let text = |first: &str| {
            format!(
                "runtime: goroutine stack exceeds 1000000000-byte limit\nfatal error: stack overflow\n\ngoroutine 1 [running]:\n\
                 {first}m.walk(0x1)\n\t/work/src/a.go:9 +0x1\nm.walk(0x1)\n\t/work/src/a.go:9 +0x1\nm.Parse(0x1)\n\t/work/src/a.go:3 +0x1\n"
            )
        };
        let one = read(&text(""), EXIT).unwrap();
        assert_eq!(one.cwe(), "CWE-674");
        assert_eq!(one.signature(own), read(&text("m.walk(0x1)\n\t/work/src/a.go:9 +0x1\n"), EXIT).unwrap().signature(own));
    }

    #[test]
    fn a_failed_check_of_a_fuzz_test() {
        let text = "--- FAIL: FuzzParse (0.00s)\n    --- FAIL: FuzzParse/i-3 (0.00s)\n        a_test.go:14: lost a record\nFAIL\n";
        let failure = read(text, Ended { exit: Some(1), signal: None }).unwrap();
        assert_eq!((failure.kind, failure.summary.as_str()), (Kind::Check, "lost a record"));
        assert_eq!(failure.frames[0].line, Some(14));
    }

    #[test]
    fn hostile_text_is_read_without_trouble() {
        for text in ["#", "# in", "    #1 0x in ", "panic: \ngoroutine ", "thread ' panicked at ", "ERROR: AddressSanitizer: ",
                     "ERROR: AddressSanitizer: é\nREAD of size é", ": runtime error: ", "goroutine \n\t\n)(", "a::héééééééé"] {
            let _ = read(text, EXIT).map(|f| (f.signature(|_| true), f.cwe()));
        }
    }

    #[test]
    fn errors_of_javascript() {
        let text = "Running: /tmp/inputs/i-0\nUncaught TypeError: Cannot read properties of undefined (reading 'x')\n\
                    \x20   at Object.parse (file:///work/src/lib/a.js:3:9)\n    at async file:///work/target/harness/harness.mjs:4:3\n\nNode.js v26.0.0\n";
        let failure = read(text, Ended { exit: Some(70), signal: None }).unwrap();
        assert_eq!((failure.kind, failure.cwe()), (Kind::Panic, "CWE-248"));
        assert_eq!(failure.frames[0], Frame { function: "Object.parse".into(), file: "/work/src/lib/a.js".into(), line: Some(3) });
        // A reader that refuses a damaged file, and a text that only looks like an error.
        for other in [text.replace("TypeError", "SyntaxError"), text.replace("Node.js v", "node ")] {
            assert!(read(&other, Ended { exit: Some(70), signal: None }).is_none());
        }
        let deep = text.replace("Cannot read properties of undefined (reading 'x')", "Maximum call stack size exceeded");
        assert_eq!(read(&deep, EXIT).unwrap().cwe(), "CWE-674");
    }

    #[test]
    fn errors_that_a_driver_reports() {
        let ended = Ended { exit: Some(70), signal: None };
        let of = |what: &str| read(&format!("Uncaught {what}\n    at parse (/work/src/a.py:3)\n\nchennai driver\n"), ended).unwrap();
        for (what, kind, cwe) in [
            ("IndexError: list index out of range", Kind::Panic, "CWE-129"),
            ("KeyError: 'name'", Kind::Panic, "CWE-248"),
            ("AttributeError: 'NoneType' object has no attribute 'x'", Kind::Panic, "CWE-476"),
            ("NoMethodError: undefined method 'x' for nil", Kind::Panic, "CWE-476"),
            ("Error: Call to a member function x() on null", Kind::Panic, "CWE-476"),
            ("java.lang.NullPointerException: null", Kind::Panic, "CWE-476"),
            ("java.lang.ArrayIndexOutOfBoundsException: Index 7 out of bounds for length 2", Kind::Panic, "CWE-129"),
            ("java.lang.OutOfMemoryError: Java heap space", Kind::Memory, "CWE-789"),
            ("System.ArgumentOutOfRangeException: Index was out of range", Kind::Panic, "CWE-129"),
            ("RecursionError: maximum recursion depth exceeded", Kind::Panic, "CWE-674"),
            ("DivisionByZeroError: Modulo by zero", Kind::Panic, "CWE-369"),
        ] {
            let failure = of(what);
            assert_eq!((failure.kind, failure.cwe()), (kind, cwe), "{what}");
            assert_eq!(failure.frames[0], Frame { function: "parse".into(), file: "/work/src/a.py".into(), line: Some(3) });
        }
        // Only the words of an error, which a reader may print about a damaged file.
        assert!(read("Uncaught IndexError: list index out of range\n", ended).is_none());
    }

    #[test]
    fn a_python_program_that_hangs_says_where_it_is() {
        let text = "Running: /tmp/i\nCurrent thread 0x1 (most recent call first):\n  File \"/usr/local/lib/python3.15/re/__init__.py\", line 166 in match\n\
                    \x20 File \"/work/src/r.py\", line 3 in parse\n  File \"/work/target/harness/harness.py\", line 3 in fuzz\n\nrecord a\n";
        let failure = Failure { kind: Kind::Hang, summary: String::new(), frames: asked(text) };
        assert_eq!((failure.frames.len(), failure.frames[1].line), (3, Some(3)));
        assert_eq!(failure.signature(own), "hang|expression|parse");
        let text = text.replace("Running: /tmp/i", "Fatal Python error: Segmentation fault\n");
        assert_eq!(read(&text, Ended { exit: None, signal: Some(11) }).unwrap().kind, Kind::Crash);
    }

    #[test]
    fn what_a_harness_checks_has_the_weakness_that_it_shows() {
        let of = |what: &str| {
            let text = format!("Uncaught CHECK FAILED: {what}\n    at set (file:///work/src/a.js:3:9)\n");
            let failure = read(&text, Ended { exit: Some(70), signal: None }).unwrap();
            assert_eq!((failure.kind, failure.frames.len()), (Kind::Check, 1));
            failure.cwe()
        };
        assert_eq!(of("the input changes Object.prototype: \"x\""), "CWE-1321");
        assert_eq!(of("the input gets a command run by a shell: \"ls\""), "CWE-78");
        assert_eq!(of("the input gets a file outside of the project read: \"/x\""), "CWE-22");
        assert_eq!(of("the sum is wrong"), "CWE-20");
        assert!(read("CHECK FAILED: no\n", Ended { exit: Some(0), signal: None }).is_none());
    }

    #[test]
    fn two_expressions_that_hang_are_two_failures() {
        let of = |function: &str| {
            let text = format!("Still running:\n    at RegExp.test (<anonymous>)\n    at {function} (file:///work/src/a.js:3:9)\n    at parse (file:///work/src/a.js:9:9)\n");
            Failure { kind: Kind::Hang, summary: String::new(), frames: asked(&text) }.signature(own)
        };
        assert_eq!(of("one"), "hang|expression|one");
        assert_ne!(of("one"), of("other"));
        let loops = Failure { kind: Kind::Hang, summary: String::new(), frames: asked("Still running:\n    at one (/work/src/a.js:3:9)\n    at parse (/work/src/a.js:9:9)\n") };
        assert_eq!(loops.signature(own), "hang||parse");
    }
}
