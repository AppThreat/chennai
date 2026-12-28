//! Asking a terminal for its background, and keeping what was typed meanwhile.
//!
//! The question is OSC 11, and after it goes DA1, which every terminal answers: once that answer
//! is there, the one to OSC 11 is either before it or is not to come. What else was read was
//! typed, and is given back as keys. The terminal has to be in raw mode, so that nothing is
//! echoed and no line is waited for. Consoles of Windows are not asked.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::time::{Duration, Instant};

/// How long an answer is waited for.
pub const WAIT: Duration = Duration::from_millis(150);

#[cfg(unix)]
const QUESTION: &[u8] = b"\x1b]11;?\x1b\\\x1b[c";

/// What came of the question.
#[derive(Debug, Default, PartialEq)]
pub struct Answer {
    /// The background as `0xRRGGBB`.
    pub color: Option<u32>,
    /// The keys that were typed while the answer was waited for.
    pub typed: Vec<KeyEvent>,
    /// Whether the terminal did not answer in time, so that its answer may still come.
    pub late: bool,
    /// Whether the answer had begun, so that what comes next is the rest of it.
    pub begun: bool,
}

/// Ask the terminal that reads `output` and writes `input`, and wait at most `wait`.
#[cfg(unix)]
pub fn ask(input: std::os::fd::BorrowedFd, output: std::os::fd::BorrowedFd, wait: Duration) -> Answer {
    use std::os::fd::AsRawFd;
    let (input, output) = (input.as_raw_fd(), output.as_raw_fd());
    // SAFETY: the pointer and the length are those of a constant.
    let written = unsafe { libc::write(output, QUESTION.as_ptr().cast(), QUESTION.len()) };
    if written != QUESTION.len() as isize {
        return Answer::default();
    }
    let until = Instant::now() + wait;
    let mut read = Vec::new();
    while !has_device_reply(&read) && read.len() < 4096 {
        let left = until.saturating_duration_since(Instant::now());
        let mut ready = libc::pollfd { fd: input, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid entry, and its count.
        let polled = unsafe { libc::poll(&mut ready, 1, left.as_micros().div_ceil(1000) as libc::c_int) };
        if polled < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if polled <= 0 {
            break;
        }
        let mut buffer = [0u8; 256];
        // SAFETY: the pointer and the length are those of the buffer.
        let got = unsafe { libc::read(input, buffer.as_mut_ptr().cast(), buffer.len()) };
        if got <= 0 {
            break;
        }
        read.extend_from_slice(&buffer[..got as usize]);
    }
    sorted(&read)
}

#[cfg(any(unix, test))]
/// The end of a control sequence that starts at `at` with `ESC [`: the place after its last byte.
fn csi_end(bytes: &[u8], at: usize) -> Option<usize> {
    let rest = bytes.get(at + 2..)?;
    rest.iter().position(|b| (0x40..=0x7e).contains(b)).map(|end| at + 3 + end)
}

#[cfg(unix)]
fn has_device_reply(bytes: &[u8]) -> bool {
    (0..bytes.len()).any(|at| {
        bytes[at..].starts_with(b"\x1b[?") && csi_end(bytes, at).is_some_and(|end| bytes[end - 1] == b'c')
    })
}

#[cfg(any(unix, test))]
/// `rgb:RRRR/GGGG/BBBB` as xterm answers, with one to four digits for each, and with alpha.
fn color_of(reply: &str) -> Option<u32> {
    let parts = reply.strip_prefix("rgb:").or_else(|| reply.strip_prefix("rgba:"))?;
    let mut channels = parts.split('/').map(|part| {
        let value = u32::from_str_radix(part, 16).ok().filter(|_| (1..=4).contains(&part.len()))?;
        let most = (1u32 << (4 * part.len())) - 1;
        Some((value * 255 + most / 2) / most)
    });
    let [r, g, b] = [channels.next()??, channels.next()??, channels.next()??];
    Some((r << 16) | (g << 8) | b)
}

#[cfg(any(unix, test))]
/// Take the answers out of what was read. The rest was typed.
fn sorted(bytes: &[u8]) -> Answer {
    let mut answer = Answer { late: true, ..Answer::default() };
    let mut typed = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let rest = &bytes[at..];
        // Nobody types the start of an answer, so what is cut off there goes on later.
        let whole = rest.iter().skip(2).any(|b| matches!(b, 7 | b'\\'));
        if rest.starts_with(b"\x1b]") && !whole && !rest[2..].windows(3).any(|w| w == b"\x1b[?") {
            answer.begun = true;
            break;
        }
        if rest.starts_with(b"\x1b]11;") {
            // It ends with BEL or ESC \. A part of an answer is not typed text either.
            let body = &rest[5..];
            let end = body.iter().position(|&b| b == 7 || b == 0x1b).unwrap_or(body.len());
            answer.color = std::str::from_utf8(&body[..end]).ok().and_then(color_of);
            at += 5 + end + if body[end..].starts_with(b"\x1b\\") { 2 } else { usize::from(end < body.len()) };
            continue;
        }
        if rest.starts_with(b"\x1b[?")
            && let Some(end) = csi_end(bytes, at)
            && bytes[end - 1] == b'c'
        {
            answer.late = false;
            at = end;
            continue;
        }
        typed.push(bytes[at]);
        at += 1;
    }
    answer.typed = keys(&typed);
    answer
}

#[cfg(any(unix, test))]
/// The keys that the bytes of a terminal in raw mode stand for.
fn keys(bytes: &[u8]) -> Vec<KeyEvent> {
    let text = String::from_utf8_lossy(bytes);
    let mut chars = text.chars().peekable();
    let mut keys = Vec::new();
    let plain = |code| KeyEvent::new(code, KeyModifiers::NONE);
    while let Some(c) = chars.next() {
        let key = match c {
            '\r' | '\n' => plain(KeyCode::Enter),
            '\t' => plain(KeyCode::Tab),
            '\u{7f}' | '\u{8}' => plain(KeyCode::Backspace),
            '\u{1b}' => match chars.next() {
                None => plain(KeyCode::Esc),
                Some('[' | 'O') => {
                    // The arrows are kept, and other sequences are left out as a whole.
                    let mut last = None;
                    for c in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&c) {
                            last = Some(c);
                            break;
                        }
                    }
                    match last {
                        Some('A') => plain(KeyCode::Up),
                        Some('B') => plain(KeyCode::Down),
                        Some('C') => plain(KeyCode::Right),
                        Some('D') => plain(KeyCode::Left),
                        _ => continue,
                    }
                }
                Some(other) => KeyEvent::new(KeyCode::Char(other), KeyModifiers::ALT),
            },
            '\u{1}'..='\u{1a}' => {
                let letter = char::from(b'a' + c as u8 - 1);
                KeyEvent::new(KeyCode::Char(letter), KeyModifiers::CONTROL)
            }
            c if c.is_control() || c == char::REPLACEMENT_CHARACTER => continue,
            c => plain(KeyCode::Char(c)),
        };
        keys.push(key);
    }
    keys
}

/// An answer that comes after it was waited for reaches the interface as keys, `Alt+]`, the text
/// of it and `Alt+\`. This takes those keys, for a few seconds after the question.
pub struct Late {
    until: Instant,
    /// How many keys of an answer have been taken.
    inside: Option<usize>,
}

impl Late {
    /// `begun` when a part of the answer has been read.
    pub fn new(begun: bool) -> Late {
        Late { until: Instant::now() + Duration::from_secs(5), inside: begun.then_some(0) }
    }

    /// Whether `key` is a part of the late answer.
    pub fn takes(&mut self, key: &KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let Some(taken) = self.inside else {
            let starts = alt && key.code == KeyCode::Char(']') && Instant::now() < self.until;
            self.inside = starts.then_some(0);
            return starts;
        };
        // The answer holds no backslash. Its `Esc` can have been read before.
        let ends = key.code == KeyCode::Char('\\') || ctrl && key.code == KeyCode::Char('g');
        // An answer is short, so that a key that only looks like its start cannot take all others.
        self.inside = (!ends && taken < 40).then_some(taken + 1);
        true
    }
}

impl Default for Late {
    fn default() -> Self {
        Late::new(false)
    }
}

#[cfg(test)]
mod tests;
