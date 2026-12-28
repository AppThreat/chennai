//! The framing of the Language Server Protocol, the `file:` URIs that it names files with and the
//! columns of its positions. Everything that a client sends is bounded here.

use serde_json::Value;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

/// The largest message that is read. A larger one is passed over.
pub const MAX_MESSAGE: u64 = 16 * 1024 * 1024;
/// The longest line of a header, and the most lines of one.
const MAX_HEADER: u64 = 4096;
const MAX_HEADERS: usize = 32;

/// One message of the client.
pub enum Incoming {
    Message(Value),
    /// What was there could not be used, and why.
    Unreadable(&'static str),
}

/// The next message, or `None` when the input ends or is not the protocol any more.
pub fn read(input: &mut impl BufRead) -> Option<Incoming> {
    let mut length = None;
    for number in 0.. {
        let mut line = Vec::new();
        input.by_ref().take(MAX_HEADER).read_until(b'\n', &mut line).ok()?;
        if !line.ends_with(b"\n") || number > MAX_HEADERS {
            return None;
        }
        let line = String::from_utf8_lossy(&line);
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse::<u64>().ok();
        }
    }
    let length = length?;
    if length > MAX_MESSAGE {
        let passed = std::io::copy(&mut input.by_ref().take(length), &mut std::io::sink()).ok()?;
        return (passed == length).then_some(Incoming::Unreadable("a message of more than 16 MiB was passed over"));
    }
    let mut body = Vec::new();
    input.by_ref().take(length).read_to_end(&mut body).ok()?;
    if body.len() as u64 != length {
        return None;
    }
    Some(match serde_json::from_slice(&body) {
        Ok(message) => Incoming::Message(message),
        Err(_) => Incoming::Unreadable("a message was not JSON"),
    })
}

pub fn write(output: &mut impl Write, message: &Value) -> std::io::Result<()> {
    let body = message.to_string();
    write!(output, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    output.flush()
}

fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let hex = [bytes.next()?, bytes.next()?];
        out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
    }
    Some(out)
}

/// The file that a `file:` URI of this machine names.
pub fn path_of(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let slash = rest.find('/')?;
    let (host, path) = rest.split_at(slash);
    if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let path = String::from_utf8(decode(path)?).ok()?;
    if path.contains('\0') {
        return None;
    }
    Some(local(path, cfg!(windows)).into())
}

/// The path of a URI as the system writes it. On Windows `/c:/x` is the drive `C:`, whose letter
/// editors write in either case.
fn local(path: String, windows: bool) -> String {
    if !windows {
        return path;
    }
    let path = match path.as_bytes() {
        [b'/', drive, b':', ..] if drive.is_ascii_alphabetic() => {
            format!("{}{}", char::from(drive.to_ascii_uppercase()), &path[2..])
        }
        _ => path,
    };
    path.replace('/', "\\")
}

fn encode(path: &str, out: &mut String) {
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
}

/// The URI of the file `relative`, with `/` between its parts, below the folder of `folder`.
pub fn uri_below(folder: &str, relative: &str) -> String {
    let mut uri = format!("{}/", folder.trim_end_matches('/'));
    encode(relative, &mut uri);
    uri
}

/// The URI of a folder that was named by its path and by no URI.
pub fn uri_of(path: &Path) -> String {
    uri_of_in(path, cfg!(windows))
}

fn uri_of_in(path: &Path, windows: bool) -> String {
    let path = path.to_string_lossy();
    // Elsewhere a backslash is a part of a name.
    let path = if windows { path.replace('\\', "/") } else { path.into_owned() };
    let mut uri = "file://".to_string();
    if !path.starts_with('/') {
        uri.push('/');
    }
    encode(&path, &mut uri);
    uri
}

/// How the client counts the characters of a line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Encoding {
    #[default]
    Utf16,
    Utf8,
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Utf16 => "utf-16",
            Encoding::Utf8 => "utf-8",
        }
    }

    pub fn length(self, text: &str) -> usize {
        match self {
            Encoding::Utf16 => text.encode_utf16().count(),
            Encoding::Utf8 => text.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uri_names_a_file_and_back() {
        let uri = uri_below("file:///w/a%20b/", "src/é #?.py");
        assert_eq!(uri, "file:///w/a%20b/src/%C3%A9%20%23%3F.py");
        #[cfg(unix)]
        assert_eq!(path_of(&uri).unwrap(), Path::new("/w/a b/src/é #?.py"));
        for bad in ["http://x/y", "file://other.host/a", "file:///a%0", "file:///a%00b", "untitled:1", "file://x"] {
            assert_eq!(path_of(bad), None, "{bad}");
        }
        assert_eq!(Encoding::Utf16.length("é𝄞"), 3);
        assert_eq!(Encoding::Utf8.length("é𝄞"), 6);
    }

    #[test]
    fn a_drive_of_windows_is_named_in_the_ways_that_editors_write_it() {
        let windows = |uri: &str| {
            let path = uri.strip_prefix("file://").unwrap();
            local(String::from_utf8(decode(path).unwrap()).unwrap(), true)
        };
        for uri in ["file:///c%3A/w/a%20b.py", "file:///c:/w/a%20b.py", "file:///C%3a/w/a%20b.py"] {
            assert_eq!(windows(uri), r"C:\w\a b.py", "{uri}");
        }
        assert_eq!(windows("file:///d%3A"), "D:");
        assert_eq!(windows("file:///1:/x"), r"\1:\x");
        assert_eq!(local("/c:/x".into(), false), "/c:/x");
        // What is made of a path reads back as it, whichever way it is written.
        let made = uri_of_in(Path::new(r"C:\w\a b.py"), true);
        assert_eq!(made, "file:///C%3A/w/a%20b.py");
        assert_eq!(uri_of_in(Path::new(r"/w/a\b"), false), "file:///w/a%5Cb");
        assert_eq!(windows(&made), r"C:\w\a b.py");
        assert_eq!(uri_below("file:///c%3A/w/", "src/a.py"), "file:///c%3A/w/src/a.py");
        assert_eq!(path_of("file:///c%3A/w").unwrap(), Path::new(if cfg!(windows) { r"C:\w" } else { "/c:/w" }));
    }

    #[test]
    fn messages_are_bounded() {
        let big = format!("Content-Length: {}\r\n\r\n{}", MAX_MESSAGE + 1, " ".repeat(MAX_MESSAGE as usize + 1));
        let text = format!("{big}Content-Type: x\r\ncontent-length: 2\r\n\r\n{{}}Content-Length: 3\r\n\r\nnot");
        let mut input = text.as_bytes();
        assert!(matches!(read(&mut input), Some(Incoming::Unreadable(_))));
        assert!(matches!(read(&mut input), Some(Incoming::Message(m)) if m == serde_json::json!({})));
        assert!(matches!(read(&mut input), Some(Incoming::Unreadable(_))));
        assert!(read(&mut input).is_none());
        for broken in ["Content-Length: 9\r\n\r\n{}", "\r\n", &"x".repeat(9000), &"a: b\r\n".repeat(99)] {
            assert!(read(&mut broken.as_bytes()).is_none());
        }
        let mut out = Vec::new();
        write(&mut out, &serde_json::json!({"a": "é"})).unwrap();
        assert_eq!(out, "Content-Length: 10\r\n\r\n{\"a\":\"é\"}".as_bytes());
    }
}
