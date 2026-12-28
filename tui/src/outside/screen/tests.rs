use super::*;
use crate::outside::Links;
use ratatui::buffer::Buffer;
use ratatui::style::Style;
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// What a terminal would hold after the bytes: each cell with its character and link.
#[derive(Default)]
struct Terminal {
    cells: BTreeMap<(u16, u16), (char, String)>,
    at: (u16, u16),
    link: String,
}

impl Terminal {
    /// Reads the sequences that the screen writes: cursor moves, colors and links.
    fn read(&mut self, bytes: &[u8]) {
        let text = std::str::from_utf8(bytes).unwrap();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '\x1b' {
                assert!(!c.is_control(), "a control character {c:?}");
                self.cells.insert(self.at, (c, self.link.clone()));
                let width = crate::ui::draw::width_of(&c.to_string()) as u16;
                // A wide character takes the cell behind it.
                for x in 1..width {
                    self.cells.remove(&(self.at.0, self.at.1 + x));
                }
                self.at.1 += width;
                continue;
            }
            match chars.next() {
                Some('[') => {
                    let mut numbers = String::new();
                    let last = loop {
                        let c = chars.next().unwrap();
                        if c.is_ascii_alphabetic() {
                            break c;
                        }
                        numbers.push(c);
                    };
                    if last == 'H' {
                        let (y, x) = numbers.split_once(';').unwrap();
                        self.at = (y.parse::<u16>().unwrap() - 1, x.parse::<u16>().unwrap() - 1);
                    }
                }
                Some(']') => {
                    let mut body = String::new();
                    loop {
                        match chars.next().unwrap() {
                            '\x1b' => break assert_eq!(chars.next(), Some('\\')),
                            c => body.push(c),
                        }
                    }
                    let mut parts = body.splitn(3, ';');
                    assert_eq!(parts.next(), Some("8"));
                    let _params = parts.next();
                    let target = parts.next().unwrap();
                    assert!(self.link.is_empty() != target.is_empty(), "a link in a link: {body}");
                    self.link = target.to_string();
                }
                other => panic!("an unknown sequence {other:?}"),
            }
        }
        assert!(self.link.is_empty(), "a link was left open");
    }

    /// The linked text of row `y`.
    fn linked(&self, y: u16) -> String {
        self.cells.range((y, 0)..(y + 1, 0)).filter(|(_, (_, l))| !l.is_empty()).map(|(_, (c, _))| c).collect()
    }

    /// Row `y`, with a space where nothing was written.
    fn row(&self, y: u16) -> String {
        let (mut out, mut x) = (String::new(), 0);
        while x < 20 {
            let c = self.cells.get(&(y, x)).map_or(' ', |(c, _)| *c);
            out.push(c);
            x += crate::ui::draw::width_of(&c.to_string()).max(1) as u16;
        }
        out
    }
}

/// What the screen wrote.
#[derive(Clone, Default)]
struct Written(Rc<RefCell<Vec<u8>>>);

impl Write for Written {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Run {
    screen: Screen<Written>,
    written: Written,
    terminal: Terminal,
    before: Buffer,
    dir: tempfile::TempDir,
}

impl Run {
    /// Draw `rows` with the places of `marked` as links, as ratatui does: only what changed.
    fn draw(&mut self, rows: [&str; 2], marked: &[&str]) -> usize {
        let mut buffer = Buffer::empty(self.before.area);
        for (y, row) in rows.iter().enumerate() {
            buffer.set_string(0, y as u16, row, Style::default());
        }
        let start = Instant::now();
        loop {
            places::begin(&Links::of(|_| None, "host".into()));
            for file in marked {
                places::place(&buffer, buffer.area, Some(self.dir.path()), file, None);
            }
            places::end(&buffer);
            let cells = places::take();
            // Each file is looked up in its own time.
            let targets: std::collections::BTreeSet<&str> = cells.values().map(|(t, _)| t.as_ref()).collect();
            if targets.len() == marked.len() {
                places::put_back(cells);
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::yield_now();
        }
        self.written.0.borrow_mut().clear();
        self.screen.draw(self.before.diff(&buffer).into_iter()).unwrap();
        let bytes = self.written.0.borrow().clone();
        self.terminal.read(&bytes);
        self.before = buffer;
        bytes.len()
    }
}

fn run() -> Run {
    let dir = tempfile::tempdir().unwrap();
    for file in ["app.py", "db.py"] {
        std::fs::write(dir.path().join(file), "").unwrap();
    }
    let written = Written::default();
    Run {
        screen: Screen::new(written.clone()),
        written,
        terminal: Terminal::default(),
        before: Buffer::empty(ratatui::layout::Rect::new(0, 0, 20, 2)),
        dir,
    }
}

#[test]
fn links_follow_the_places_also_when_no_character_changed() {
    let mut run = run();
    run.draw(["\u{6f22} app.py here", "db.py there"], &[]);
    assert_eq!(run.terminal.linked(0), "");
    // The same characters, and now they are links.
    run.draw(["\u{6f22} app.py here", "db.py there"], &["app.py", "db.py"]);
    assert_eq!((run.terminal.linked(0), run.terminal.linked(1)), ("app.py".into(), "db.py".into()));
    // Nothing changes, so nothing is written but the end of the frame.
    let still = run.draw(["\u{6f22} app.py here", "db.py there"], &["app.py", "db.py"]);
    assert!(still < 20, "{still}");
    // One character of a link changes: the cell is written inside the link.
    run.draw(["\u{6f22} app.py HERE", "db.py There"], &["app.py", "db.py"]);
    assert_eq!(run.terminal.linked(1), "db.py");
    // The links go, the characters stay.
    run.draw(["\u{6f22} app.py HERE", "db.py There"], &["db.py"]);
    assert_eq!((run.terminal.linked(0), run.terminal.linked(1)), (String::new(), "db.py".into()));
    assert_eq!(run.terminal.row(0).trim_end(), "\u{6f22} app.py HERE");
    // Something else where a link was.
    run.draw(["nothing", "\u{6f22}\u{6f22}\u{6f22}\u{6f22}"], &[]);
    assert_eq!((run.terminal.linked(0), run.terminal.linked(1)), (String::new(), String::new()));
    assert!(run.terminal.row(1).starts_with("\u{6f22}\u{6f22}\u{6f22}\u{6f22}"));
}
