//! The places of files that a frame shows. A function that draws a place [marks](place) it after
//! it has drawn it, and [`end`] gives the cells that are links, which [`super::screen`] writes.
//! Without [`begin`] each mark does nothing, so another interface pays nothing.
//!
//! A target is made only for a file inside the given folder, with links followed. That reads the
//! file system, which a thread of its own does: a file is a link from the first frame after it
//! was looked up, which [`found_more`] asks for.

use super::uri::Links;
use crate::agent::shell::confine_path;
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::time::{Duration, Instant};

/// The linked cells of a frame, by row and column: the target and what the cell shows.
pub type Cells = BTreeMap<(u16, u16), (Arc<str>, Cell)>;

/// Marks of one frame: the row, the columns, the target and what stood there.
struct Mark {
    y: u16,
    from: u16,
    to: u16,
    target: Arc<str>,
    shown: String,
}

struct Drawing {
    links: Links,
    marks: Vec<Mark>,
}

thread_local! {
    static DRAWING: RefCell<Option<Drawing>> = const { RefCell::new(None) };
    /// What [`end`] made, for the screen that writes this frame.
    static READY: RefCell<Cells> = const { RefCell::new(BTreeMap::new()) };
}

/// Begin to collect the places of a frame of this thread.
pub fn begin(links: &Links) {
    DRAWING.set(Some(Drawing { links: links.clone(), marks: Vec::new() }));
}

/// Whether places are collected.
pub fn collecting() -> bool {
    DRAWING.with_borrow(Option::is_some)
}

fn text_of(buffer: &Buffer, y: u16, from: u16, to: u16) -> String {
    (from..to).filter_map(|x| buffer.cell((x, y))).map(Cell::symbol).collect()
}

/// End the frame that `buffer` holds. A mark whose cells show something else by now, such as
/// under a box that was drawn later, is dropped.
pub fn end(buffer: &Buffer) {
    let Some(drawing) = DRAWING.take() else { return };
    let mut cells = Cells::new();
    for mark in drawing.marks {
        if text_of(buffer, mark.y, mark.from, mark.to) != mark.shown {
            continue;
        }
        // The cell behind a wide character is not written.
        let mut covered = 0;
        for x in mark.from..mark.to {
            let Some(cell) = buffer.cell((x, mark.y)) else { continue };
            if covered > 0 {
                covered -= 1;
                continue;
            }
            covered = crate::ui::draw::width_of(cell.symbol()).saturating_sub(1);
            cells.insert((mark.y, x), (mark.target.clone(), cell.clone()));
        }
    }
    READY.set(cells);
}

/// The cells that [`end`] made last.
pub(super) fn take() -> Cells {
    READY.take()
}

#[cfg(test)]
pub(super) fn put_back(cells: Cells) {
    READY.set(cells);
}

/// Mark where each row of `area` shows the place of `file` in the folder `root`. The row can have
/// it in any of the forms that the screens use: whole, cut at its start or end, with its first
/// folders only, the name of the file, or the line alone.
pub fn place(buffer: &Buffer, area: Rect, root: Option<&Path>, file: &str, line: Option<u32>) {
    let Some(root) = root.filter(|_| collecting() && !file.is_empty()) else { return };
    let spots: Vec<(u16, u16, u16)> = area
        .intersection(buffer.area)
        .rows()
        .filter_map(|row| {
            let symbols: Vec<&str> = (row.x..row.right()).map(|x| buffer[(x, row.y)].symbol()).collect();
            let (from, to) = find(&symbols, &crate::views::one_line(file), line)?;
            Some((row.y, row.x + from as u16, row.x + to as u16))
        })
        .collect();
    if spots.is_empty() {
        return;
    }
    if let Some((path, folder)) = resolved(root, file) {
        add(buffer, &spots, &path, line, folder);
    }
}

/// Mark `file` where a row of `area` shows all of its path. This is for rows that can show any
/// file, where a part of a path could be that of another one.
pub fn whole(buffer: &Buffer, area: Rect, root: Option<&Path>, file: &str) {
    let Some(root) = root.filter(|_| collecting() && !file.is_empty()) else { return };
    let shown = crate::views::one_line(file);
    let mut spots = Vec::new();
    for row in area.intersection(buffer.area).rows() {
        let symbols: Vec<&str> = (row.x..row.right()).map(|x| buffer[(x, row.y)].symbol()).collect();
        let (text, columns) = text_and_columns(&symbols);
        let alone = |from: usize| {
            let mut after = text[from + shown.len()..].chars();
            let next = after.next();
            starts_a_name(&text, from)
                && !next.is_some_and(of_a_path)
                && !(next == Some('.') && after.next().is_some_and(of_a_path))
        };
        if let Some((from, _)) = text.match_indices(&*shown).find(|(from, _)| alone(*from)) {
            let last = columns[from + shown.len() - 1];
            let to = last + crate::ui::draw::width_of(symbols[last]).max(1);
            spots.push((row.y, row.x + columns[from] as u16, row.x + to as u16));
        }
    }
    if !spots.is_empty()
        && let Some((path, folder)) = resolved(root, file)
    {
        add(buffer, &spots, &path, None, folder);
    }
}

fn of_a_path(c: char) -> bool {
    c.is_alphanumeric() || "_-/\\\u{2026}".contains(c)
}

/// Whether what begins at `from` is not the end of a longer name or path.
fn starts_a_name(text: &str, from: usize) -> bool {
    !text[..from].ends_with(|c| of_a_path(c) || c == '.')
}

/// Mark a folder that chennai made, such as that of a run, where a row of `area` shows it.
pub fn folder(buffer: &Buffer, area: Rect, path: &Path) {
    let parent = path.parent().filter(|_| collecting());
    if let (Some(parent), Some(name)) = (parent, path.file_name()) {
        let text = path.display().to_string();
        let spots: Vec<(u16, u16, u16)> = area
            .intersection(buffer.area)
            .rows()
            .filter_map(|row| {
                let symbols: Vec<&str> = (row.x..row.right()).map(|x| buffer[(x, row.y)].symbol()).collect();
                let (from, to) = find(&symbols, &crate::views::one_line(&text), None)?;
                Some((row.y, row.x + from as u16, row.x + to as u16))
            })
            .collect();
        if !spots.is_empty()
            && let Some((path, _)) = resolved(parent, &name.to_string_lossy())
        {
            add(buffer, &spots, &path, None, true);
        }
    }
}

fn add(buffer: &Buffer, spots: &[(u16, u16, u16)], path: &Path, line: Option<u32>, folder: bool) {
    DRAWING.with_borrow_mut(|drawing| {
        let Some(drawing) = drawing else { return };
        let Some(target) = drawing.links.target(path, line, folder) else { return };
        let target: Arc<str> = target.into();
        for &(y, from, to) in spots {
            let shown = text_of(buffer, y, from, to);
            drawing.marks.push(Mark { y, from, to, target: target.clone(), shown });
        }
    });
}

/// The cells of a row as one text, with the column of every byte.
fn text_and_columns(symbols: &[&str]) -> (String, Vec<usize>) {
    let mut text = String::new();
    let mut columns = Vec::new();
    let mut covered = 0;
    for (column, symbol) in symbols.iter().enumerate() {
        if covered > 0 {
            covered -= 1;
            continue;
        }
        covered = crate::ui::draw::width_of(symbol).saturating_sub(1);
        columns.extend(std::iter::repeat_n(column, symbol.len()));
        text.push_str(symbol);
    }
    (text, columns)
}

/// The columns of `symbols`, one for each cell, that show `file` at `line`.
fn find(symbols: &[&str], file: &str, line: Option<u32>) -> Option<(usize, usize)> {
    let (text, columns) = text_and_columns(symbols);
    let span = |from: usize, to: usize| {
        let last = columns[to - 1];
        (columns[from], last + crate::ui::draw::width_of(symbols[last]).max(1))
    };
    let at = line.map(|l| format!(":{l}")).unwrap_or_default();
    let whole = format!("{file}{at}");
    let name = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let named = format!("{name}{at}");
    // A longer number behind it is another line.
    let ends = |end: usize| !text[end..].starts_with(|c: char| c.is_ascii_digit());

    let stands = |form: &str| {
        let mut all = text.match_indices(form).map(|(from, _)| from);
        all.find(|&from| starts_a_name(&text, from) && ends(from + form.len()))
    };
    if let Some(from) = stands(&whole) {
        return Some(span(from, from + whole.len()));
    }
    // Cut: an ellipsis, before which the first folders can stand and after which the end stands.
    for (mark, _) in text.match_indices('\u{2026}') {
        let after = mark + '\u{2026}'.len_utf8();
        let rest = &text[after..];
        let mut kept = rest.len().min(whole.len());
        while kept > 0 && !(rest.is_char_boundary(kept) && whole.ends_with(&rest[..kept]) && ends(after + kept)) {
            kept -= 1;
        }
        let head = |from: &usize| file.starts_with(&text[*from..mark]);
        let start = text[..mark].char_indices().map(|(i, _)| i).find(head);
        let start = start.filter(|&from| text[from..mark].ends_with(['/', '\\']));
        if kept >= 3 {
            return Some(span(start.unwrap_or(mark), after + kept));
        }
        // Cut at its end: the start of the path stands before the ellipsis.
        let before = text[..mark].char_indices().map(|(i, _)| i).find(head);
        if let Some(from) = before.filter(|&from| mark - from >= 8) {
            return Some(span(from, after));
        }
    }
    if let Some(from) = stands(&named).filter(|_| name.len() >= 3) {
        return Some(span(from, from + named.len()));
    }
    // The line alone, in the column of the lines at the right.
    let from = text.rfind(&at).filter(|&from| !at.is_empty() && ends(from + at.len()))?;
    text[..from].ends_with(' ').then(|| span(from, from + at.len()))
}

enum Known {
    Asked,
    Found(PathBuf, bool),
    No(Instant),
}

type Files = HashMap<(PathBuf, String), Known>;

struct Resolver {
    files: Arc<Mutex<Files>>,
    ask: mpsc::Sender<(PathBuf, String)>,
}

static MORE: AtomicBool = AtomicBool::new(false);

/// Whether a file was looked up since the last call, so that the screen is to be drawn again.
pub fn found_more() -> bool {
    MORE.swap(false, Ordering::SeqCst)
}

/// The file `file` inside `root` with links followed, and whether it is a folder.
pub(super) fn look(root: &Path, file: &str) -> Option<(PathBuf, bool)> {
    let path = confine_path(root, file).ok()?;
    let folder = path.is_dir();
    Some((path, folder))
}

fn resolver() -> &'static Resolver {
    static RESOLVER: OnceLock<Resolver> = OnceLock::new();
    RESOLVER.get_or_init(|| {
        let files: Arc<Mutex<Files>> = Default::default();
        let (ask, asked) = mpsc::channel::<(PathBuf, String)>();
        let known = files.clone();
        std::thread::spawn(move || {
            for (root, file) in asked {
                let answer = match look(&root, &file) {
                    Some((path, folder)) => Known::Found(path, folder),
                    None => Known::No(Instant::now()),
                };
                let found = matches!(answer, Known::Found(..));
                known.lock().unwrap_or_else(PoisonError::into_inner).insert((root, file), answer);
                if found {
                    MORE.store(true, Ordering::SeqCst);
                }
            }
        });
        Resolver { files, ask }
    })
}

fn resolved(root: &Path, file: &str) -> Option<(PathBuf, bool)> {
    let resolver = resolver();
    let key = (root.to_path_buf(), file.to_string());
    let mut files = resolver.files.lock().unwrap_or_else(PoisonError::into_inner);
    match files.get(&key) {
        Some(Known::Found(path, folder)) => return Some((path.clone(), *folder)),
        Some(Known::Asked) => return None,
        // A file can be written after it was looked for.
        Some(Known::No(when)) if when.elapsed() < Duration::from_secs(5) => return None,
        _ => {}
    }
    files.insert(key.clone(), Known::Asked);
    let _ = resolver.ask.send(key);
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(row: &str, file: &str, line: Option<u32>) -> Option<String> {
        let buffer = Buffer::with_lines([row]);
        let symbols: Vec<&str> = buffer.content.iter().map(Cell::symbol).collect();
        let (from, to) = find(&symbols, file, line)?;
        Some(symbols[from..to].concat())
    }

    #[test]
    fn a_place_is_found_in_every_form_that_the_screens_use() {
        let file = "src/main/java/shop/Orders.java";
        let of = |row| found(row, file, Some(12));
        assert_eq!(of("| src/main/java/shop/Orders.java:12 |").as_deref(), Some("src/main/java/shop/Orders.java:12"));
        assert_eq!(of("| \u{2026}java/shop/Orders.java:12 |").as_deref(), Some("\u{2026}java/shop/Orders.java:12"));
        assert_eq!(of(" src/\u{2026}/shop/Orders.java:12 ").as_deref(), Some("src/\u{2026}/shop/Orders.java:12"));
        assert_eq!(of("  Orders.java:12  sql").as_deref(), Some("Orders.java:12"));
        assert_eq!(of(" HIGH SQL injection   :12 ").as_deref(), Some(":12"));
        assert_eq!(of("\u{2713} read_file  src/main/java/sh\u{2026} ").as_deref(), Some("src/main/java/sh\u{2026}"));
        assert_eq!(of("  Orders.java:120  "), None);
        assert_eq!(of("  nothing here:1  "), None);
        assert_eq!(found("\u{6f22}\u{5b57} a.py:1 x", "a.py", Some(1)).as_deref(), Some("a.py:1"));
    }

    #[test]
    fn a_mark_that_a_box_was_drawn_over_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.py"), "").unwrap();
        let links = Links::of(|_| None, "host".into());
        let mut buffer = Buffer::with_lines(["see app.py:1 ", "see app.py:1 "]);
        let area = buffer.area;
        let start = Instant::now();
        loop {
            begin(&links);
            place(&buffer, area, Some(dir.path()), "app.py", Some(1));
            end(&buffer);
            if !take().is_empty() {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(2), "the file was not looked up");
            std::thread::yield_now();
        }
        begin(&links);
        place(&buffer, area, Some(dir.path()), "app.py", Some(1));
        buffer.set_string(5, 0, "BOX", ratatui::style::Style::default());
        end(&buffer);
        let cells = take();
        assert_eq!(cells.keys().map(|k| k.0).collect::<std::collections::BTreeSet<_>>(), [1].into());
        assert_eq!(cells.len(), "app.py:1".len());
    }

    #[cfg(unix)]
    #[test]
    fn a_row_with_any_file_links_only_to_the_whole_path_that_it_shows() {
        let area = Rect::new(0, 0, 30, 1);
        for (row, file, links) in [
            ("  > read api/config.py", "api/config.py", true),
            ("  > read api/config.py", "config.py", false),
            ("  > read api/config.py", "web/config.py", false),
            ("  > read test_app.py", "app.py", false),
            ("  > read app.py.bak", "app.py", false),
            ("  > read \u{2026}/config.py", "web/config.py", false),
        ] {
            let mut buffer = Buffer::empty(area);
            buffer.set_string(0, 0, row, ratatui::style::Style::default());
            let dir = tempfile::tempdir().unwrap();
            for name in ["api", "web"] {
                std::fs::create_dir(dir.path().join(name)).unwrap();
                std::fs::write(dir.path().join(name).join("config.py"), "").unwrap();
            }
            for name in ["app.py", "config.py"] {
                std::fs::write(dir.path().join(name), "").unwrap();
            }
            let mark = || {
                begin(&Links::of(|_| None, "host".into()));
                whole(&buffer, area, Some(dir.path()), file);
                end(&buffer);
                !take().is_empty()
            };
            let start = Instant::now();
            let mut linked = mark();
            // The file is looked up by another thread.
            while !linked && start.elapsed() < Duration::from_millis(if links { 2000 } else { 60 }) {
                std::thread::sleep(Duration::from_millis(5));
                linked = mark();
            }
            assert_eq!(linked, links, "{row} {file}");
        }
    }

    #[test]
    fn only_files_inside_the_folder_are_looked_up() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(dir.path().join("secret"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("secret"), root.join("link")).unwrap();
        std::fs::write(root.join("own"), "").unwrap();
        assert!(look(&root, "own").is_some());
        assert_eq!(look(&root, "link"), None);
        assert_eq!(look(&root, "../secret"), None);
        assert_eq!(look(&root, "/etc/hosts"), None);
    }
}
