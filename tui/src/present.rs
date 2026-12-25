//! What an interface does with a result before it shows or copies it: the order of the rows of a
//! table, rows as CSV, and the places of the project that a row or a text names.

use crate::model::{Cell, ResultTable};
use std::collections::{HashMap, HashSet};
use std::ops::Range;

/// A value as a number, or else its lower case, so that `9` comes before `10`.
#[derive(PartialEq, PartialOrd)]
enum Sorted {
    Number(f64),
    Text(String),
}

fn sorted(value: &str) -> Sorted {
    match value.trim().parse::<f64>() {
        Ok(n) if n.is_finite() => Sorted::Number(n),
        _ => Sorted::Text(value.to_lowercase()),
    }
}

/// The rows that hold every word of `filter`, by the column at `sort` and its direction.
///
/// A word such as `file:util` looks only into the column of that name. `stop` is asked now and
/// then, and what is returned after it said yes is not complete.
pub fn order_rows(
    table: &ResultTable,
    filter: &str,
    sort: Option<(usize, bool)>,
    stop: impl Fn() -> bool,
) -> Vec<usize> {
    let columns: Vec<String> = table.columns.iter().map(|c| c.to_lowercase()).collect();
    let words: Vec<(Option<usize>, String)> = filter
        .to_lowercase()
        .split_whitespace()
        .map(|word| match word.split_once(':') {
            Some((name, rest)) => match columns.iter().position(|c| c == name) {
                Some(column) => (Some(column), rest.to_string()),
                None => (None, word.to_string()),
            },
            None => (None, word.to_string()),
        })
        .collect();
    let holds = |cell: &Cell, word: &str| cell.v.to_lowercase().contains(word);
    let mut rows = Vec::with_capacity(table.rows.len());
    for (i, row) in table.rows.iter().enumerate() {
        if i % 1024 == 0 && stop() {
            return rows;
        }
        let fits = words.iter().all(|(column, word)| match column {
            Some(at) => row.get(*at).is_some_and(|c| holds(c, word)),
            None => row.iter().any(|c| holds(c, word)),
        });
        if fits {
            rows.push(i);
        }
    }
    if let Some((column, ascending)) = sort {
        let value = |i: usize| table.rows[i].get(column).map_or("", |c| c.v.as_str());
        let mut keyed: Vec<(Sorted, usize)> = rows.into_iter().map(|i| (sorted(value(i)), i)).collect();
        keyed.sort_by(|a, b| {
            let order = a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal);
            let order = if ascending { order } else { order.reverse() };
            order.then(a.1.cmp(&b.1))
        });
        rows = keyed.into_iter().map(|(_, i)| i).collect();
    }
    rows
}

/// A value as a field of CSV. One that a spreadsheet would take for a formula gets a `'` before it.
pub fn csv_field(value: &str) -> String {
    let formula = value.starts_with(['=', '+', '-', '@', '\t', '\r', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}'])
        && value.trim().parse::<f64>().is_err();
    let safe = if formula { format!("'{value}") } else { value.to_string() };
    if safe.contains([',', '"', '\n', '\r']) { format!("\"{}\"", safe.replace('"', "\"\"")) } else { safe }
}

/// Lines of CSV, one for each row, the names of the columns first.
pub fn csv<'a>(columns: &[String], rows: impl IntoIterator<Item = &'a Vec<Cell>>) -> String {
    let line = |values: Vec<&str>| values.into_iter().map(csv_field).collect::<Vec<_>>().join(",") + "\r\n";
    let mut out = line(columns.iter().map(String::as_str).collect());
    for row in rows {
        out.push_str(&line(row.iter().map(|c| c.v.as_str()).collect()));
    }
    out
}

/// A file of the project, with the line when one is named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spot {
    pub file: String,
    pub line: Option<u32>,
}

/// `text` as `path:line`, `path:line:column` or `path:from-to`.
fn split_place(text: &str) -> Option<(&str, Option<u32>)> {
    let number = |t: &str| t.split(['-', '\u{2013}']).next().and_then(|n| n.parse::<u32>().ok());
    let mut parts = text.splitn(3, ':');
    let path = parts.next()?;
    match parts.next() {
        None => Some((path, None)),
        Some(line) => Some((path, Some(number(line)?))),
    }
}

/// The place that a row of a table is about: its file and line columns, or a cell that says
/// `file:line`. Whether the file is there is for who reads it to say.
pub fn place_of_row(columns: &[String], row: &[Cell]) -> Option<Spot> {
    let cell = |name: &str| {
        let at = columns.iter().position(|c| c.eq_ignore_ascii_case(name))?;
        row.get(at).map(|c| c.v.trim()).filter(|v| !v.is_empty())
    };
    let number = |v: &str| v.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>().ok();
    if let Some(value) = cell("file").or_else(|| cell("filename")) {
        let (file, line) = split_place(value)?;
        return Some(Spot { file: file.to_string(), line: cell("line").and_then(number).or(line) });
    }
    row.iter().find_map(|c| {
        let (file, line) = split_place(c.v.trim())?;
        let named = file.contains('.') && !file.contains(char::is_whitespace);
        (named && line.is_some()).then(|| Spot { file: file.to_string(), line })
    })
}

/// The files of a project, to tell which words of a text name one of them.
#[derive(Debug, Default)]
pub struct FileIndex {
    all: HashSet<String>,
    /// The files of each name, without their folders.
    named: HashMap<String, Vec<String>>,
}

fn name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

impl FileIndex {
    pub fn new(files: &[String]) -> Self {
        let mut index = FileIndex::default();
        for file in files {
            index.all.insert(file.clone());
            index.named.entry(name_of(file).to_string()).or_default().push(file.clone());
        }
        index
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// The file that `path` names: a file of the project, or the only one that ends like it.
    pub fn resolve(&self, path: &str) -> Option<&str> {
        let path = path.strip_prefix("./").unwrap_or(path);
        if let Some(file) = self.all.get(path) {
            return Some(file);
        }
        let mut fits = self.named.get(name_of(path))?.iter().filter(|f| {
            f.strip_suffix(path).is_some_and(|front| front.is_empty() || front.ends_with('/'))
        });
        let first = fits.next()?;
        fits.next().is_none().then_some(first.as_str())
    }

    /// `text` as a place, when the whole of it names a file of the project.
    pub fn place(&self, text: &str) -> Option<Spot> {
        let (path, line) = split_place(text.trim())?;
        Some(Spot { file: self.resolve(path)?.to_string(), line })
    }

    /// The words of `text` that name a file of the project with a line, and where they are.
    pub fn places(&self, text: &str) -> Vec<(Range<usize>, Spot)> {
        let part = |c: char| c.is_alphanumeric() || "/._-:$\u{2013}".contains(c);
        let mut out = Vec::new();
        let mut start = None;
        for (at, c) in text.char_indices().chain([(text.len(), ' ')]) {
            match (part(c), start) {
                (true, None) => start = Some(at),
                (false, Some(from)) => {
                    let word = text[from..at].trim_end_matches([':', '.', '-']);
                    if let Some(spot) = self.place(word).filter(|s| s.line.is_some()) {
                        out.push((from..from + word.len(), spot));
                    }
                    start = None;
                }
                _ => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(v: &str) -> Cell {
        Cell { v: v.into(), k: String::new() }
    }

    fn table() -> ResultTable {
        let rows = [("b", "10"), ("a", "9"), ("C", "")].map(|(a, b)| vec![cell(a), cell(b)]).to_vec();
        ResultTable { title: "t".into(), columns: vec!["Name".into(), "Line".into()], rows, total: 3, offset: 0 }
    }

    #[test]
    fn rows_are_filtered_by_words_and_sorted_as_numbers_or_text() {
        let t = table();
        let order = |filter: &str, sort| order_rows(&t, filter, sort, || false);
        assert_eq!(order("", Some((1, true))), [1, 0, 2]);
        assert_eq!(order("", Some((0, false))), [2, 0, 1]);
        assert_eq!(order("A", None), [1]);
        assert_eq!(order("line:1", None), [0]);
        assert_eq!(order("name:1", None), Vec::<usize>::new());
    }

    #[test]
    fn a_field_of_csv_cannot_be_a_formula() {
        assert_eq!(csv_field("=1+1"), "'=1+1");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_field("-2+3+cmd|' /C calc'!A0"), "'-2+3+cmd|' /C calc'!A0");
        assert_eq!(csv_field("-12"), "-12");
        assert_eq!(csv_field("=a,\"b\""), "\"'=a,\"\"b\"\"\"");
        let t = table();
        assert_eq!(csv(&t.columns, [&t.rows[0]]), "Name,Line\r\nb,10\r\n");
    }

    #[test]
    fn a_row_and_a_text_name_places_of_the_project_only() {
        let spot = |file: &str, line| Some(Spot { file: file.into(), line });
        let columns = ["Caller", "File", "Line"].map(String::from);
        assert_eq!(place_of_row(&columns, &[cell("m"), cell("a/B.java"), cell("41\u{2013}43")]), spot("a/B.java", Some(41)));
        assert_eq!(place_of_row(&["Where".to_string()], &[cell("x/y.go:7")]), spot("x/y.go", Some(7)));
        assert_eq!(place_of_row(&["Name".to_string()], &[cell("java.lang.String")]), None);

        let index = FileIndex::new(&["src/a/B.java".into(), "src/c/B.java".into(), "main.go".into()]);
        assert_eq!(index.resolve("a/B.java"), Some("src/a/B.java"));
        assert_eq!(index.resolve("B.java"), None, "two files have the name");
        assert_eq!(index.resolve("../main.go"), None);
        let text = "See main.go:3, and a/B.java:12-20. Not /etc/passwd:1 or gone.go:2.";
        let found = index.places(text);
        assert_eq!(found.iter().map(|(r, _)| &text[r.clone()]).collect::<Vec<_>>(), ["main.go:3", "a/B.java:12-20"]);
        assert_eq!(found[1].1, Spot { file: "src/a/B.java".into(), line: Some(12) });
    }
}
