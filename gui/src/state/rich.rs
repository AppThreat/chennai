//! Data and words of the program written as Markdown, so that they are read as an answer is:
//! with colours, tables and blocks of code.

use chennai::agent::explain::{Kind, Line};
use chennai::agent::markdown::visible;
use serde_json::Value;

/// The most rows and columns of a result that are drawn as a table. A larger one is drawn as JSON.
const ROWS: usize = 60;
const COLUMNS: usize = 8;
/// The most characters of one cell.
const CELL: usize = 160;
/// The most bytes that are read as JSON.
const PARSED: usize = 1 << 20;

/// `text` as words that mean nothing to Markdown, on one line. The toolkit takes `\(` and `\[` for
/// the beginning of a formula, so brackets are written as entities. Without them a parenthesis has
/// no meaning, and it stays as it is.
pub fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\r' | '\t' => out.push(' '),
            '(' | ')' => out.push(c),
            '[' => out.push_str("&#91;"),
            ']' => out.push_str("&#93;"),
            c if c.is_ascii_punctuation() => out.extend(['\\', c]),
            c => out.push(c),
        }
    }
    out
}

/// A block of code, which nothing in `code` can end.
pub fn fenced(language: &str, code: &str) -> String {
    let mut ticks = 3;
    let mut run = 0;
    for c in code.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        ticks = ticks.max(run + 1);
    }
    let fence = "`".repeat(ticks);
    format!("{fence}{language}\n{code}\n{fence}\n")
}

/// The name of the language of a file, from its ending.
pub fn language(file: &str) -> &str {
    let ending = file.rsplit_once('.').map_or("", |(_, ending)| ending);
    if ending.len() <= 12 && ending.chars().all(|c| c.is_ascii_alphanumeric()) { ending } else { "" }
}

fn scalar(value: &Value) -> Option<String> {
    let text = match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(_) | Value::Number(_) => value.to_string(),
        Value::Array(items) => items.iter().map(|v| v.as_str().map(String::from)).collect::<Option<Vec<_>>>()?.join(", "),
        Value::Object(_) => return None,
    };
    (text.chars().count() <= CELL).then_some(text)
}

/// A list of objects of plain values as a table.
fn table(value: &Value) -> Option<String> {
    let rows = value.as_array().filter(|rows| (1..=ROWS).contains(&rows.len()))?;
    let mut columns: Vec<&String> = Vec::new();
    for row in rows {
        for name in row.as_object()?.keys() {
            if !columns.contains(&name) {
                columns.push(name);
            }
        }
    }
    if columns.is_empty() || columns.len() > COLUMNS {
        return None;
    }
    let line = |cells: Vec<String>| format!("| {} |\n", cells.join(" | "));
    let mut out = line(columns.iter().map(|c| escaped(&visible(c))).collect());
    out.push_str(&line(vec!["---".into(); columns.len()]));
    for row in rows {
        let cells = columns.iter().map(|c| scalar(row.get(c.as_str()).unwrap_or(&Value::Null)));
        out.push_str(&line(cells.map(|cell| cell.map(|c| escaped(&visible(&c)))).collect::<Option<_>>()?));
    }
    Some(out)
}

/// What a tool was asked with or said, to be read: a table, coloured JSON, code in the language
/// of `file`, a difference of two files or else plain text. `cut` makes a long text short.
pub fn data(text: &str, file: Option<&str>, cut: impl Fn(&str) -> String) -> String {
    let json = (text.len() <= PARSED && text.trim_start().starts_with(['{', '[']))
        .then(|| serde_json::from_str::<Value>(text).ok())
        .flatten();
    if let Some(value) = json {
        if let Some(table) = table(&value) {
            return table;
        }
        let pretty = serde_json::to_string_pretty(&value).unwrap_or_default();
        return fenced("json", &cut(&visible(&pretty)));
    }
    let patch = text.starts_with("diff --git ") || text.starts_with("--- ");
    let language = if patch { "diff" } else { file.map_or("", language) };
    fenced(language, &cut(&visible(text)))
}

/// The explanation of a finding. `file` is where it is, for the language of its code.
pub fn explanation<'a>(lines: impl Iterator<Item = &'a Line>, file: &str) -> String {
    let mut out = String::new();
    let mut code: Vec<&str> = Vec::new();
    let flush = |out: &mut String, code: &mut Vec<&str>| {
        if !code.is_empty() {
            out.push_str(&fenced(language(file), &code.join("\n")));
            out.push('\n');
            code.clear();
        }
    };
    for line in lines {
        if line.kind == Kind::Code {
            code.push(&line.text);
            continue;
        }
        flush(&mut out, &mut code);
        match line.kind {
            Kind::Heading => out.push_str(&format!("## {}\n\n", escaped(&line.text))),
            Kind::Blank => {}
            _ => {
                let number = line.text.split_once(". ").filter(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
                match number {
                    // A numbered step keeps its number.
                    Some((number, words)) => out.push_str(&format!("{number}. {}\n\n", escaped(words))),
                    None => out.push_str(&format!("{}\n\n", escaped(&line.text))),
                }
            }
        }
    }
    flush(&mut out, &mut code);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_of_objects_is_a_table_and_its_cells_mean_nothing_to_markdown() {
        let out = data(r#"[{"name":"a|b","line":3},{"name":"[x](http://y)","line":4}]"#, None, str::to_string);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 4, "{out}");
        assert!(out.contains("a\\|b") && out.contains("&#91;x&#93;(http\\:\\/\\/y)"), "{out}");
    }

    #[test]
    fn other_data_is_code_that_cannot_end_its_block() {
        assert!(data(r#"{"a":{"b":1}}"#, None, str::to_string).starts_with("```json\n{\n"));
        assert!(data("fn main() {}", Some("src/main.rs"), str::to_string).starts_with("```rs\n"));
        let out = data("a\n````\n# not a heading", None, str::to_string);
        assert!(out.starts_with("`````\n") && out.ends_with("\n`````\n"), "{out}");
        assert_eq!(language("a.b/evil ```"), "");
    }
}
