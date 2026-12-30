//! The results of dep-scan as a table of the terminal, and the details of one of its rows.

use super::assess::{Assessment, PartKind, State, at};
use super::Row;
use crate::model::{Cell, NodeDetail, Prop, ResultTable};
use crate::views::one_line;
use std::path::Path;

/// The kind of the rows, which says how their details are made.
pub const KIND: &str = "depscan";
/// How many lines are shown before and after the one of a place.
const BEFORE: usize = 4;
const AFTER: usize = 20;

fn cell(kind: &str, value: impl AsRef<str>) -> Cell {
    Cell { v: one_line(value.as_ref()), k: kind.into() }
}

/// The parts, or only `only`, in one table. A part without rows has one that says why, so that what was
/// not looked at does not pass for nothing found. The first column is what [`detail`] finds a row by.
pub fn table(assessment: &Assessment, only: Option<PartKind>) -> ResultTable {
    let columns = ["#", "Part", "Severity", "What", "Where", "Reach", "Advice"];
    let mut rows = Vec::new();
    let mut number = 0;
    for part in &assessment.parts {
        let shown = only.is_none_or(|only| only == part.kind);
        if part.rows.is_empty() && shown {
            let advice = match &part.state {
                State::NotAssessed { why, remedy } => format!("{why} {remedy}"),
                State::Assessed => part.nothing().to_string(),
            };
            rows.push(vec![
                cell("num", ""),
                cell("", part.kind.title()),
                cell("", part.count()),
                cell("", ""),
                cell("", ""),
                cell("", ""),
                cell("", advice.trim()),
            ]);
        }
        for row in &part.rows {
            number += 1;
            if !shown {
                continue;
            }
            rows.push(vec![
                cell("num", number.to_string()),
                cell("", part.kind.title()),
                cell("", row.label()),
                cell("", if row.purl.is_empty() { &row.title } else { &row.rule }),
                cell("", row.whereabouts()),
                cell("", &row.reach),
                cell("", &row.advice),
            ]);
        }
    }
    let counts: Vec<String> =
        assessment.parts.iter().map(|p| format!("{} {}", p.kind.title().to_lowercase(), p.count())).collect();
    ResultTable {
        title: format!("dep-scan, {}: {}", crate::projects::when(assessment.ended), counts.join(", ")),
        columns: columns.map(String::from).to_vec(),
        total: rows.len() as i64,
        rows,
        offset: 0,
    }
}

/// The row that the first column of [`table`] names.
pub fn row<'a>(assessment: &'a Assessment, cells: &[Cell]) -> Option<&'a Row> {
    let number: usize = cells.first()?.v.parse().ok()?;
    assessment.parts.iter().flat_map(|p| &p.rows).nth(number.checked_sub(1)?)
}

/// All about a row, with the code of its first place when it has one in `root`.
pub fn detail(row: &Row, root: Option<&Path>) -> NodeDetail {
    let mut props: Vec<Prop> = Vec::new();
    let mut add = |label: &str, value: String| {
        if !value.is_empty() {
            props.push(Prop { label: label.into(), value });
        }
    };
    add("What", row.title.clone());
    add("Rule", row.rule.clone());
    match row.deadline {
        Some(_) => add("To be done", row.label()),
        None => add("Severity", row.label()),
    }
    add("About", row.subject.clone());
    let mut code = None;
    if let Some(place) = row.place() {
        let line = place.line.unwrap_or(1) as usize;
        let lines = root.map(|root| crate::findings::read_code(root, &place.file));
        if let Some(Ok(lines)) = &lines {
            let first = line.saturating_sub(BEFORE).max(1);
            code = Some(lines.iter().skip(first - 1).take(BEFORE + AFTER).cloned().collect::<Vec<_>>().join("\n"));
        }
        add("File", place.file.clone());
        add("Line", place.line.map(|l| l.to_string()).unwrap_or_default());
        if let Some(Err(why)) = lines {
            add("Code", why);
        }
        add("Also at", row.places.iter().skip(1).take(10).map(at).collect::<Vec<_>>().join(", "));
    }
    add("Advice", row.advice.clone());
    add("Reach", row.reach.clone());
    for (name, value) in &row.facts {
        add(name, value.clone());
    }
    NodeDetail { props, code, ..Default::default() }
}
