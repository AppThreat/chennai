//! The source code that the details of a row come with.

use super::*;
use crate::agent::markdown::visible;
use crate::highlight::{self, Marks};

/// Lines of source code, ready to be shown.
#[derive(Debug, Clone, Default)]
pub struct SourceText {
    /// The number that the first line has in its file.
    pub first_line: usize,
    pub lines: Vec<String>,
    pub marks: Marks,
    /// The number of the line that the row is about, when it is about one.
    pub chosen: Option<usize>,
}

impl SourceText {
    /// The code of `detail`. The engine says where it begins in the line of its properties: the
    /// lines of a method as they are, and those around a call or a result of dep-scan from four lines
    /// above it.
    fn of(detail: &NodeDetail, kind: Option<&str>) -> Option<SourceText> {
        let code = detail.code.as_deref()?;
        let prop = |name: &str| detail.props.iter().find(|p| p.label == name).map(|p| p.value.as_str());
        let line: Option<usize> = prop("Line")
            .map(|v| v.chars().take_while(char::is_ascii_digit).collect::<String>())
            .and_then(|v| v.parse().ok());
        let call = matches!(kind, Some("calls" | crate::depscan::table::KIND));
        let first_line = match line {
            Some(line) if call => line.saturating_sub(4).max(1),
            Some(line) => line,
            None => 1,
        };
        let lines: Vec<String> =
            code.lines().map(|l| visible(&l.replace('\t', "    ").replace('\r', ""))).collect();
        let marks = highlight::highlight(prop("File").unwrap_or_default(), &lines);
        Some(SourceText { first_line, lines, marks, chosen: line.filter(|_| call) })
    }
}

impl App {
    /// Show the details of a row, with their code.
    pub fn show_detail(&mut self, mut detail: NodeDetail) {
        for prop in &mut detail.props {
            prop.value = views::one_line(&prop.value);
        }
        for cell in detail.child_rows.iter_mut().flatten() {
            cell.v = views::one_line(&cell.v);
        }
        for node in &mut detail.call_tree {
            node.label = views::one_line(&node.label);
            node.file = views::one_line(&node.file);
        }
        self.detail_source = SourceText::of(&detail, self.detail_query_kind.as_deref());
        self.detail = Some(detail);
        self.detail_focused = false;
        self.detail_child_scroll = 0;
        self.detail_code_scroll = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Prop, Summary};

    fn detail(line: &str, code: &str) -> NodeDetail {
        NodeDetail {
            props: vec![
                Prop { label: "File".into(), value: "a/B.java".into() },
                Prop { label: "Line".into(), value: line.into() },
            ],
            code: Some(code.into()),
            ..Default::default()
        }
    }

    #[test]
    fn the_lines_of_a_method_and_around_a_call_have_their_numbers_in_the_file() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.detail_query_kind = Some("methods".into());
        app.show_detail(detail("41\u{2013}43", "void f() {\n\treturn;\u{1b}[2J\n}"));
        let source = app.detail_source.as_ref().unwrap();
        assert_eq!((source.first_line, source.chosen), (41, None));
        assert!(!source.lines[1].contains('\u{1b}') && source.lines[1].starts_with("    return;"));
        assert!(!source.marks[0].is_empty());

        app.detail_query_kind = Some("calls".into());
        app.show_detail(detail("2", "a\nb();"));
        let source = app.detail_source.as_ref().unwrap();
        assert_eq!((source.first_line, source.chosen), (1, Some(2)));
    }
}
