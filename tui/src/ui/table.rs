//! A result as a table.

use super::draw::{self, Framed, cut, width_of};
use super::{shorten, render_scrollbar, theme::Theme};
use crate::app::{App, Panel};
use crate::model::Cell as ModelCell;
use crate::views::one_line;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

pub(super) fn style_for_kind(kind: &str, theme: &Theme) -> Style {
    match kind {
        "name" => Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
        "path" => Style::default().fg(theme.secondary),
        _ => Style::default().fg(theme.text),
    }
}

pub(super) fn column_weight(name: &str) -> u16 {
    match name {
        "Code" | "Full Name" | "Symbol" | "Imported Entity" | "Caller" | "Calls" | "Description" => 4,
        "Package" | "Path" | "Handler" => 3,
        "File" | "Name" | "Value" => 2,
        "Line Count" | "Methods" | "Size" | "Count" | "Line" | "Uses" | "Method" | "Severity" => 1,
        _ => 2,
    }
}

/// The rows that are looked at to tell numbers apart and to give them their room.
const SAMPLE: usize = 200;
/// Below this many columns a table shows fewer of its columns.
const NARROW: u16 = 50;

/// The columns of a table: where each one is, and whether its cells stand at the right.
pub(super) struct Grid {
    pub columns: Vec<Rect>,
    right: Vec<bool>,
}

impl Grid {
    /// The columns in `area`, whose first column is left for the bar of the chosen row. A column
    /// of numbers takes what its numbers need, and the others share the rest by their names.
    pub fn new(names: &[String], rows: &[Vec<ModelCell>], area: Rect) -> Grid {
        let sample = || rows.iter().take(SAMPLE);
        let right: Vec<bool> = (0..names.len())
            .map(|i| {
                let mut cells = sample().filter_map(|r| r.get(i)).filter(|c| !c.v.is_empty()).peekable();
                cells.peek().is_some() && cells.all(|c| c.k == "num")
            })
            .collect();
        let area = Rect { x: area.x.saturating_add(1), width: area.width.saturating_sub(2), ..area };
        // A narrow table, such as one beside the details, keeps the first column and the numbers.
        // Cut down to a few characters each, the other texts would say nothing.
        let narrow = area.width < NARROW && right.iter().skip(1).any(|r| !r);
        let shown: Vec<usize> = (0..names.len()).filter(|&i| !narrow || i == 0 || right[i]).collect();
        let constraints = shown.iter().map(|&i| match right[i] {
            true => {
                let widest = sample().filter_map(|r| r.get(i)).map(|c| width_of(&c.v)).max().unwrap_or(0);
                // The name keeps room for the mark of the sort.
                Constraint::Length(widest.max(width_of(&names[i]) + 2).min(24) as u16)
            }
            false => Constraint::Fill(column_weight(&names[i])),
        });
        let spacing = if area.width > 60 { 2 } else { 1 };
        let placed = Layout::horizontal(constraints).spacing(spacing).split(area);
        // A column that is left out has no width, so nothing is drawn or clicked there.
        let mut columns = vec![Rect { x: area.right(), width: 0, ..area }; names.len()];
        for (&i, at) in shown.iter().zip(placed.iter()) {
            columns[i] = *at;
        }
        Grid { columns, right }
    }

    /// The cells of a row in their columns, from the text and style of each.
    fn spans(&self, cells: impl Iterator<Item = (String, Style)>) -> Vec<Span<'static>> {
        let mut spans = Vec::new();
        let mut at = self.columns.first().map_or(0, |c| c.x);
        let placed = cells.zip(self.columns.iter().zip(&self.right)).filter(|(_, (c, _))| c.width > 0);
        for ((text, style), (column, right)) in placed {
            let room = column.width as usize;
            let text = shorten(&text, room);
            let pad = " ".repeat(room.saturating_sub(width_of(&text)));
            spans.push(Span::raw(" ".repeat(column.x.saturating_sub(at) as usize)));
            match right {
                true => spans.extend([Span::raw(pad), Span::styled(text, style)]),
                false => spans.extend([Span::styled(text, style), Span::raw(pad)]),
            }
            at = column.right();
        }
        spans
    }

    /// The names of the columns, quiet but for the one that the rows are sorted by.
    pub fn header(&self, theme: &Theme, names: &[String], sort: Option<(usize, bool)>, width: usize) -> Line<'static> {
        let cells = names.iter().enumerate().map(|(i, name)| match sort {
            Some((column, up)) if column == i => (
                format!("{name} {}", if up { "\u{25b2}" } else { "\u{25bc}" }),
                Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
            ),
            _ => (name.clone(), Style::default().fg(theme.dim)),
        });
        draw::filled(self.spans(cells), width, Style::default(), None)
    }

    pub fn row(
        &self,
        theme: &Theme,
        cells: &[ModelCell],
        width: usize,
        selected: bool,
        focused: bool,
    ) -> Line<'static> {
        let cells = cells.iter().map(|c| (one_line(&c.v), style_for_kind(&c.k, theme)));
        draw::row(theme, self.spans(cells), width, selected, focused)
    }
}

/// The frame of the table: what it lists with how many rows, and the filter at the right.
pub(super) fn table_panel(app: &App, area: Rect) -> Framed {
    let focused = app.focus == Panel::Output && !app.detail_focused;
    let Some(table) = app.output.as_ref() else { return Framed::new(area, " Output ", focused) };
    let room = area.width.saturating_sub(2) as usize;
    let filter = match (app.table_filter_edit, app.table_filter.is_empty()) {
        (true, _) => format!(" /{}_ ", one_line(&app.table_filter)),
        (false, false) => format!(" /{} ", one_line(&app.table_filter)),
        (false, true) => String::new(),
    };
    let filter = draw::cut_start(&filter, room / 2);
    let count = match app.table_visible.len() == table.rows.len() {
        true => format!("{}", table.rows.len()),
        false => format!("{} / {}", app.table_visible.len(), table.rows.len()),
    };
    // The count and the filter are kept, and the title gives way to them.
    let name = room.saturating_sub(width_of(&count) + width_of(&filter) + 4);
    let title = format!(" {} {count} ", cut(&one_line(&table.title), name));
    Framed::new(area, title, focused).note(filter)
}

/// What the Output panel shows before anything was asked.
fn render_nothing_asked(frame: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    use crate::app::InitPhase;
    let running = app.pending.is_some();
    let turning = draw::spinner(app.chat.spinner);
    let width = draw::column(area) as usize;
    let (headline, detail, keys): (String, &str, &[(&str, &str)]) = if running {
        let asked = one_line(&app.asked);
        (format!("{turning} Running {asked}"), "The answer is shown here.", &[("Tab", "next panel")])
    } else if app.is_making_atom() {
        (
            format!("{turning} Making the atom of the code"),
            "This project is not analyzed yet. Findings come when the atom is made. The bar at the top shows what \
             runs: cdxgen lists the packages, then atom reads the code. Queries can be typed already and wait for it.",
            &[("^P", "search"), ("?", "keys")],
        )
    } else if app.init_phase == InitPhase::Starting {
        (format!("{turning} Getting the project ready"), "Queries can be typed already.", &[("^P", "search")])
    } else if app.non_atom {
        (
            "Nothing was asked yet".to_string(),
            "The findings of the rules and the views need no model. For questions in words, :settings shows what is missing.",
            &[("f", "findings"), ("v", "views"), ("^P", "search"), ("?", "keys")],
        )
    } else {
        (
            "Nothing was asked yet".to_string(),
            "Open a row of the summary, or type a query below. :settings shows the model and the theme.",
            &[("f", "findings"), ("v", "views"), ("d", "data flows"), ("^P", "search"), ("?", "keys")],
        )
    };
    let detail = crate::views::wrap(detail, width);
    draw::empty_state(frame, theme, area, &headline, &detail, keys, 0);
}

/// The content of the panel of [`table_panel`], whose frame is drawn already.
pub(super) fn render_output_table(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output && !app.detail_focused;
    let inner = Framed::new(area, "", focused).inner();

    let Some(table) = app.output.as_ref() else {
        // Without a model there is nobody to ask, and before the atom is made nothing to ask about.
        let show_questions = app.agent_enabled && !app.is_making_atom() && (app.non_atom || !app.starter_questions.is_empty());
        if show_questions {
            super::agent::render_starters(frame, app, theme, inner, app.focus == Panel::Output);
        } else {
            render_nothing_asked(frame, app, theme, inner);
        }
        return;
    };

    let viewport = inner.height.saturating_sub(1) as usize; // minus header
    app.output_state.visible = viewport;
    let len = app.table_visible.len();
    let scroll = if len == 0 { 0 } else { app.output_state.scroll.min(len.saturating_sub(1)) };
    let end = (scroll + viewport).min(len);
    let width = inner.width as usize;

    let grid = Grid::new(&table.columns, &table.rows, inner);
    // Header clicks are mapped to a column for sorting by where the names are drawn.
    app.table_header_cells = grid.columns.iter().map(|r| Rect { y: inner.y, height: 1, ..*r }).collect();
    let mut lines = vec![grid.header(theme, &table.columns, app.table_sort, width)];
    lines.extend(app.table_visible[scroll..end].iter().enumerate().map(|(i, &row)| {
        let selected = scroll + i == app.output_state.selected;
        grid.row(theme, &table.rows[row], width, selected, focused)
    }));
    frame.render_widget(Paragraph::new(lines), inner);
    render_scrollbar(frame, area, theme, len, scroll, viewport);

    if len == 0 && inner.height > 1 {
        let below = Rect { y: inner.y + 1, height: inner.height - 1, ..inner };
        let wrap = |text: &str| crate::views::wrap(text, draw::column(below) as usize);
        let (headline, detail, keys): (String, Vec<String>, &[(&str, &str)]) = if table.rows.is_empty() {
            let asked = one_line(&app.asked);
            let asked = if asked.is_empty() { one_line(&table.title) } else { asked };
            (format!("There are no rows for the query: {asked}"), Vec::new(), &[("Tab", "next panel")])
        } else {
            (
                format!("No row matches /{}", one_line(&app.table_filter)),
                wrap("Press / and erase it to see all rows."),
                &[("/", "filter")],
            )
        };
        draw::empty_state(frame, theme, below, &headline, &detail, keys, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::testing::{SIZES, drawn, rendered_text, text_of};
    use crate::ui::theme::Theme;
    use crate::model::{Cell, ResultTable, Summary};

    #[test]
    fn renders_output_table_with_line_count_column() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.output = Some(std::sync::Arc::new(ResultTable {
            title: "Methods".into(),
            columns: vec!["Name".into(), "File".into(), "Line Count".into()],
            rows: vec![vec![
                Cell { v: "main".into(), k: "name".into() },
                Cell { v: "a.c".into(), k: "path".into() },
                Cell { v: "12".into(), k: "num".into() },
            ]],
            total: 1,
            offset: 0,
        }));
        app.recompute_table_view();
        app.focus = Panel::Output;
        let text = rendered_text(&mut app);
        assert!(text.contains(" Methods 1 "));
        assert!(text.contains("Line Count"));
        assert!(text.contains("main"));
        assert!(text.contains("a.c"));
    }

    fn methods_table_app() -> App {
        use crate::model::{Cell, ResultTable};
        let row = |n: &str, lc: &str| {
            vec![
                Cell { v: n.into(), k: "name".into() },
                Cell { v: lc.into(), k: "num".into() },
            ]
        };
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.output = Some(std::sync::Arc::new(ResultTable {
            title: "Methods".into(),
            columns: vec!["Name".into(), "Line Count".into()],
            rows: vec![row("charlie", "30"), row("alpha", "100"), row("bravo", "9")],
            total: 3,
            offset: 0,
        }));
        app.recompute_table_view();
        app.focus = Panel::Output;
        app
    }

    #[test]
    fn table_filter_narrows_visible_rows() {
        let mut app = methods_table_app();
        assert_eq!(app.table_visible.len(), 3);
        app.start_table_filter();
        for c in "alp".chars() {
            app.table_filter_input(c);
        }
        assert_eq!(app.table_visible.len(), 1);
        let text = rendered_text(&mut app);
        assert!(text.contains("alpha"));
        assert!(!text.contains("charlie"));
        assert!(text.contains("/alp"));
    }

    #[test]
    fn clicking_a_column_header_sorts_by_it() {
        let mut app = methods_table_app();
        // Render once so the header-cell rects are populated.
        let _ = rendered_text(&mut app);
        assert!(!app.table_header_cells.is_empty());
        // Click within the second column's header cell.
        let cell = app.table_header_cells[1];
        app.on_click(cell.x + 1, cell.y);
        assert_eq!(app.table_sort, Some((1, true)));
        let order: Vec<&str> =
            app.table_visible.iter().map(|&i| app.output.as_ref().unwrap().rows[i][1].v.as_str()).collect();
        assert_eq!(order, vec!["9", "30", "100"]);
        // Clicking the same header again flips the direction.
        app.on_click(cell.x + 1, cell.y);
        assert_eq!(app.table_sort, Some((1, false)));
    }

    #[test]
    fn table_sort_orders_rows_numerically_and_lexically() {
        let mut app = methods_table_app();
        // Sort by Line Count (column 1): numeric, ascending → 9, 30, 100.
        app.sort_by_column(1);
        let order: Vec<&str> =
            app.table_visible.iter().map(|&i| app.output.as_ref().unwrap().rows[i][1].v.as_str()).collect();
        assert_eq!(order, vec!["9", "30", "100"]);
        // Toggle to descending.
        app.sort_by_column(1);
        let order: Vec<&str> =
            app.table_visible.iter().map(|&i| app.output.as_ref().unwrap().rows[i][1].v.as_str()).collect();
        assert_eq!(order, vec!["100", "30", "9"]);
        // Sort by Name (column 0): lexicographic ascending.
        app.sort_by_column(0);
        let names: Vec<&str> =
            app.table_visible.iter().map(|&i| app.output.as_ref().unwrap().rows[i][0].v.as_str()).collect();
        assert_eq!(names, vec!["alpha", "bravo", "charlie"]);
    }

    #[test]
    fn a_table_without_rows_says_for_which_query() {
        for (width, height) in SIZES {
            let mut app = methods_table_app();
            app.table_filter = "zzz".into();
            app.recompute_table_view();
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("No row matches /zzz"), "{width}x{height}");
            std::sync::Arc::make_mut(app.output.as_mut().unwrap()).rows.clear();
            app.table_filter.clear();
            app.asked = "atom.call.name(\"none\")".into();
            app.recompute_table_view();
            let screen = text_of(&drawn(&mut app, &Theme::dark(), width, height));
            assert!(screen.contains("There are no rows for the query: atom.call.name(\"none\")"), "{width}x{height}");
        }
    }

    #[test]
    fn numbers_stand_at_the_right_and_the_header_is_where_it_is_clicked() {
        for (width, height) in SIZES {
            for theme in [Theme::dark(), Theme::light(), Theme::no_color()] {
                let mut app = methods_table_app();
                app.sort_by_column(1);
                let screen = drawn(&mut app, &theme, width, height);
                let lines = crate::ui::testing::lines_of(&screen);
                let cell = app.table_header_cells[1];
                let column = |y: u16| -> String {
                    lines[y as usize].chars().skip(cell.x as usize).take(cell.width as usize).collect()
                };
                assert!(column(cell.y).ends_with("Line Count \u{25b2}"), "{width}x{height}: {}", column(cell.y));
                for (offset, number) in [(1, "9"), (2, "30"), (3, "100")] {
                    let shown = column(cell.y + offset);
                    assert_eq!(shown.trim(), number);
                    assert!(shown.ends_with(number), "{width}x{height}: {shown:?}");
                }
                app.on_click(cell.right() - 1, cell.y);
                assert_eq!(app.table_sort, Some((1, false)));
            }
        }
    }

    #[test]
    fn the_chosen_row_fills_the_panel_and_wide_characters_keep_the_columns() {
        for (width, height) in SIZES {
            let mut app = methods_table_app();
            std::sync::Arc::make_mut(app.output.as_mut().unwrap()).rows[0][0].v =
                "\u{6f22}\u{5b57}".repeat(200);
            let theme = Theme::dark();
            let screen = drawn(&mut app, &theme, width, height);
            let header = app.table_header_cells[0];
            let row = header.y + 1;
            assert_eq!(screen[(header.x - 1, row)].symbol(), "\u{258c}");
            // The cell behind a wide character is left blank by the backend.
            let behind = |x: u16| Span::raw(screen[(x - 1, row)].symbol()).width() == 2;
            for x in (header.x - 1..width - 1).filter(|&x| !behind(x)) {
                assert_eq!(screen[(x, row)].bg, theme.selection, "{width}x{height} at {x}");
            }
            let number = app.table_header_cells[1].right() - 1;
            assert_eq!(screen[(number, row)].symbol(), "0", "{width}x{height}");
        }
    }

    #[test]
    fn a_narrow_table_keeps_the_names_and_the_numbers() {
        let names: Vec<String> = ["Name", "Full Name", "File", "Line Count"].map(String::from).to_vec();
        let number = Cell { v: "7".into(), k: "num".into() };
        let text = Cell { v: "x".into(), k: "code".into() };
        let rows = vec![vec![text.clone(), text.clone(), text, number]];
        let grid = Grid::new(&names, &rows, Rect::new(0, 0, 32, 5));
        let widths: Vec<u16> = grid.columns.iter().map(|c| c.width).collect();
        assert!(widths[0] > 10 && widths[3] >= 12, "{widths:?}");
        assert_eq!((widths[1], widths[2]), (0, 0));
        let wide = Grid::new(&names, &rows, Rect::new(0, 0, 120, 5));
        assert!(wide.columns.iter().all(|c| c.width > 0));
    }
}
