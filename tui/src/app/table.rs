//! The filter and the order of a table, and the table of the components.

use super::*;

/// Whether `text` holds `needle`, which is in lower case. Plain ASCII, which most cells are, is
/// compared as it is, without a copy in lower case.
fn holds(text: &str, needle: &str) -> bool {
    if !text.is_ascii() {
        return text.to_lowercase().contains(needle);
    }
    let (text, needle) = (text.as_bytes(), needle.as_bytes());
    let Some((first, rest)) = needle.split_first() else { return true };
    let either = [*first, first.to_ascii_uppercase()];
    let mut from = 0;
    while let Some(at) = text[from..].iter().position(|b| either.contains(b)) {
        from += at + 1;
        if text.get(from..from + rest.len()).is_some_and(|t| t.eq_ignore_ascii_case(rest)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
thread_local! {
    /// How often a cell was read to be sorted by.
    static KEYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a cell is sorted by: the number that it is, and its text in lower case.
struct SortKey {
    number: Option<f64>,
    text: String,
}

impl SortKey {
    fn of(cell: &str) -> SortKey {
        #[cfg(test)]
        KEYS.set(KEYS.get() + 1);
        SortKey { number: cell.parse().ok(), text: cell.to_lowercase() }
    }

    /// By number when both cells are numbers, else by text without regard to case.
    fn order(&self, other: &SortKey) -> std::cmp::Ordering {
        match (self.number, other.number) {
            (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
            _ => self.text.cmp(&other.text),
        }
    }
}

impl App {
    /// Rebuild the table's visible-row index vector from the current filter + sort.
    pub fn recompute_table_view(&mut self) {
        self.table_visible.clear();
        let Some(t) = self.output.as_ref() else {
            return;
        };
        let needle = self.table_filter.to_lowercase();
        let mut idx: Vec<usize> = (0..t.rows.len())
            .filter(|&i| needle.is_empty() || t.rows[i].iter().any(|c| holds(&c.v, &needle)))
            .collect();

        if let Some((col, asc)) = self.table_sort {
            // Each cell is read once, and not again for every comparison.
            let mut keyed: Vec<(SortKey, usize)> =
                idx.into_iter().map(|i| (SortKey::of(t.rows[i].get(col).map_or("", |c| &c.v)), i)).collect();
            keyed.sort_by(|a, b| {
                let ord = a.0.order(&b.0);
                if asc { ord } else { ord.reverse() }
            });
            idx = keyed.into_iter().map(|(_, i)| i).collect();
        }

        self.table_visible = idx;
        // Keep the selection within the new visible range.
        self.output_state.select(self.output_state.selected, self.table_visible.len());
    }

    pub fn start_table_filter(&mut self) {
        self.table_filter_edit = true;
    }

    pub fn end_table_filter(&mut self) {
        self.table_filter_edit = false;
    }

    /// Esc while filtering clears the filter and exits edit mode.
    pub fn clear_table_filter(&mut self) {
        self.table_filter.clear();
        self.table_filter_edit = false;
        self.recompute_table_view();
        self.say_rows_shown();
    }

    /// Say how many rows the filter lets through.
    fn say_rows_shown(&mut self) {
        if let Some(table) = &self.output {
            let (shown, all) = (self.table_visible.len(), table.rows.len());
            self.status = format!("{}: showing {shown} of {all} row(s)", table.title);
        }
    }

    pub fn table_filter_input(&mut self, c: char) {
        self.table_filter.push(c);
        self.output_state.select(0, self.table_visible.len());
        self.recompute_table_view();
        self.say_rows_shown();
    }

    pub fn table_filter_backspace(&mut self) {
        self.table_filter.pop();
        self.recompute_table_view();
        self.say_rows_shown();
    }

    /// Sort by `col`; sorting by the active column again flips the direction.
    pub fn sort_by_column(&mut self, col: usize) {
        let asc = match self.table_sort {
            Some((c, a)) if c == col => !a,
            _ => true,
        };
        self.table_sort = Some((col, asc));
        self.recompute_table_view();
    }

    /// Number of columns in the current table (for bounding sort-column keys).
    pub fn table_columns(&self) -> usize {
        self.output.as_ref().map(|t| t.columns.len()).unwrap_or(0)
    }

    /// Build a ResultTable from the BOM store's components and show it in the output panel.
    /// Optionally filter by a search query.
    pub fn show_bom_table(&mut self, filter: Option<&str>) {
        let loaded = self.bom_store.as_ref().map(|s| s.loaded).unwrap_or(false);
        if !loaded {
            self.status = "no BOM data available. Generate one with: cdxgen -o sbom-<lang>-<lifecycle>.cdx.json <source_dir>".into();
            return;
        }

        // Clone the store to avoid borrow conflicts, then apply optional filter.
        let mut cloned = self.bom_store.as_ref().unwrap().clone();
        if let Some(q) = filter {
            cloned.search_components(q);
        }
        self.show_bom_store_table(&cloned);
    }

    pub(crate) fn show_bom_store_table(&mut self, store: &BomStore) {
        let mut rows = Vec::new();
        // dep-scan says what is known of a package when it has looked at them.
        let looked = self.depscan.found.clone().filter(|f| f.parts.iter().any(|p| {
            p.kind == crate::depscan::PartKind::Vulnerabilities && p.state == crate::depscan::State::Assessed
        }));
        for idx in &store.filtered_component_indices {
            if let Some(row) = store.components.get(*idx) {
                rows.push(vec![
                    crate::model::Cell { v: row.type_display().to_string(), k: String::new() },
                    crate::model::Cell { v: row.name_display().to_string(), k: String::new() },
                    crate::model::Cell { v: row.version_display().to_string(), k: String::new() },
                    crate::model::Cell { v: row.purl_display().to_string(), k: String::new() },
                    crate::model::Cell { v: row.license_display().to_string(), k: String::new() },
                ]);
                if let (Some(found), Some(cells)) = (&looked, rows.last_mut()) {
                    cells.push(crate::model::Cell { v: found.known_of(row.purl_display()).to_string(), k: "num".into() });
                }
            }
        }

        let mut columns: Vec<String> = vec![
            "Type".into(),
            "Name".into(),
            "Version".into(),
            "PURL".into(),
            "License".into(),
        ];
        columns.extend(looked.map(|_| "Vulnerabilities".to_string()));

        let table = ResultTable {
            title: format!("BOM Components ({})", store.total_components),
            columns,
            rows,
            total: store.total_components as i64,
            offset: 0,
        };

        self.view = None;
        self.install_table(table, None);
        self.status = format!("BOM: {} components, {} dependencies, {} services",
            store.total_components, store.total_dependencies, store.total_services);
        self.focus = Panel::Output;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorting_reads_each_cell_of_the_column_once() {
        let rows = (0..1000).map(|i| vec![crate::model::Cell { v: format!("{}", i * 7919 % 1000), k: "num".into() }]);
        let mut app = App::new(None, "x.atom".into(), crate::model::Summary::default(), None);
        let table = ResultTable { columns: vec!["Line".into()], rows: rows.collect(), ..Default::default() };
        app.install_table(table, None);
        KEYS.set(0);
        app.sort_by_column(0);
        assert_eq!(KEYS.get(), 1000);
        assert_eq!(app.table_visible.len(), 1000);
    }

    #[test]
    fn a_needle_is_found_without_regard_to_case_as_a_copy_in_lower_case_would_find_it() {
        let texts = ["", "Handler", "aaAB", "path/To/File.java:12", "ÄPFEL und Birnen", "K\u{212a}", "abab"];
        let needles = ["", "handler", "aab", "file.java", "äpfel", "k", "bab", "babab", "x"];
        for text in texts {
            for needle in needles {
                assert_eq!(holds(text, needle), text.to_lowercase().contains(needle), "{text:?} {needle:?}");
            }
        }
    }
}
