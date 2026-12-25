//! The filter and the order of a table, and the table of the components.

use super::*;

impl App {
    /// Rebuild the table's visible-row index vector from the current filter + sort.
    pub fn recompute_table_view(&mut self) {
        self.table_visible.clear();
        let Some(t) = self.output.as_ref() else {
            return;
        };
        let needle = self.table_filter.to_lowercase();
        let mut idx: Vec<usize> = (0..t.rows.len())
            .filter(|&i| {
                needle.is_empty()
                    || t.rows[i].iter().any(|c| c.v.to_lowercase().contains(&needle))
            })
            .collect();

        if let Some((col, asc)) = self.table_sort {
            idx.sort_by(|&a, &b| {
                let va = t.rows[a].get(col).map(|c| c.v.as_str()).unwrap_or("");
                let vb = t.rows[b].get(col).map(|c| c.v.as_str()).unwrap_or("");
                // Numeric when both cells parse as numbers, else case-insensitive lexicographic.
                let ord = match (va.parse::<f64>(), vb.parse::<f64>()) {
                    (Ok(x), Ok(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
                    _ => va.to_lowercase().cmp(&vb.to_lowercase()),
                };
                if asc { ord } else { ord.reverse() }
            });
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
        for idx in &store.filtered_component_indices {
            if let Some(row) = store.components.get(*idx) {
                rows.push(vec![
                    crate::model::Cell { v: row.type_display().to_string(), k: String::new() },
                    crate::model::Cell { v: row.name_display().to_string(), k: String::new() },
                    crate::model::Cell { v: row.version_display().to_string(), k: String::new() },
                    crate::model::Cell { v: row.purl_display().to_string(), k: String::new() },
                    crate::model::Cell { v: row.license_display().to_string(), k: String::new() },
                ]);
            }
        }

        let columns = vec![
            "Type".into(),
            "Name".into(),
            "Version".into(),
            "PURL".into(),
            "License".into(),
        ];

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
