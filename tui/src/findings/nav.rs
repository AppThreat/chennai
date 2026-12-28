//! Moving between the panes of the findings view and in them, with keys and the mouse.

use super::{Findings, Pane};
use crate::app::{App, ListState, contains};
use ratatui::layout::Rect;

/// The characters that one key scrolls the code to the side.
const SIDEWAYS: usize = 8;

impl Findings {
    /// Put the keys into `pane`, and remember which one a narrow screen shows beside the list.
    pub fn set_pane(&mut self, pane: Pane) {
        match pane {
            Pane::List if self.tab() == Pane::Explained => self.tab = Some(Pane::Code),
            Pane::List => self.tab = Some(self.tab()),
            pane => self.tab = Some(pane),
        }
        self.pane = pane;
    }
}

impl App {
    /// The list that the arrow keys move in, or none for the code, which only scrolls. After a move
    /// comes [`App::sync_findings`].
    pub fn findings_list(&mut self) -> Option<(&mut ListState, usize)> {
        self.findings.follow();
        let places = self.findings.places_of_selected().len();
        self.findings.code_offset = 0;
        match self.findings.pane {
            Pane::List => {
                let entries = self.findings.entries();
                Some((&mut self.findings.list, entries))
            }
            Pane::Path => Some((&mut self.findings.places, places)),
            Pane::Code | Pane::Explained => None,
        }
    }

    /// Go from the list to the path and on to the code, which then scrolls to the side.
    pub fn next_pane(&mut self) {
        let next = match self.findings.pane {
            _ if self.findings.all.is_empty() => return,
            Pane::List if self.selected_finding().is_some() => Pane::Path,
            Pane::List if !self.findings.has_notes() => return,
            Pane::Explained => Pane::Explained,
            Pane::Code => {
                self.findings.code_column += SIDEWAYS;
                Pane::Code
            }
            _ => Pane::Code,
        };
        self.findings.set_pane(next);
    }

    /// Go back towards the list. What was left out has no path between it and the list.
    pub fn previous_pane(&mut self) {
        let next = match self.findings.pane {
            Pane::Code if self.findings.code_column > 0 => {
                self.findings.code_column = self.findings.code_column.saturating_sub(SIDEWAYS);
                Pane::Code
            }
            Pane::Code if self.selected_finding().is_some() => Pane::Path,
            _ => {
                self.findings.code_offset = 0;
                Pane::List
            }
        };
        self.findings.set_pane(next);
    }

    /// Choose another step of the path without leaving the pane.
    pub fn move_step(&mut self, down: bool) {
        self.findings.follow();
        self.findings.code_offset = 0;
        if self.findings.pane == Pane::Explained {
            self.findings.set_pane(Pane::Path);
        }
        let places = self.findings.places_of_selected().len();
        if down { self.findings.places.down(places) } else { self.findings.places.up() }
        self.findings.sync();
    }

    pub fn scroll_code(&mut self, lines: isize) {
        self.findings.code_offset += lines;
    }

    /// Handle a click in the findings view. Returns whether it was in one of its panes.
    pub fn click_findings(&mut self, col: u16, row: u16) -> bool {
        if !self.showing_findings() {
            return false;
        }
        if self.findings.asking.is_some() || self.round.is_some() {
            // The reason and the round belong to the finding that is chosen.
            return true;
        }
        let inside = |area: Option<Rect>| area.is_some_and(|a| contains(&a, col, row));
        let entry = |rows: &[(u16, usize)]| rows.iter().find(|(y, _)| *y == row).map(|(_, i)| *i);
        let tab = self.findings.tab_areas.iter().find(|(area, _)| contains(area, col, row)).map(|(_, p)| *p);
        if let Some(tab) = tab {
            if tab == Pane::Explained && self.findings.pane != Pane::Explained {
                self.explain_finding();
            } else {
                self.findings.code_offset = 0;
                self.findings.set_pane(tab);
            }
        } else if inside(self.findings.list_area) {
            self.findings.filtering = false;
            self.findings.set_pane(Pane::List);
            if let Some(i) = entry(&self.findings.list_rows) {
                self.findings.list.select(i, self.findings.entries());
            }
        } else if inside(self.findings.path_area) {
            self.findings.set_pane(Pane::Path);
            if let Some(i) = entry(&self.findings.path_rows) {
                self.findings.places.selected = i;
                self.findings.code_offset = 0;
            }
        } else if inside(self.findings.code_area) {
            if self.findings.pane != Pane::Explained {
                self.findings.set_pane(Pane::Code);
            }
        } else {
            return false;
        }
        self.findings.sync();
        true
    }

    /// Scroll the pane of the findings view under the pointer. Returns whether there was one.
    pub fn scroll_findings(&mut self, col: u16, row: u16, down: bool) -> bool {
        if !self.showing_findings() {
            return false;
        }
        if self.round.is_some() {
            self.scroll_triage(if down { 3 } else { -3 });
            return true;
        }
        if self.findings.asking.is_some() {
            return true;
        }
        let inside = |area: Option<Rect>| area.is_some_and(|a| contains(&a, col, row));
        if inside(self.findings.code_area) || self.findings.all.is_empty() {
            self.scroll_code(if down { 3 } else { -3 });
        } else if inside(self.findings.path_area) {
            self.move_step(down);
        } else if inside(self.findings.list_area) {
            let entries = self.findings.entries();
            if self.findings.pane == Pane::Explained {
                // The text is about the finding that was chosen.
                self.findings.set_pane(Pane::List);
                self.findings.code_offset = 0;
            }
            if down { self.findings.list.down(entries) } else { self.findings.list.up() }
            self.findings.sync();
        } else {
            return false;
        }
        true
    }
}
