//! What dep-scan found, as the Components section shows it beside the packages.

use super::{Open, State};
use chennai::depscan::{Assessment, Part, PartKind};
use rune::Tx;
use std::sync::Arc;

#[derive(Default)]
pub struct Security {
    /// Whether the section shows it instead of the packages.
    pub open: bool,
    pub part: usize,
    /// The chosen row of the part.
    pub chosen: usize,
    pub found: Option<Arc<Assessment>>,
}

impl Security {
    /// Take what the project has. Returns whether it is something else than before.
    pub fn update(&mut self, project: &Open) -> bool {
        let found = &project.driver.app.depscan.found;
        let same = match (found, &self.found) {
            (Some(new), Some(old)) => Arc::ptr_eq(new, old),
            (None, None) => true,
            _ => false,
        };
        if !same {
            self.found = found.clone();
            self.chosen = 0;
        }
        !same
    }

    pub fn shown(&self) -> Option<&Part> {
        self.found.as_deref()?.part(PartKind::ALL[self.part.min(PartKind::ALL.len() - 1)])
    }
}

impl State {
    /// Show what dep-scan found, or the packages.
    pub fn show_security(&mut self, open: bool) {
        self.components.security.open = open;
    }

    pub fn show_part(&mut self, part: usize, tx: &mut Tx) {
        let security = &mut self.components.security;
        (security.part, security.chosen) = (part.min(PartKind::ALL.len() - 1), 0);
        tx.scroll_to_instant("security-rows", 0.0, 0.0);
        tx.scroll_to_instant("security-detail", 0.0, 0.0);
    }

    pub fn choose_result(&mut self, at: usize, tx: &mut Tx) {
        self.components.security.chosen = at;
        tx.scroll_to_instant("security-detail", 0.0, 0.0);
    }

    pub fn move_result(&mut self, by: isize, tx: &mut Tx) {
        let count = self.components.security.shown().map_or(0, |p| p.rows.len());
        if count > 0 {
            let at = self.components.security.chosen.saturating_add_signed(by).min(count - 1);
            self.choose_result(at, tx);
            tx.scroll_into_view_in("security-rows", format!("result-line-{at}"));
        }
    }

    /// Open the code of the chosen row, when it is at a place.
    pub fn open_security_row(&mut self, tx: &mut Tx) {
        let security = &self.components.security;
        let place = security.shown().and_then(|p| p.rows.get(security.chosen)).and_then(|r| r.place().cloned());
        match place {
            Some(place) => self.open_code(&place.file, place.line),
            None => self.toast("It names no place in the code", tx),
        }
    }

    /// Start dep-scan, with an SBOM made for it when `fresh`. What came of it is shown on its page.
    pub fn start_depscan(&mut self, offline: bool, fresh: bool, tx: &mut Tx) {
        let Some(app) = self.app_mut() else { return };
        if let Err(why) = app.start_depscan(offline, fresh) {
            self.toast(format!("dep-scan was not started: {why}"), tx);
        }
    }

    pub fn stop_depscan(&mut self) {
        if let Some(app) = self.app_mut() {
            app.stop_depscan();
        }
    }
}
