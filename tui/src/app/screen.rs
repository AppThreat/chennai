//! Which view the Output panel shows.

use super::*;

/// What the Output panel shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// Nothing was asked yet: the starter questions, or what can be done.
    Start,
    Findings,
    Table,
    /// The components of the SBOM as a tree.
    Tree,
    Flows,
    /// The answer of the agent.
    Agent,
    /// The message of something that failed, over what was there.
    Failure,
}

impl App {
    /// The view that the Output panel shows now.
    ///
    /// Who shows a result says so with [`App::chosen`]. A choice whose content is gone by now
    /// does not count.
    pub fn screen(&self) -> Screen {
        if self.failure.is_some() {
            return Screen::Failure;
        }
        if self.showing_findings() {
            return Screen::Findings;
        }
        if self.chat_in_front() {
            return Screen::Agent;
        }
        let answer = !self.chat.transcript.is_empty();
        let table = if self.tree_page().is_some() { Screen::Tree } else { Screen::Table };
        match self.chosen {
            Some(Screen::Table) if self.output.is_some() => table,
            Some(Screen::Flows) if self.flows.is_some() => Screen::Flows,
            Some(Screen::Agent) if answer => Screen::Agent,
            _ if answer && self.output.is_none() && self.flows.is_none() => Screen::Agent,
            _ if self.flows.is_some() => Screen::Flows,
            _ if self.output.is_some() => table,
            _ => Screen::Start,
        }
    }

    /// The number of the table or the flows that are shown. Another number means another result.
    pub fn result_number(&self) -> u64 {
        self.result
    }

    /// Show a new result of `screen`, which the history tells apart from the one before.
    pub(crate) fn choose(&mut self, screen: Screen) {
        self.chosen = Some(screen);
        self.results += 1;
        self.result = self.results;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Summary;

    #[test]
    fn the_view_follows_what_was_shown_last() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        assert_eq!(app.screen(), Screen::Start);
        app.install_table(ResultTable::default(), None);
        assert_eq!(app.screen(), Screen::Table);
        app.show_findings();
        assert_eq!(app.screen(), Screen::Findings);
        app.settle(Outcome::Flows(FlowSet::default()));
        assert_eq!(app.screen(), Screen::Flows);
        app.settle(Outcome::Error("no".into()));
        assert_eq!(app.screen(), Screen::Failure);
    }
}
