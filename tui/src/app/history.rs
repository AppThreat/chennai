//! The views that were shown, to go back and forth between them.
//!
//! [`App::record_place`] is called before and after each thing the user does, so that a view is
//! kept with the row that was chosen in it last. An interface that calls the methods of [`App`]
//! itself calls it in the same way.

use super::*;
use crate::findings::Pane;
use std::collections::BTreeSet;
use std::thread;

/// The most views that are kept.
const KEPT: usize = 30;
/// The most rows that the views keep together. The view that is shown and the one before it stay
/// whatever they hold, so that a large table can be gone back to.
const KEPT_ROWS: usize = 20_000;

/// A view with its content and where the user was in it.
struct Place {
    screen: Screen,
    /// Which result it is, for tables and flows.
    result: u64,
    content: Content,
}

enum Content {
    Findings { selected: usize, pane: Pane },
    Table {
        table: Arc<ResultTable>,
        kind: Option<String>,
        view: Option<View>,
        filter: String,
        sort: Option<(usize, bool)>,
        /// The rows that the filter and the order give, so that they are not made again.
        visible: Vec<usize>,
        selected: (usize, usize),
        detail: Option<Box<(NodeDetail, Option<SourceText>)>>,
        components: Option<Components>,
    },
    Flows {
        flows: FlowSet,
        view: Option<View>,
        subflows: bool,
        hide_mitigated: bool,
        selected: (usize, usize),
        pane: FlowPane,
        row: usize,
        expanded: HashSet<(String, i64)>,
        /// The ticked flows, and whether those that are set aside are listed.
        work: (BTreeSet<usize>, bool),
    },
    Agent { scroll: usize, follow: bool },
}

impl Content {
    /// How many rows of results the view holds.
    fn rows(&self) -> usize {
        match self {
            Content::Findings { .. } | Content::Agent { .. } => 0,
            Content::Table { table, .. } => table.rows.len(),
            Content::Flows { flows, .. } => flows.flows.iter().map(|f| 1 + f.steps.len()).sum(),
        }
    }
}

/// Give up a view. A large result takes long to free, so a thread does it.
fn discard(place: Place) {
    if place.content.rows() > KEPT_ROWS {
        thread::spawn(move || drop(place));
    }
}

#[derive(Default)]
pub struct History {
    places: Vec<Place>,
    /// The place that is shown, or was shown last.
    at: usize,
}

impl History {
    /// How many views are kept, and which of them is the current one.
    pub fn position(&self) -> (usize, usize) {
        (self.places.len(), self.at)
    }
}

impl App {
    /// The view that is shown, as far as it can be come back to.
    fn identity(&self) -> Option<(Screen, u64)> {
        match self.screen() {
            // The list and the tree of the components are one place.
            Screen::Table | Screen::Tree => Some((Screen::Table, self.result)),
            Screen::Flows => Some((Screen::Flows, self.result)),
            screen @ (Screen::Findings | Screen::Agent) => Some((screen, 0)),
            Screen::Start | Screen::Failure => None,
        }
    }

    /// Keep the view that is shown, with where the user is in it.
    pub fn record_place(&mut self) {
        let Some((screen, result)) = self.identity() else { return };
        let same = self.history.places.get(self.history.at).is_some_and(|p| (p.screen, p.result) == (screen, result));
        if same {
            let mut place = self.history.places.remove(self.history.at);
            self.update(&mut place.content);
            self.history.places.insert(self.history.at, place);
            return;
        }
        let Some(content) = self.content_of(screen) else { return };
        let history = &mut self.history;
        if !history.places.is_empty() {
            history.places.drain(history.at + 1..).for_each(discard);
        }
        history.places.push(Place { screen, result, content });
        let mut rows: usize = history.places.iter().map(|p| p.content.rows()).sum();
        // The oldest views give way.
        while history.places.len() > KEPT || history.places.len() > 2 && rows > KEPT_ROWS {
            let oldest = history.places.remove(0);
            rows -= oldest.content.rows();
            discard(oldest);
        }
        history.at = history.places.len() - 1;
    }

    fn content_of(&self, screen: Screen) -> Option<Content> {
        let mut content = match screen {
            Screen::Findings => Content::Findings { selected: 0, pane: Pane::List },
            Screen::Agent => Content::Agent { scroll: 0, follow: true },
            Screen::Table | Screen::Tree => Content::Table {
                table: self.output.clone()?,
                kind: self.detail_query_kind.clone(),
                view: self.view,
                filter: String::new(),
                sort: None,
                visible: Vec::new(),
                selected: (0, 0),
                detail: None,
                components: None,
            },
            Screen::Flows => Content::Flows {
                flows: self.flows.clone()?,
                view: self.view,
                subflows: false,
                hide_mitigated: false,
                selected: (0, 0),
                pane: FlowPane::List,
                row: 0,
                expanded: HashSet::new(),
                work: Default::default(),
            },
            Screen::Start | Screen::Failure => return None,
        };
        self.update(&mut content);
        Some(content)
    }

    /// Take over what can change in a view without it becoming another one.
    fn update(&self, content: &mut Content) {
        match content {
            Content::Findings { selected, pane } => {
                (*selected, *pane) = (self.findings.list.selected, self.findings.pane);
            }
            Content::Agent { scroll, follow } => (*scroll, *follow) = (self.chat.scroll, self.chat.auto_scroll),
            Content::Table { filter, sort, visible, selected, detail, components, .. } => {
                components.clone_from(&self.components);
                if visible.is_empty() || *filter != self.table_filter || *sort != self.table_sort {
                    visible.clone_from(&self.table_visible);
                }
                filter.clone_from(&self.table_filter);
                *sort = self.table_sort;
                *selected = (self.output_state.selected, self.output_state.scroll);
                *detail = self.detail.clone().map(|d| Box::new((d, self.detail_source.clone())));
            }
            Content::Flows { subflows, hide_mitigated, selected, pane, row, expanded, work, .. } => {
                work.0.clone_from(&self.flow_work.work.ticked);
                work.1 = self.flow_work.work.show_aside;
                (*subflows, *hide_mitigated) = (self.show_subflows, self.hide_mitigated);
                *selected = (self.flow_state.selected, self.flow_state.scroll);
                (*pane, *row) = (self.flow_pane, self.flow_row);
                expanded.clone_from(&self.expanded_lines);
            }
        }
    }

    /// Go to the view before this one, or after it.
    pub fn go_through_history(&mut self, back: bool) {
        if self.chat_in_front() {
            self.status = "the agent is still running; press Esc to stop it".into();
            return;
        }
        self.record_place();
        // Over a message of a failure the view before is the one under it.
        let here = self.identity();
        let History { places, at } = &self.history;
        let on_it = places.get(*at).is_some_and(|p| Some((p.screen, p.result)) == here);
        let next = match back {
            true if !on_it => (!places.is_empty()).then_some(*at),
            true => at.checked_sub(1),
            false => (at + 1 < places.len()).then_some(at + 1),
        };
        let Some(next) = next else {
            self.status = if back { "no view before this one" } else { "no view after this one" }.into();
            return;
        };
        self.cancel_flow();
        self.history.at = next;
        self.restore(next);
        let (kept, at) = self.history.position();
        self.status = format!("view {} of {kept}", at + 1);
    }

    fn restore(&mut self, index: usize) {
        let history = std::mem::take(&mut self.history);
        let place = &history.places[index];
        self.failure = None;
        self.result = place.result;
        self.chosen = Some(place.screen);
        self.output = None;
        self.flows = None;
        self.detail = None;
        self.detail_source = None;
        self.detail_focused = false;
        self.table_filter_edit = false;
        self.view = None;
        // The findings give way to any result, and to an answer unless they were asked for.
        self.findings.before_agent = place.screen == Screen::Findings;
        self.focus = Panel::Output;
        match &place.content {
            Content::Findings { selected, pane } => {
                self.findings.open = true;
                self.findings.list.selected = (*selected).min(self.findings.entries().saturating_sub(1));
                self.findings.pane = *pane;
            }
            Content::Agent { scroll, follow } => {
                (self.chat.scroll, self.chat.auto_scroll) = (*scroll, *follow);
            }
            Content::Table { table, kind, view, filter, sort, visible, selected, detail, components } => {
                self.output = Some(table.clone());
                // Those of an SBOM that is gone have nothing to show.
                self.components = components.clone().filter(|c| c.of == self.bom_made);
                self.detail_query_kind.clone_from(kind);
                self.view = *view;
                self.table_filter.clone_from(filter);
                self.table_sort = *sort;
                (self.output_state.selected, self.output_state.scroll) = *selected;
                match visible.is_empty() {
                    true => self.recompute_table_view(),
                    false => self.table_visible.clone_from(visible),
                }
                if let Some((detail, source)) = detail.as_deref() {
                    self.detail = Some(detail.clone());
                    self.detail_source.clone_from(source);
                }
            }
            Content::Flows { flows, view, subflows, hide_mitigated, selected, pane, row, expanded, work } => {
                self.flows = Some(flows.clone());
                self.new_flow_work(work.0.clone(), work.1);
                self.view = *view;
                (self.show_subflows, self.hide_mitigated) = (*subflows, *hide_mitigated);
                (self.flow_state.selected, self.flow_state.scroll) = *selected;
                self.recompute_flow_visible();
                self.expanded_lines.clone_from(expanded);
                self.flow_detail_id = self.selected_flow().map(|f| f.id);
                (self.flow_pane, self.flow_row) = (*pane, *row);
                self.follow_flow();
            }
        }
        self.history = history;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Cell, Summary};

    fn table(title: &str, rows: usize) -> Outcome {
        let rows = (0..rows).map(|i| vec![Cell { v: format!("{title}{i}"), k: "name".into() }]).collect();
        let table = ResultTable { title: title.into(), columns: vec!["Name".into()], rows, total: 0, offset: 0 };
        Outcome::Table(table, None)
    }

    fn show(app: &mut App, title: &str) {
        app.record_place();
        app.settle(table(title, 5));
        app.record_place();
    }

    fn title(app: &App) -> &str {
        app.output.as_ref().map_or("", |t| t.title.as_str())
    }

    fn app() -> App {
        App::new(None, "x.atom".into(), Summary::default(), None)
    }

    #[test]
    fn going_back_and_forward_keeps_the_chosen_row_of_each_view() {
        let mut app = app();
        show(&mut app, "a");
        app.output_state.select(3, 5);
        show(&mut app, "b");
        app.output_state.select(1, 5);
        app.go_through_history(true);
        assert_eq!((title(&app), app.output_state.selected, app.screen()), ("a", 3, Screen::Table));
        app.go_through_history(true);
        assert_eq!((title(&app), app.status.as_str()), ("a", "no view before this one"));
        app.go_through_history(false);
        assert_eq!((title(&app), app.output_state.selected), ("b", 1));
        app.go_through_history(false);
        assert_eq!(app.status, "no view after this one");
    }

    #[test]
    fn a_new_view_after_going_back_drops_those_that_were_ahead() {
        let mut app = app();
        show(&mut app, "a");
        show(&mut app, "b");
        app.go_through_history(true);
        show(&mut app, "c");
        assert_eq!(app.history.position(), (2, 1));
        app.go_through_history(true);
        assert_eq!(title(&app), "a");
    }

    #[test]
    fn the_history_shares_the_rows_of_a_table_with_what_is_shown() {
        let mut app = app();
        show(&mut app, "a");
        app.sort_by_column(0);
        app.sort_by_column(0);
        let (rows, order) = (app.output.clone().unwrap(), app.table_visible.clone());
        show(&mut app, "b");
        app.go_through_history(true);
        assert!(Arc::ptr_eq(&rows, app.output.as_ref().unwrap()), "no copy of the table");
        assert_eq!(app.table_visible, order, "the order is kept and not made again");
    }

    #[test]
    fn the_history_is_bounded() {
        let mut app = app();
        for i in 0..KEPT + 20 {
            show(&mut app, &i.to_string());
        }
        assert_eq!(app.history.position(), (KEPT, KEPT - 1));
    }

    #[test]
    fn the_rows_that_the_history_keeps_are_bounded() {
        let mut app = app();
        let show = |app: &mut App, name: &str, rows: usize| {
            app.record_place();
            app.settle(table(name, rows));
            app.record_place();
        };
        show(&mut app, "a", KEPT_ROWS / 2);
        show(&mut app, "b", KEPT_ROWS / 2);
        assert_eq!(app.history.position(), (2, 1));
        show(&mut app, "c", 1);
        assert_eq!(app.history.position(), (2, 1), "a gave way");
        show(&mut app, "d", KEPT_ROWS + 1);
        assert_eq!(app.history.position(), (2, 1), "the view before stays");
        show(&mut app, "e", 1);
        assert_eq!(app.history.position(), (2, 1), "d can be gone back to");
        app.go_through_history(true);
        assert_eq!(app.output.as_ref().unwrap().rows.len(), KEPT_ROWS + 1);
        app.go_through_history(false);
        show(&mut app, "f", 1);
        assert_eq!(app.history.position(), (2, 1), "d gave way");
    }

    #[test]
    fn the_findings_an_answer_and_a_failure_are_passed_through() {
        let mut app = app();
        app.show_findings();
        app.record_place();
        app.chat.transcript.push(AgentEntry::Text("an answer".into()));
        app.findings.before_agent = false;
        app.record_place();
        assert_eq!(app.screen(), Screen::Agent);
        show(&mut app, "a");
        app.go_through_history(true);
        assert_eq!(app.screen(), Screen::Agent);
        app.go_through_history(true);
        assert_eq!(app.screen(), Screen::Findings);
        app.go_through_history(false);
        assert_eq!(app.screen(), Screen::Agent);
        app.settle(Outcome::Error("no".into()));
        app.go_through_history(true);
        assert_eq!(app.screen(), Screen::Agent, "the view under the message");
    }

    #[test]
    fn brackets_go_through_the_views_outside_text_and_alt_arrows_everywhere() {
        use crate::keys::handle_key;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let mut app = app();
        show(&mut app, "a");
        show(&mut app, "b");
        app.focus = Panel::Output;
        let press = |app: &mut App, code, held| handle_key(app, KeyEvent::new(code, held), std::path::Path::new("."));
        press(&mut app, KeyCode::Char('['), KeyModifiers::NONE);
        assert_eq!(title(&app), "a");
        press(&mut app, KeyCode::Char(']'), KeyModifiers::NONE);
        assert_eq!(title(&app), "b");
        app.focus = Panel::Repl;
        press(&mut app, KeyCode::Char('['), KeyModifiers::NONE);
        assert_eq!((title(&app), app.repl.text().as_str()), ("b", "["));
        press(&mut app, KeyCode::Left, KeyModifiers::ALT);
        assert_eq!(title(&app), "a");
        assert_eq!(app.repl.text(), "[", "what was typed stays");
    }
}
