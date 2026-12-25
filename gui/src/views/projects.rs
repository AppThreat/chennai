//! The open projects at the top of the sidebar, and the question before one is closed.

use crate::state::{State, command_key};
use chennai::agent::markdown::visible;
use chennai::hub::Row;
use rune::{El, Tx, col, row, text};
use rune_kit::shell::{RowStatus, SidebarRow};
use rune_kit::{Button, ButtonVariant, Dialog, Kit};

/// What a project does, in words that do not need the colour of its mark.
pub fn words(row: &Row) -> String {
    let state = if row.state.is_empty() { "starting" } else { &row.state };
    match (row.asks, row.unread) {
        (true, _) => format!("Needs you: {state}"),
        (false, true) => format!("New: {state}"),
        _ => state.to_string(),
    }
}

/// The height of a row, with a second line or without.
pub const ROW: f32 = 38.0;
pub const SHORT_ROW: f32 = 26.0;

/// One word for what a row without a second line says, if anything.
fn mark(row: &Row) -> Option<&'static str> {
    match (row.asks, row.unread, row.working) {
        (true, ..) => Some("asks"),
        (_, true, _) => Some("new"),
        (_, _, Some(_)) => Some("running"),
        _ => None,
    }
}

/// One row for each open project. A `short` one has one line, and says in full what it does when
/// asked.
pub fn rows(s: &State, k: &Kit, short: bool) -> Vec<El> {
    let sessions = s.hub.sessions().iter().enumerate();
    sessions
        .map(|(at, session)| {
            let (row, id) = (session.row(), session.id);
            let mut out = SidebarRow::new(visible(&row.name))
                .height(if short { SHORT_ROW } else { ROW })
                .selected(s.shown == Some(id))
                .on_select(move |s: &mut State, tx: &mut Tx| {
                    if let Some(at) = s.hub.index_of(id) {
                        s.switch_project(at, tx);
                    }
                })
                .on_close(move |s: &mut State, tx: &mut Tx| s.close_project(id, tx));
            if row.needs_you() {
                out = out.status(RowStatus::Attention);
            }
            let chord = (at < 9).then(|| command_key(&(at + 1).to_string()));
            let detail = mark(row).filter(|_| short).map(String::from).or(chord);
            if let Some(detail) = detail {
                out = out.detail(detail);
            }
            let said = visible(&words(row));
            if !short {
                out = out.subtitle(said.clone());
            }
            let mut out = out.build(k).key(format!("project-{at}"));
            if short {
                out = out.label(format!("{}, {said}", visible(&row.name))).help(said);
            }
            out
        })
        .collect()
}

/// The question before a project that does something is closed.
pub fn close_question(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(id) = s.closing else { return };
    let Some(at) = s.hub.index_of(id) else { return };
    let name = visible(s.hub.sessions()[at].name());
    let busy = s.busy(at).join(", ");
    let said = match busy.is_empty() {
        true => format!("{name} has nothing running any more."),
        false => format!("{name} still runs: {busy}. Closing the project ends it."),
    };
    Dialog::new("close-project", "Close the project?")
        .open(true)
        .width(460.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.closing = None)
        .child(col().w_full().child(text(said).font(k.ty.ui).color(k.c.text_base).w_full().wrap()))
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(
                    Button::new("Keep it open")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| s.closing = None)
                        .build(k)
                        .key("close-no"),
                )
                .child(
                    Button::new("Close it")
                        .variant(ButtonVariant::Submit)
                        .on_press(move |s: &mut State, tx: &mut Tx| {
                            s.end_project(id);
                            s.show_after_close(tx);
                        })
                        .build(k)
                        .key("close-yes"),
                ),
        )
        .build(k, layer);
}
