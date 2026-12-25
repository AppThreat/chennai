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

/// One row for each open project.
pub fn rows(s: &State, k: &Kit) -> Vec<El> {
    let sessions = s.hub.sessions().iter().enumerate();
    sessions
        .map(|(at, session)| {
            let (row, id) = (session.row(), session.id);
            let mut out = SidebarRow::new(visible(&row.name))
                .subtitle(visible(&words(row)))
                .height(38.0)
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
            if at < 9 {
                out = out.detail(command_key(&(at + 1).to_string()));
            }
            out.build(k).key(format!("project-{at}"))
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
