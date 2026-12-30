//! The row of what can be done with several flows at once, and the question why they are dismissed.

use super::button;
use crate::state::State;
use crate::state::explore::FlowsShown;
use rune::{El, Key, KeyEvent, Tx, row, text};
use rune_kit::{Button, ButtonVariant, Dialog, Kit, TextInput};

/// The commands about the ticked flows, or about the chosen one while none is ticked.
pub fn bar(s: &State, k: &Kit, shown: &FlowsShown) -> El {
    let work = &shown.work;
    let ticked = work.ticked_words(&shown.listed);
    let some = ticked.is_some();
    let words = ticked.unwrap_or_else(|| "None ticked, so the chosen flow is meant".into());
    let chosen = shown.subjects();
    let aside = chosen.iter().any(|&i| work.aside(i).is_some());
    let open = chosen.iter().any(|&i| work.aside(i).is_none());
    let count = work.count_aside();
    let tone = if some { k.c.text_base } else { k.c.text_faint };
    let mut out = row()
        .key("flow-set")
        .w_full()
        .gap(6.0)
        .items_center()
        .flex_wrap()
        .child(text(words).key("flow-ticks").font(k.ty.small_medium).color(tone))
        .child(button("Tick all  A", |s, _| s.tick_all_flows()).disabled(shown.listed.is_empty()).build(k).key("tick-flows"));
    if some {
        out = out.child(button("Clear  Esc", |s, _| {
            s.untick_flows();
        }).build(k).key("untick-flows"));
    }
    out = out
        .child(button("Dismiss  x", State::ask_flow_reason).disabled(!open).build(k).key("dismiss-flows"))
        .child(
            button("Investigate  i", State::investigate_flows)
                .disabled(chosen.is_empty())
                .help("Have the agent look at the flows as one task, with a verdict for each")
                .build(k)
                .key("investigate-flows"),
        );
    let back = if aside { "Open again  u" } else { "Undo  u" };
    let can = aside || s.app().is_some_and(|a| a.can_undo_flows());
    out = out.child(button(back, State::restore_flows).disabled(!can).build(k).key("restore-flows"));
    if count > 0 || work.show_aside {
        let label = if work.show_aside { format!("Hide {count} set aside  H") } else { format!("Show {count} set aside  H") };
        let mut b = button(label, State::toggle_aside).help("Flows that a decision keeps out of the list");
        if work.show_aside {
            b = b.variant(ButtonVariant::Contrast);
        }
        out = out.child(b.build(k).key("aside-flows"));
    }
    out
}

fn reason_keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.key != Key::Enter {
        return false;
    }
    s.dismiss_flows_with_reason(tx);
    true
}

fn close(s: &mut State) {
    s.explore.flow_reason = None;
}

/// The question why the flows are dismissed, with what is dismissed with them.
pub fn reason(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(reason) = &s.explore.flow_reason else { return };
    let empty = reason.text.text.trim().is_empty();
    let also = reason.also.iter().enumerate().map(|(i, words)| {
        text(words.clone()).key(format!("flow-also-{i}")).font(k.ty.ui).color(k.c.warning.fg).w_full().wrap().mb(8.0)
    });
    Dialog::new("dismiss-flows-why", reason.asked.title())
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .on_close(close)
        .child(rune::col().w_full().children(also))
        .child(text("Why is it not a problem? Others read this to follow the decision.").font(k.ty.ui).color(k.c.text_muted).w_full().wrap())
        .child(
            TextInput::new(&reason.text)
                .label("Reason")
                .placeholder("Such as: only used by tests")
                .on_edit(|s: &mut State| match &mut s.explore.flow_reason {
                    Some(reason) => &mut reason.text,
                    // The field is drawn only while there is a question.
                    None => &mut s.explore.line,
                })
                .on_key_preview(reason_keys)
                .build(k)
                .key("flow-reason")
                .w_full()
                .mt(10.0)
                .autofocus(),
        )
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| close(s))
                        .build(k)
                        .key("flow-reason-cancel"),
                )
                .child(
                    Button::new("Dismiss")
                        .variant(ButtonVariant::Submit)
                        .disabled(empty)
                        .on_press(|s: &mut State, tx: &mut Tx| s.dismiss_flows_with_reason(tx))
                        .build(k)
                        .key("flow-reason-ok"),
                ),
        )
        .build(k, layer);
}
