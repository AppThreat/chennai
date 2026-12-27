//! The Export button, the menu of the formats that fit what is shown, and the question before an
//! expression is evaluated again.

use crate::state::explore::Data;
use crate::state::{Section, State};
use rune::{El, Tx, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, Kit, Menu, MenuItem};

/// The menu of what can be saved. The trigger is drawn by the section, the menu above the page.
pub fn menu(s: &State) -> Menu {
    let mut menu = Menu::new("export")
        .label("Export as")
        .open(s.export.menu)
        .on_toggle(|s: &mut State| s.export.menu = !s.export.menu)
        .on_close(|s: &mut State| s.export.menu = false);
    // Which formats fit is only worked out for an open menu, not for the trigger in each frame.
    let groups = if s.export.menu { s.export_offers() } else { Vec::new() };
    let many = groups.len() > 1;
    for (at, group) in groups.into_iter().enumerate() {
        if at > 0 {
            menu = menu.separator();
        }
        if many {
            menu = menu.group_label(group.title.clone());
        }
        for offer in group.offers {
            let format = offer.format;
            let item = MenuItem::new(format.label())
                .key(format!("export-{at}-{}", format.extension()))
                .on_select_tx(move |s: &mut State, tx: &mut Tx| s.export(offer, tx));
            menu = menu.item(item);
        }
    }
    menu
}

pub fn menu_open(s: &State) -> bool {
    s.export.menu && s.ready() && !s.export_offers().is_empty()
}

/// The button where a section copies what it shows.
pub fn button(s: &State, k: &Kit) -> El {
    let no_flows = s.section == Section::Explore
        && matches!(s.explore.shown_result().map(|r| &r.data), Some(Data::Flows(f)) if f.set.flows.is_empty());
    let trigger = Button::new("Export")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(no_flows)
        .help(format!("Save to a file  {}", crate::state::command_key("E")))
        .build(k)
        .key("export");
    menu(s).trigger(trigger).build_trigger(k)
}

/// Whether to evaluate an expression again, which the engine no longer has the result of.
pub fn again(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some((_, path)) = &s.export.again else { return };
    let (purpose, yes) = match path {
        Some(_) => ("export it", "Evaluate and export"),
        None => ("show its graph", "Evaluate and show"),
    };
    let words = format!(
        "The engine no longer holds the result of this expression. To {purpose}, the expression has to be \
         evaluated again. That can take long, and it repeats whatever the expression does."
    );
    Dialog::new("export-again", "Evaluate the expression again?")
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.leave_again())
        .child(text(words).font(k.ty.ui).color(k.c.text_base).w_full().wrap())
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| s.leave_again())
                        .build(k)
                        .key("export-cancel"),
                )
                .child(
                    Button::new(yes)
                        .variant(ButtonVariant::Submit)
                        .on_press(|s: &mut State, _: &mut Tx| s.export_again())
                        .build(k)
                        .key("export-evaluate"),
                ),
        )
        .build(k, layer);
}
