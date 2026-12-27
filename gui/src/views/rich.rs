//! What every piece of Markdown in the window has in common: it is selected and copied, fetches
//! nothing, scrolls wide code and tables by themselves, and its blocks of code have a header.

use super::look::Look;
use crate::state::State;
use rune::{Color, El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, Markdown, MissingImage};
use std::rc::Rc;
use std::sync::Arc;

pub fn reading(src: Markdown) -> Markdown {
    src.selectable(true)
        // No picture is fetched: an image is its description.
        .missing_image(MissingImage::AltText)
        // The menu of a link would offer to open it.
        .link_menu(false)
        .scroll_wide(true)
        // Words that fade in make a streamed answer flicker.
        .streaming_motion(false)
}

/// A frame for each block of code, which names its language and can copy it. `key` tells the
/// buttons of one piece of Markdown from those of another.
pub fn framed(look: &Rc<Look>, src: Markdown, key: &str, copy: bool) -> Markdown {
    let (of, key) = (look.clone(), key.to_string());
    let changes = (Rc::as_ptr(look) as usize, key.clone(), copy);
    src.code_frame_key(changes).code_frame(move |card, frame| {
        let k = &of.kit;
        let code: Arc<str> = frame.source.into();
        let language = frame.language.filter(|l| !l.is_empty()).unwrap_or("text");
        let mut head = row()
            .w_full()
            .h(28.0)
            .pl(14.0)
            .pr(4.0)
            .items_center()
            .child(text(language.to_string()).font(k.ty.small_medium).color(k.c.text_muted).grow(1.0).truncate());
        if copy {
            let button = Button::new("Copy")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut State, tx: &mut Tx| {
                    tx.copy(code.to_string());
                    s.toast("Copied", tx);
                });
            head = head.child(button.build(k).key(format!("{key}-code-{}", frame.index)));
        }
        framing(&of, head, card)
    })
}

/// What a block of code lies on: between the page and a panel, so that it is set apart without
/// taking the colour of the theme's panels.
pub fn card_fill(k: &Kit) -> Color {
    k.c.bg_base.mix(k.c.layer_01, 0.5)
}

fn framing(look: &Look, head: El, card: El) -> El {
    let k = &look.kit;
    let line = col().w_full().h(1.0).fill(k.c.border_weak);
    col().w_full().radius(k.radius.md).border(1.0, k.c.border_weak).fill(card_fill(k)).children([head, line, card])
}
