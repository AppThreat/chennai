//! What the pages share: headings and empty states.

use rune::{El, col, text};
use rune_kit::Kit;

/// A page that has nothing to show, with what that means.
pub fn empty(k: &Kit, key: &str, title: &str, what: &str) -> El {
    col()
        .key(format!("{key}-empty"))
        .w_full()
        .h_full()
        .items_center()
        .justify_center()
        .gap(6.0)
        .padding(24.0)
        .child(text(title.to_string()).font(k.ty.body_medium).color(k.c.text_base))
        .child(text(what.to_string()).font(k.ty.ui).color(k.c.text_muted).wrap().max_w(440.0))
}
