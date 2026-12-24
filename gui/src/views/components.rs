//! The Components section.

use super::common;
use crate::state::State;
use rune::{Cx, El, KeyEvent, Tx};
use rune_kit::Kit;

/// The section's page.
pub fn view(_s: &State, k: &Kit, _cx: &mut Cx<State>) -> El {
    common::empty(k, "components", "Components", "Nothing is shown here yet.")
}

/// A key that nothing else took while this section is open. Returns whether it was used.
pub fn key(_s: &mut State, _ev: &KeyEvent, _tx: &mut Tx) -> bool {
    false
}

/// Dialogs and popups of this section.
pub fn overlays(_s: &State, _k: &Kit, _cx: &mut Cx<State>, _layer: &mut Vec<El>) {}
