//! The Findings section.

use super::common;
use crate::state::State;
use rune::{Cx, El, KeyEvent, Tx};
use rune_kit::Kit;

pub fn view(_s: &State, k: &Kit, _cx: &mut Cx<State>) -> El {
    common::empty(k, "findings", "Findings", "Nothing is shown here yet.")
}

pub fn key(_s: &mut State, _ev: &KeyEvent, _tx: &mut Tx) -> bool {
    false
}

pub fn overlays(_s: &State, _k: &Kit, _cx: &mut Cx<State>, _layer: &mut Vec<El>) {}
