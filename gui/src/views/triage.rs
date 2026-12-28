//! A round of triage in the place of the findings page: how far it is, the finding, why it is one
//! and how it is fixed, its path and its code, and at the end what was done.

use super::detail::{self, Room};
use super::findings::severity_badge;
use super::{common, rich as views};
use crate::state::State;
use crate::state::rich;
use crate::state::scrolls::Watched;
use crate::state::triage::words_key;
use chennai::agent::finding::Finding;
use chennai::agent::markdown::visible;
use chennai::app::App;
use chennai::findings::{Round, about_words};
use rune::{El, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, Markdown};

/// The width of the page from which the words stand beside the path and the code.
const WIDE: f32 = 900.0;

fn button(k: &Kit, label: &str, key: &str, id: &str, act: fn(&mut State, &mut Tx)) -> El {
    Button::new(format!("{label}  {key}"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut State, tx: &mut Tx| act(s, tx))
        .build(k)
        .key(format!("triage-{id}"))
}

fn accept(s: &mut State, tx: &mut Tx) {
    s.triage(tx, App::triage_accept);
}

fn postpone(s: &mut State, tx: &mut Tx) {
    s.triage(tx, App::triage_postpone);
}

fn skip(s: &mut State, tx: &mut Tx) {
    s.triage(tx, App::triage_skip);
}

fn undo(s: &mut State, tx: &mut Tx) {
    s.triage(tx, App::triage_undo);
}

fn leave(s: &mut State, tx: &mut Tx) {
    s.triage(tx, App::triage_leave);
}

/// The heading, the bar that shows how far the round is, and the counts.
fn top(k: &Kit, round: &Round, width: f32) -> El {
    let (number, of) = round.position();
    let bar = if width < WIDE { 120.0 } else { 240.0 };
    let done = bar * round.handled() as f32 / of.max(1) as f32;
    let progress = col()
        .key("triage-bar")
        .w(bar)
        .h(6.0)
        .radius(3.0)
        .fill(k.c.border_weak)
        .role("progressbar")
        .label(format!("{} of {of} findings handled", round.handled()))
        .child(col().w(done).h_full().radius(3.0).fill(k.c.text_accent));
    row()
        .w_full()
        .gap(10.0)
        .items_center()
        .flex_wrap()
        .child(text("Triage").font(k.ty.body_medium).color(k.c.text_base).role("heading"))
        .child(text(format!("{number} of {of}")).key("triage-position").font(k.ty.ui_medium).color(k.c.text_base))
        .child(progress)
        .child(text(round.counts().words()).key("triage-counts").font(k.ty.small).color(k.c.text_muted))
        .child(col().grow(1.0))
        .child(button(k, "Leave", "Esc", "leave", leave))
}

/// The severity, the title, the place and how far the finding is proven.
fn title(k: &Kit, finding: &Finding) -> El {
    let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
    let place = visible(&format!("{}{line}", finding.sink.file));
    let about = about_words(finding);
    col()
        .w_full()
        .gap(4.0)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .child(severity_badge(k, &finding.severity))
                .child(
                    text(visible(&finding.title))
                        .key("triage-title")
                        .font(k.ty.body_medium)
                        .color(k.c.text_base)
                        .shrink()
                        .wrap()
                        .selectable(true),
                ),
        )
        .child(
            text(format!("{place}  \u{b7}  {about}"))
                .key("triage-place")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .w_full()
                .wrap()
                .selectable(true),
        )
}

/// The decisions, and the steps of the path.
fn actions(k: &Kit, narrow: bool) -> El {
    // The shorter names keep the buttons in one row of the smallest window.
    let (previous, next) = if narrow { ("Back", "Next") } else { ("Previous step", "Next step") };
    row()
        .key("triage-actions")
        .w_full()
        .gap(6.0)
        .items_center()
        .flex_wrap()
        .child(button(k, "Accept", "a", "accept", accept))
        .child(button(k, "Dismiss", "x", "dismiss", State::ask_reason))
        .child(button(k, "Postpone", "z", "postpone", postpone))
        .child(button(k, "Skip", "s", "skip", skip))
        .child(button(k, "Undo", "u", "undo", undo))
        .child(col().w(if narrow { 0.0 } else { 12.0 }))
        .child(button(k, previous, "p", "previous", |s, tx| s.move_step(-1, tx)))
        .child(button(k, next, "n", "next", |s, tx| s.move_step(1, tx)))
        .child(button(k, "Editor", "o", "editor", State::open_editor))
}

/// Why the finding is dangerous and how such a weakness is fixed.
fn words(s: &State, round: &Round, finding: &Finding) -> El {
    let look = s.look.last();
    let said = rich::explanation(round.words.iter(), &finding.sink.file);
    let md = views::reading(Markdown::new(said));
    let md = views::framed(&look, md, "triage-words", true).key("triage-words-text").render(&look.prose);
    let key = words_key(&finding.id);
    col()
        .key(key.clone())
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, &key)
        .role("document")
        .label("Why, and the usual fix")
        .child(md.w_full())
}

/// What was done in the round.
fn end(k: &Kit, round: &Round) -> El {
    col()
        .key("triage-end")
        .w_full()
        .h_full()
        .items_center()
        .justify_center()
        .gap(10.0)
        .padding(24.0)
        .role("status")
        .label(format!("{}. {}", round.headline(), round.counts().words()))
        .child(text(round.headline()).font(k.ty.body_medium).color(k.c.text_base).wrap().max_w(520.0))
        .child(text(round.counts().words()).font(k.ty.ui).color(k.c.text_muted).wrap().max_w(520.0))
        .child(
            row()
                .gap(8.0)
                .pt(8.0)
                .child(button(k, "Back to the list", "Enter", "back", leave))
                .child(button(k, "Undo", "u", "undo", undo)),
        )
}

/// The page of the round, in `width` of a window of `height`.
pub fn view(s: &State, k: &Kit, round: &Round, width: f32, height: f32) -> El {
    let page = col().key("triage").w_full().h_full().min_h(0.0).min_w(0.0);
    if round.at_end() {
        return page.child(end(k, round));
    }
    let Some(finding) = s.app().and_then(|a| a.selected_finding()) else {
        return page.child(common::empty(k, "triage", "No finding is chosen", "Leave the round with Esc."));
    };
    let wide = width >= WIDE;
    let inner = width - 32.0;
    let words_box = words(s, round, finding);
    let body = if round.full {
        col().w_full().grow(1.0).min_h(0.0).child(words_box)
    } else if wide {
        let left = (inner * 0.4).floor();
        let room = Room { width: inner - left - 16.0, height, stacked: true };
        row()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .gap(16.0)
            .items_start()
            .child(col().w(left).h_full().min_h(0.0).child(words_box))
            .child(col().grow(1.0).min_w(0.0).h_full().min_h(0.0).child(detail::path_and_code(s, k, room)))
    } else {
        // A low window has its path in one line for each step, and less of the words.
        let room = Room { width: inner, height: height.min(600.0), stacked: true };
        col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .gap(10.0)
            .child(col().w_full().grow(3.0).min_h(0.0).child(detail::path_and_code(s, k, room)))
            .child(col().w_full().grow(2.0).min_h(0.0).child(words_box))
    };
    page.child(
        col()
            .w_full()
            .h_full()
            .min_h(0.0)
            .padding(16.0)
            .gap(10.0)
            .child(top(k, round, width))
            .child(title(k, finding))
            .child(actions(k, !wide))
            .child(body),
    )
}

/// The keys of a round, which are those of the terminal.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
        return false;
    }
    let over = s.app().and_then(|a| a.round.as_ref()).is_some_and(|r| r.at_end());
    match &ev.key {
        Key::Escape => leave(s, tx),
        Key::Enter if over => leave(s, tx),
        Key::Text(t) if t == "u" => undo(s, tx),
        _ if over => return false,
        Key::Up => s.scroll_triage_words(-1, tx),
        Key::Down => s.scroll_triage_words(1, tx),
        Key::PageUp => s.scroll_triage_words(-1, tx),
        Key::PageDown => s.scroll_triage_words(1, tx),
        Key::Left => s.move_step(-1, tx),
        Key::Right => s.move_step(1, tx),
        Key::Text(t) => match t.as_str() {
            "a" => accept(s, tx),
            "x" => s.ask_reason(tx),
            "z" => postpone(s, tx),
            "s" => skip(s, tx),
            "p" => s.move_step(-1, tx),
            "n" => s.move_step(1, tx),
            "o" => s.open_editor(tx),
            "e" => s.toggle_triage_words(),
            "k" => s.scroll_triage_words(-1, tx),
            "j" => s.scroll_triage_words(1, tx),
            _ => return false,
        },
        _ => return false,
    }
    true
}
