//! The fuzz targets and runs: the list, and beside it everything about the chosen line.

use super::common;
use crate::state::State;
use crate::state::fuzz::{Fuzzing, LIST};
use crate::state::scrolls::Watched;
use chennai::fuzz::Verdict;
use chennai::fuzz::page::{Act, Data, Row};
use rune::{El, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, Kit};

fn small(label: impl Into<String>) -> Button {
    Button::new(label.into()).variant(ButtonVariant::Outline).control_size(ControlSize::Small)
}

/// The key of a row, by what it stands for.
pub fn row_key(data: &Data, row: Row) -> String {
    format!("fuzz-{}", data.key(row).unwrap_or_default().replace(' ', "-"))
}

fn head(k: &Kit) -> El {
    let what = "Functions that read input, and what runs found in them. That a run found nothing does not show that the code is safe.";
    row()
        .key("fuzz-head")
        .w_full()
        .gap(10.0)
        .items_center()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .child(text("Fuzz").font(k.ty.body_medium).color(k.c.text_base).role("heading"))
                .child(text(what).font(k.ty.small).color(k.c.text_muted).w_full().wrap()),
        )
        .child(small("Close  Esc").on_press(|s: &mut State, _: &mut Tx| s.close_fuzz()).build(k).key("fuzz-back"))
}

fn line(k: &Kit, data: &Data, at: usize, of: Row, chosen: bool) -> El {
    let (left, right) = data.line(of);
    if !Data::can_choose(of) {
        let out = text(left).key(format!("fuzz-said-{at}")).font(k.ty.small_medium).color(k.c.text_muted).px(8.0).pt(8.0).pb(2.0).w_full().wrap();
        return if matches!(of, Row::Head(_)) { out.role("heading") } else { out };
    }
    let confirmed = matches!(of, Row::Result(run, n) if data.result(run, n).is_some_and(|(_, f)| f.verdict == Verdict::Confirmed));
    let color = if confirmed { k.c.danger.fg } else { k.c.text_base };
    let inside = if matches!(of, Row::Result(..)) { 20.0 } else { 8.0 };
    let out = col()
        .key(row_key(data, of))
        .w_full()
        .pl(inside)
        .pr(8.0)
        .py(4.0)
        .gap(1.0)
        .radius(k.radius.md)
        .role("option")
        .a11y_selected(chosen)
        .label(format!("{left}, {right}"))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, _: &mut Tx| s.choose_fuzz(of))
        .child(text(left).font(k.ty.ui_medium).color(color).w_full().truncate())
        .child(text(common::tail(&right, 48)).font(k.ty.small).color(k.c.text_muted).w_full().truncate());
    if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) }
}

fn detail(s: &State, k: &Kit, open: &Fuzzing) -> El {
    let acts = open.can_do();
    let has_code = open.known().zip(open.row()).is_some_and(|(data, row)| data.place(row).is_some());
    let buttons = acts.into_iter().map(|act| {
        small(format!("{}  {}", act.words(), act.key()))
            .on_press(move |s: &mut State, tx: &mut Tx| s.do_fuzz(act, tx))
            .build(k)
            .key(format!("fuzz-act-{}", act.key()))
    });
    let code = has_code
        .then(|| small("Show the code  o").on_press(|s: &mut State, tx: &mut Tx| s.show_fuzz_code(tx)).build(k).key("fuzz-code"));
    col()
        .key("fuzz-detail")
        .w_full()
        .h_full()
        .min_h(0.0)
        .gap(8.0)
        .role("region")
        .label("The chosen line")
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, "fuzz-detail")
        .child(row().key("fuzz-acts").w_full().gap(6.0).flex_wrap().children(buttons).children(code))
        .child(text(open.detail.clone()).key("fuzz-words").font(k.ty.mono).color(k.c.text_base).w_full().wrap().selectable(true))
}

pub fn view(s: &State, k: &Kit, width: f32, open: &Fuzzing) -> El {
    let body = match &open.data {
        None => common::empty(k, "fuzz", "Looking for functions that read input", "This reads the code and runs nothing."),
        Some(Err(why)) => common::empty(k, "fuzz", "The targets cannot be listed", &chennai::views::one_line(why)),
        Some(Ok(data)) => {
            let chosen = open.row();
            let rows = data.rows().into_iter().enumerate().map(|(at, of)| line(k, data, at, of, chosen == Some(of)));
            let list = col()
                .key(LIST)
                .role("listbox")
                .label("Fuzz targets and runs")
                .w(width + 60.0)
                .h_full()
                .min_h(0.0)
                .gap(1.0)
                .scroll(ScrollSpec::default())
                .watched(&s.scrolls, LIST)
                .children(rows);
            row()
                .w_full()
                .h_full()
                .min_h(0.0)
                .gap(10.0)
                .child(list)
                .child(col().w(1.0).h_full().fill(k.c.border_weak))
                .child(col().grow(1.0).min_w(0.0).h_full().min_h(0.0).child(detail(s, k, open)))
        }
    };
    col()
        .key("fuzz-page")
        .w_full()
        .h_full()
        .min_h(0.0)
        .padding(12.0)
        .gap(10.0)
        .child(head(k))
        .child(col().key("fuzz-body").w_full().grow(1.0).min_h(0.0).child(body))
}

pub fn asking(s: &State) -> bool {
    s.workflows.fuzz.as_ref().is_some_and(|open| open.asking.is_some())
}

/// The question before code of the project runs.
pub fn confirm(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some((_, question)) = s.workflows.fuzz.as_ref().and_then(|open| open.asking.as_ref()) else { return };
    let said = question.lines.iter().enumerate().map(|(i, said)| {
        text(said.clone()).key(format!("fuzz-asked-{i}")).font(k.ty.ui).color(k.c.text_base).w_full().wrap()
    });
    let files = question.unseen.iter().enumerate().map(|(i, file)| {
        let name = chennai::views::one_line(&file.display().to_string()).to_string();
        text(name).key(format!("fuzz-file-{i}")).font(k.ty.mono).color(k.c.text_muted).w_full().wrap().selectable(true)
    });
    let new = !question.unseen.is_empty();
    let list = col()
        .key("fuzz-files")
        .w_full()
        .gap(6.0)
        .max_h((s.window.get().1 - 260.0).clamp(120.0, 360.0))
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .children(said)
        .children(files);
    let folder = new.then(|| {
        Button::new("Show the files")
            .variant(ButtonVariant::Outline)
            .on_press(|s: &mut State, tx: &mut Tx| s.show_harness(tx))
            .build(k)
            .key("fuzz-show-files")
    });
    Dialog::new("fuzz-confirm", chennai::views::one_line(&question.title).to_string())
        .open(true)
        .width(560.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.refuse_fuzz())
        .child(list)
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .children(folder)
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| s.refuse_fuzz())
                        .build(k)
                        .key("fuzz-confirm-cancel"),
                )
                .child(
                    Button::new(if new { "I read them, run it" } else { "Run it" })
                        .variant(ButtonVariant::Submit)
                        .on_press(|s: &mut State, tx: &mut Tx| s.agree_to_fuzz(tx))
                        .build(k)
                        .key("fuzz-confirm-run"),
                ),
        )
        .build(k, layer);
}

const ACTS: [Act; 10] = [Act::Run, Act::Write, Act::Template, Act::Pause, Act::Stop, Act::Resume, Act::Repeat, Act::Minimize, Act::Review, Act::Hunt];

pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    match &ev.key {
        Key::Up => s.move_fuzz(false, tx),
        Key::Down => s.move_fuzz(true, tx),
        Key::Escape => s.close_fuzz(),
        Key::Enter => {
            let first = s.workflows.fuzz.as_ref().and_then(|open| open.can_do().first().copied());
            if let Some(act) = first {
                s.do_fuzz(act, tx);
            }
        }
        Key::Text(t) => match t.as_str() {
            "k" => s.move_fuzz(false, tx),
            "j" => s.move_fuzz(true, tx),
            "o" => s.show_fuzz_code(tx),
            t => match ACTS.into_iter().find(|act| t.chars().eq([act.key()])) {
                Some(act) => s.do_fuzz(act, tx),
                None => return false,
            },
        },
        _ => return false,
    }
    true
}
