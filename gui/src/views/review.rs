//! A review in the place of the workflows page: the diff of the change with each remark below its
//! line, where a person chooses what is posted, changes the words and adds remarks. Only the rows
//! on screen are built, so the size of the change does not matter.

use super::common;
use super::findings::{FRAME, severity_badge};
use super::look::{CHANGED, INSIDE, Look, over};
use crate::state::State;
use crate::state::review::{LINES, Reading, WORDS, line_text, row_key};
use crate::state::scrolls::Watched;
use chennai::agent::markdown::visible;
use chennai::reviews::github::Open;
use chennai::reviews::patch::{Kind, Place, Side};
use chennai::reviews::{By, Page, Remark, Row, counted};
use chennai::views::one_line;
use rune::text::TextHighlight;
use rune::{Cx, El, GrowthSpec, Key, KeyEvent, ScrollSpec, TextStyle, Tx, col, icon, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Dialog, Kit, TextArea, TextInput};
use std::borrow::Cow;
use std::rc::Rc;

/// The bar of the chosen row.
const BAR: f32 = 3.0;
/// The width of the sign of an added or a removed line.
const SIGN: f32 = 20.0;
/// The widest that prose is still read well.
const CARD: f32 = 760.0;
/// How many rows a page key goes.
const PAGE: usize = 20;

fn small(label: impl Into<String>) -> Button {
    Button::new(label.into()).variant(ButtonVariant::Outline).control_size(ControlSize::Small)
}

/// Why something was not done, as it stands by itself.
fn sentence(why: &str) -> String {
    let why = visible(why);
    why.chars().take(1).flat_map(char::to_uppercase).chain(why.chars().skip(1)).collect()
}

/// What all rows of the page share.
struct Rows {
    look: Rc<Look>,
    /// Of the line numbers of one side.
    number: f32,
    /// The least width of a row, when lines are not wrapped.
    width: f32,
    /// The width of a card, which stays in view when the lines are scrolled sideways.
    card: f32,
    wrap: bool,
}

/// The lines of `place` in words. The file is named above it.
fn lines_of(place: &Place) -> String {
    let lines = match place.end_line > place.line {
        true => format!("ines {} to {}", place.line, place.end_line),
        false => format!("ine {}", place.line),
    };
    if place.side == Side::Old { format!("Removed l{lines}") } else { format!("L{lines}") }
}

fn file_row(of: &Rows, page: &Page, at: usize, chosen: bool) -> El {
    let k = &of.look.kit;
    let file = &page.files()[at];
    let open = page.is_open(at);
    let name = one_line(&file.name);
    let mut facts = Vec::new();
    if let Some(old) = &file.old_name {
        facts.push(format!("was {}", common::tail(&one_line(old), 40)));
    }
    let (added, removed) = (file.count(Kind::Added), file.count(Kind::Removed));
    if file.binary {
        facts.push("not text".into());
    } else if added + removed > 0 {
        facts.push(format!("+{added}  -{removed}"));
    }
    let remarks = page.remarks_of(at);
    if remarks > 0 {
        facts.push(counted(remarks, "remark"));
    }
    let facts = facts.join("  \u{b7}  ");
    let most = ((of.card - 60.0) / 7.5) as usize;
    let most = most.saturating_sub(facts.chars().count()).max(16);
    let glyph = if open { k.glyph.triangle_down } else { k.glyph.triangle_right };
    let head = row()
        .key("name")
        .w(of.card)
        .h(28.0)
        .px(6.0)
        .gap(8.0)
        .items_center()
        .sticky_left(0.0)
        .child(icon(glyph, 12.0).color(k.c.icon_faint))
        .child(text(common::tail(&name, most)).font(k.ty.ui_medium).color(k.c.text_base).shrink().truncate())
        .child(text(facts.clone()).font(k.ty.small).color(k.c.text_muted));
    row()
        .w_full()
        .min_w(of.width)
        .mt(if at == 0 { 0.0 } else { 6.0 })
        .role("button")
        .label(format!("{name}, {}, {facts}", if open { "unfolded" } else { "folded" }))
        .a11y_selected(chosen)
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| {
            s.choose_review_row(Row::File(at));
            s.fold_review_file(Some(at), tx);
        })
        .fill(k.c.layer_02)
        .child(bar(of, chosen))
        .child(head)
}

/// The mark of the chosen row, or its room.
fn bar(of: &Rows, chosen: bool) -> El {
    let accent = of.look.kit.c.text_accent;
    col().w(BAR).h_full().min_h(of.look.line).fill(accent.alpha(if chosen { 1.0 } else { 0.0 }))
}

fn hunk_row(of: &Rows, page: &Page, file: usize, hunk: usize, chosen: bool) -> El {
    let (look, k) = (&of.look, &of.look.kit);
    let head = one_line(&page.files()[file].hunks[hunk].head);
    row()
        .w_full()
        .min_w(of.width)
        .h(look.line)
        .items_center()
        .fill(k.c.layer_01)
        .role("row")
        .label(head.clone())
        .a11y_selected(chosen)
        .on_press(move |s: &mut State, _: &mut Tx| s.choose_review_row(Row::Hunk { file, hunk }))
        .child(bar(of, chosen))
        .child(text(common::tail(&head, 160)).font(look.mono).color(k.c.text_muted).pl(8.0))
}

fn code_row(of: &Rows, reading: &Reading, page: &Page, (file, hunk, at): (usize, usize, usize), chosen: bool) -> El {
    let (look, k) = (&of.look, &of.look.kit);
    let line = &page.files()[file].hunks[hunk].lines[at];
    let (said, marks) = line_text(page, file, hunk, at);
    let (sign, word, hue) = match line.kind {
        Kind::Added => ("+", ", added", Some(k.c.success.fg)),
        Kind::Removed => ("-", ", removed", Some(k.c.danger.fg)),
        Kind::Kept => ("", "", None),
    };
    let number = |n: Option<u32>| {
        let font = TextStyle { size: look.mono.size - 1.0, ..look.mono };
        let color = if chosen { k.c.text_base } else { k.c.text_faint };
        let said = text(n.map(|n| n.to_string()).unwrap_or_default()).font(font).color(color);
        row().w(of.number).h(look.line).items_center().justify_end().child(said)
    };
    let label = format!("Line {}{word}: {said}", line.new.or(line.old).unwrap_or(0));
    let mark = over(k.c.warning.fg, k.c.bg_base, INSIDE);
    let mut code = text(said)
        .font(look.mono)
        .color(k.c.text_base)
        .spans(look.syntax.spans(reading.colours(file, hunk, at), 0))
        .text_highlights(marks.into_iter().map(|range| TextHighlight::new(range, mark)))
        .selectable(true)
        .selection_style(look.selection);
    if of.wrap {
        code = code.wrap().grow(1.0).shrink().min_w(0.0).pr(8.0);
    }
    let out = row()
        .w_full()
        .min_w(of.width)
        .min_h(look.line)
        .items_start()
        .role("row")
        .label(label)
        .a11y_selected(chosen)
        .on_press(move |s: &mut State, _: &mut Tx| s.choose_review_row(Row::Code { file, hunk, line: at }))
        .child(bar(of, chosen))
        .child(number(line.old))
        .child(col().w(8.0))
        .child(number(line.new))
        .child(row().w(SIGN).h(look.line).items_center().justify_center().child(text(sign).font(look.mono).color(hue.unwrap_or(k.c.text_faint))))
        .child(code);
    match hue {
        Some(hue) => out.fill(hue.alpha(CHANGED)),
        None if chosen => out.fill(k.selection()),
        None => out,
    }
}

/// A box below a line of the diff, as wide as prose is read well.
fn card(of: &Rows, chosen: bool, content: El) -> El {
    let k = &of.look.kit;
    let content = content
        .w(of.card - 24.0)
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.md)
        .border(1.0, if chosen { k.c.text_accent } else { k.c.border_weak })
        .fill(k.c.layer_01)
        .sticky_left(12.0)
        .ml(12.0);
    row().w_full().min_w(of.width).py(5.0).items_start().child(content)
}

/// The field with the words of a remark, and what takes or leaves them.
fn field(k: &Kit, reading: &Reading) -> Option<El> {
    let edit = reading.edit.as_ref()?;
    let words = TextArea::new(&edit.text)
        .label("The words of the remark")
        .placeholder("What should change, and why")
        .auto_grow(2, 10)
        .width(None)
        .on_edit(|s: &mut State| match s.workflows.review.as_mut().and_then(|r| r.edit.as_mut()) {
            Some(edit) => {
                edit.why = None;
                &mut edit.text
            }
            // The field is only drawn while words are typed.
            None => &mut s.findings.filter,
        })
        .on_key_preview(|s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
            let leaves = ev.key == Key::Escape;
            if leaves {
                s.leave_words(tx);
            }
            leaves
        })
        .on_submit(State::save_words)
        .build(k)
        .key(WORDS)
        .w_full();
    let why = edit.why.as_ref().map(|why| text(sentence(why)).key("review-words-why").font(k.ty.small).color(k.c.danger.fg).role("alert"));
    let actions = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .children(why)
        .child(col().grow(1.0))
        .child(small("Leave  Esc").on_press(|s: &mut State, tx: &mut Tx| s.leave_words(tx)).build(k).key("review-words-leave"))
        .child(
            small("Save  \u{21b5}")
                .variant(ButtonVariant::Submit)
                .on_press(|s: &mut State, tx: &mut Tx| s.save_words(tx))
                .build(k)
                .key("review-words-save"),
        );
    Some(col().w_full().gap(6.0).child(words).child(actions))
}

fn remark_card(of: &Rows, reading: &Reading, page: &Page, (at, remark): (usize, &Remark), chosen: bool, posting: bool) -> El {
    let (look, k) = (&of.look, &of.look.kit);
    let place = visible(&remark.place.words());
    let editing = reading.edit.as_ref().is_some_and(|e| e.row == Row::Remark(at));
    let by = if remark.by == By::You { "  \u{b7}  yours" } else { "" };
    let post = match remark.posted {
        true => Some(text("Posted").key("posted").font(k.ty.small_medium).color(k.c.success.fg)),
        false if page.review().cannot_post().is_some() => None,
        false => Some(Checkbox::new(remark.chosen)
            .label("Post")
            .on_toggle_tx(move |s: &mut State, tx: &mut Tx| {
                s.choose_review_row(Row::Remark(at));
                s.toggle_remark(Some(at), tx);
            })
            .build(k)
            .key(format!("review-post-{}", remark.id))),
    };
    let top = row()
        .w_full()
        .h(24.0)
        .gap(8.0)
        .items_center()
        .child(severity_badge(k, &remark.severity))
        .child(text(format!("{}{by}", lines_of(&remark.place))).font(k.ty.small).color(k.c.text_muted))
        .child(col().grow(1.0))
        .children((chosen && !editing && !remark.posted && !posting).then(|| {
            Button::new("Change words  e")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State, tx: &mut Tx| s.reword_remark(tx))
                .build(k)
                .key("review-reword")
        }))
        .children(post);
    let mut out = col().child(top);
    // The diff does not have these lines, as in a review of all of the code.
    let code = page.code(at);
    if !code.is_empty() {
        let lines = code.into_iter().enumerate().map(|(i, (line, columns))| {
            let end = |column: usize| line.char_indices().nth(column).map_or(line.len(), |(at, _)| at);
            let mark = over(k.c.warning.fg, k.c.bg_base, INSIDE);
            let marks: Vec<TextHighlight> = columns.into_iter().map(|(from, to)| TextHighlight::new(end(from)..end(to), mark)).collect();
            text(line).key(format!("review-code-{i}")).font(look.mono).color(k.c.text_base).w_full().wrap().text_highlights(marks)
        });
        out = out.child(col().key("review-code").w_full().px(8.0).py(4.0).radius(k.radius.sm).fill(k.c.layer_01).children(lines));
    }
    out = match field(k, reading).filter(|_| editing) {
        Some(field) => out.child(field),
        None => out.child(text(visible(&remark.words)).font(k.ty.ui).color(k.c.text_base).w_full().wrap().selectable(true)),
    };
    if let Some(suggestion) = &remark.suggestion {
        let code = text(visible(&suggestion.replace('\t', "    "))).font(look.mono).color(k.c.text_base).w_full().wrap();
        out = out.child(text("Suggested instead").font(k.ty.small).color(k.c.text_muted)).child(
            col().key("suggestion").w_full().px(8.0).py(4.0).radius(k.radius.sm).fill(k.c.success.fg.alpha(CHANGED)).child(code),
        );
    }
    if !remark.also.is_empty() {
        let places: Vec<String> = remark.also.iter().map(|p| visible(&p.words())).collect();
        out = out.child(text(format!("Also at {}", places.join(", "))).font(k.ty.small).color(k.c.text_muted).w_full().wrap());
    }
    card(of, chosen, out)
        .role("row")
        .label(format!("{:?} remark on {place}", remark.severity))
        .a11y_selected(chosen)
        .on_press(move |s: &mut State, _: &mut Tx| s.choose_review_row(Row::Remark(at)))
}

fn one(s: &State, of: &Rows, i: usize) -> El {
    let Some(reading) = &s.workflows.review else { return col() };
    let Some(page) = &reading.page else { return col() };
    let Some(row) = page.rows().get(i).copied() else { return col() };
    let chosen = page.at() == i;
    match row {
        Row::File(file) => file_row(of, page, file, chosen),
        Row::Hunk { file, hunk } => hunk_row(of, page, file, hunk, chosen),
        Row::Code { file, hunk, line } => {
            let code = code_row(of, reading, page, (file, hunk, line), chosen);
            let field = reading.edit.as_ref().filter(|e| e.row == row).and_then(|_| field(&of.look.kit, reading));
            col().w_full().child(code.key("line")).children(field.map(|field| card(of, true, field).key("new")))
        }
        Row::Remark(at) => match page.review().remarks.get(at) {
            Some(remark) => remark_card(of, reading, page, (at, remark), chosen, s.is_posting()),
            None => col(),
        },
    }
}

/// The rows of the page, in a box that is `room` wide.
fn rows(s: &State, reading: &Reading, page: &Page, room: f32) -> El {
    let look = s.look.last();
    let k = &look.kit;
    let last = |f: &chennai::reviews::patch::File| f.hunks.iter().filter_map(|h| h.lines.last()).filter_map(|l| l.old.max(l.new)).max();
    let most = page.files().iter().filter_map(last).max().unwrap_or(0);
    let number = most.to_string().len().max(3) as f32 * look.advance;
    let wrap = s.settings.wrap;
    let gutter = BAR + 2.0 * number + 8.0 + SIGN;
    // The rows are as wide as the box at least, so that their colours reach its end.
    let width = if wrap { 0.0 } else { (gutter + reading.widest as f32 * look.advance + 24.0).max(room) };
    let line = look.line;
    let of = Rows { look: look.clone(), number, width, card: room.min(CARD), wrap };
    let rows = col()
        .key("review-rows")
        .w_full()
        .min_w(width)
        .selection_group(true)
        .growth(GrowthSpec::default())
        .virtual_rows(
            page.rows().len(),
            line,
            |s: &State, i| {
                let page = s.workflows.review.as_ref().and_then(|r| r.page.as_ref());
                let row = page.and_then(|p| Some(row_key(p, *p.rows().get(i)?)));
                Cow::Owned(row.unwrap_or_default())
            },
            move |s: &State, i| one(s, &of, i),
        )
        .virtual_rows_version(reading.laid_out);
    let lines = col().key(LINES).w_full().grow(1.0).min_h(0.0).radius(k.radius.md).border(1.0, k.c.border_weak).child(rows);
    let lines = if wrap { lines.scroll(ScrollSpec::default()) } else { lines.scroll_xy() };
    lines.watched(&s.scrolls, LINES).role("group").label("The change and its remarks")
}

fn head(k: &Kit, reading: &Reading, posting: bool) -> El {
    let page = reading.page.as_ref();
    let subject = page.map(|p| &p.review().subject);
    let what = subject.map_or_else(|| "Review".into(), |s| one_line(&s.words));
    let title = subject.map(|s| one_line(&s.title)).filter(|t| !t.is_empty());
    let chosen = reading.count();
    let postable = page.is_some_and(|p| p.review().cannot_post().is_none());
    let post = match chosen {
        _ if posting => "Posting...".to_string(),
        0 => "Post  P".to_string(),
        _ => format!("Post {}  P", counted(chosen, "comment")),
    };
    row()
        .key("review-head")
        .w_full()
        .gap(8.0)
        .items_center()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .child(text(what).key("review-subject").font(k.ty.body_medium).color(k.c.text_base).w_full().truncate().role("heading"))
                .children(title.map(|t| text(t).key("review-title").font(k.ty.small).color(k.c.text_muted).w_full().truncate())),
        )
        .child(
            small("Add a remark  c")
                .disabled(posting || !reading.on_line())
                .on_press(|s: &mut State, tx: &mut Tx| s.add_remark(tx))
                .build(k)
                .key("review-add"),
        )
        .child(
            small(post)
                .variant(ButtonVariant::Submit)
                .disabled(posting || !postable || chosen == 0)
                .on_press(|s: &mut State, tx: &mut Tx| s.ask_post(tx))
                .build(k)
                .key("review-post"),
        )
        .child(small("Close  Esc").on_press(|s: &mut State, tx: &mut Tx| s.close_review(tx)).build(k).key("review-close"))
}

/// How many remarks there are, what was not looked at and why nothing can be posted.
fn about(k: &Kit, page: &Page) -> El {
    let review = page.review();
    let mut said = review.count();
    match review.left_out.len() {
        0 => said.push('.'),
        1 => said.push_str(". 1 more was left out."),
        n => said.push_str(&format!(". {n} more were left out.")),
    }
    if let Some(why) = review.cannot_post() {
        said.push_str(&format!(" Nothing can be posted: {why}."));
    }
    let line = |said: String, key: String| text(said).key(key).font(k.ty.small).color(k.c.text_muted).w_full().wrap().max_lines(3);
    let notes = review.notes.iter().take(5).enumerate().map(|(i, note)| line(one_line(note), format!("review-note-{i}")));
    col().w_full().gap(2.0).child(line(said, "review-about".into())).children(notes)
}

/// What becomes of the posting.
fn posted(k: &Kit, reading: &Reading, posting: bool) -> Option<El> {
    let (said, tone, role) = match &reading.said {
        _ if posting => (format!("Posting {}", counted(reading.count(), "comment")), k.c.text_accent, "status"),
        Some(Ok(said)) => (visible(said), k.c.success.fg, "status"),
        Some(Err(why)) => (format!("Nothing was posted: {}", visible(why)), k.c.danger.fg, "alert"),
        None => return None,
    };
    Some(
        row()
            .key("review-posted")
            .w_full()
            .px(10.0)
            .py(6.0)
            .gap(8.0)
            .items_center()
            .radius(k.radius.md)
            .fill(tone.alpha(0.12))
            .role(role)
            .label(said.clone())
            .children(posting.then(|| super::running(k)))
            .child(text(said).font(k.ty.small).color(k.c.text_base).grow(1.0).min_w(0.0).wrap().selectable(true)),
    )
}

pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>, reading: &Reading) -> El {
    let posting = s.is_posting();
    let out = col().key("review").w_full().h_full().min_h(0.0).padding(12.0).gap(8.0).child(head(k, reading, posting));
    let Some(page) = &reading.page else {
        return out.child(text("Reading the review").font(k.ty.ui).color(k.c.text_muted));
    };
    let sidebar = if s.sidebar.is_open() { s.sidebar.width() } else { 0.0 };
    // Without the padding and the border of the page.
    let room = cx.window_size().0 - sidebar - FRAME - 25.0;
    let out = out.children(posted(k, reading, posting)).child(about(k, page));
    if page.rows().is_empty() {
        return out;
    }
    out.child(rows(s, reading, page, room))
}

pub fn confirming(s: &State) -> bool {
    s.workflows.review.as_ref().is_some_and(|r| r.confirming)
}

/// The question before the chosen remarks are posted.
pub fn confirm(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(reading) = &s.workflows.review else { return };
    let Some(review) = reading.page.as_ref().map(Page::review) else { return };
    let comments = counted(reading.count(), "comment");
    let said = format!("As {}, in the name of your GitHub account.", review.destination());
    let title = one_line(&review.subject.title);
    let close = |s: &mut State| {
        if let Some(reading) = &mut s.workflows.review {
            reading.confirming = false;
        }
    };
    Dialog::new("review-confirm", format!("Post {comments}?"))
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .on_close(close)
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(text(said).key("review-where").font(k.ty.ui).color(k.c.text_base).w_full().wrap())
                .children((!title.is_empty()).then(|| text(title).font(k.ty.small).color(k.c.text_muted).w_full().wrap().max_lines(2))),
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
                        .on_press(move |s: &mut State, _: &mut Tx| close(s))
                        .build(k)
                        .key("review-confirm-cancel"),
                )
                .child(
                    Button::new(format!("Post {comments}"))
                        .variant(ButtonVariant::Submit)
                        .on_press(|s: &mut State, tx: &mut Tx| s.post_review(tx))
                        .build(k)
                        .key("review-confirm-post"),
                ),
        )
        .build(k, layer);
}

fn pull_row(k: &Kit, pull: &Open) -> El {
    let title = one_line(&pull.title);
    let draft = if pull.draft { ", a draft" } else { "" };
    let by = format!("{}{draft}", one_line(&pull.author));
    let words = format!("#{}", pull.number);
    row()
        .key(format!("review-pull-{}", pull.number))
        .w_full()
        .px(8.0)
        .py(5.0)
        .gap(8.0)
        .items_center()
        .radius(k.radius.md)
        .role("button")
        .label(format!("Review {words} {title}, by {by}"))
        .focusable(true)
        .press_on_return()
        .hover_fill(k.c.hover)
        .child(text(words.clone()).font(k.ty.ui).color(k.c.text_muted))
        .child(text(title).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
        .child(text(by).font(k.ty.small).color(k.c.text_muted))
        .on_press(move |s: &mut State, tx: &mut Tx| s.start_review(words.clone(), tx))
}

/// The question what to review.
pub fn ask(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(ask) = &s.workflows.ask_review else { return };
    let what = "A pull request, a commit or a range of commits. Leave it empty for your changes since the default branch, or type repo for all of the code.";
    let target = TextInput::new(&ask.text)
        .label("What to review")
        .placeholder("Such as: 26, a commit, or main...feature")
        .on_edit(|s: &mut State| &mut s.workflows.ask_review.get_or_insert_default().text)
        .on_change(|s: &mut State, _| {
            if let Some(ask) = &mut s.workflows.ask_review {
                ask.why = None;
            }
        })
        .on_key_preview(|s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
            let starts = ev.key == Key::Enter;
            if starts {
                s.start_asked_review(tx);
            }
            starts
        })
        .build(k)
        .key("review-target")
        .w_full()
        .mt(10.0)
        .autofocus();
    let said = match &ask.pulls {
        None => Some("Looking for open pull requests".to_string()),
        Some(Err(why)) => Some(sentence(why)),
        Some(Ok(pulls)) if pulls.is_empty() => Some("There is no open pull request.".into()),
        Some(Ok(_)) => None,
    };
    let pulls = ask.pulls.iter().flatten().flatten().map(|pull| pull_row(k, pull));
    let list = col()
        .key("review-pulls")
        .role("group")
        .label("Open pull requests")
        .w_full()
        .max_h((s.window.get().1 - 360.0).clamp(100.0, 300.0))
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .faded(&s.scrolls)
        .children(pulls)
        .children(said.map(|said| text(said).key("review-pulls-said").font(k.ty.ui).color(k.c.text_muted).px(8.0).w_full().wrap()));
    Dialog::new("ask-review", "Start a review")
        .open(true)
        .width(520.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.workflows.ask_review = None)
        .child(text(what).font(k.ty.ui).color(k.c.text_muted).w_full().wrap())
        .child(col().w_full().gap(4.0).child(target).children(ask.why.as_ref().map(|why| {
            text(sentence(why)).key("review-target-why").font(k.ty.small).color(k.c.danger.fg).w_full().wrap().role("alert")
        })))
        .child(text("Open pull requests").font(k.ty.small_medium).color(k.c.text_muted).px(8.0).pt(14.0).pb(4.0).role("heading"))
        .child(list)
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| s.workflows.ask_review = None)
                        .build(k)
                        .key("ask-review-cancel"),
                )
                .child(
                    Button::new("Start")
                        .variant(ButtonVariant::Submit)
                        .on_press(|s: &mut State, tx: &mut Tx| s.start_asked_review(tx))
                        .build(k)
                        .key("ask-review-start"),
                ),
        )
        .build(k, layer);
}

pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let editing = s.workflows.review.as_ref().is_some_and(|r| r.edit.is_some());
    match &ev.key {
        Key::Up => s.move_in_review(false, 1, tx),
        Key::Down => s.move_in_review(true, 1, tx),
        Key::PageUp => s.move_in_review(false, PAGE, tx),
        Key::PageDown => s.move_in_review(true, PAGE, tx),
        Key::Enter => s.fold_review_file(None, tx),
        // The field can have lost the focus to a press elsewhere.
        Key::Escape if editing => s.leave_words(tx),
        Key::Escape => s.close_review(tx),
        Key::Text(t) => match t.as_str() {
            "k" => s.move_in_review(false, 1, tx),
            "j" => s.move_in_review(true, 1, tx),
            "n" => s.next_remark(true, tx),
            "p" => s.next_remark(false, tx),
            " " => s.toggle_remark(None, tx),
            "e" => s.reword_remark(tx),
            "c" => s.add_remark(tx),
            "P" => s.ask_post(tx),
            _ => return false,
        },
        _ => return false,
    }
    true
}
