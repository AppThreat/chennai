//! One part of the conversation: a question, a piece of an answer as Markdown, reasoning or a
//! tool call as a row that opens, and what a run says about itself.

use crate::state::State;
use crate::views::look::Look;
use crate::views::rich;
use crate::state::agent::{Answer, Block, Tool, drawn};
use chennai::present::FileIndex;
use rune::{El, Transition, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, Markdown, TextLink};
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

/// The ids of findings in `run`, such as `F-1a2b3c4d`, that the session has.
fn findings_in(run: &str, ids: &[String]) -> Vec<(Range<usize>, String)> {
    run.match_indices("F-")
        .filter_map(|(at, _)| {
            let id = ids.iter().find(|id| run[at..].starts_with(id.as_str()))?;
            Some((at..at + id.len(), format!("chennai:finding:{id}")))
        })
        .collect()
}

fn target(file: &str, line: Option<u32>) -> String {
    format!("chennai:file:{file}:{}", line.map(|l| l.to_string()).unwrap_or_default())
}

/// What links of answers need to know, made once for each frame's parts.
#[derive(Clone)]
struct Links {
    files: Option<Arc<FileIndex>>,
    findings: Arc<Vec<String>>,
}

fn markdown(look: &Rc<Look>, links: &Links, src: Markdown, key: String, streaming: bool) -> El {
    let k = &look.kit;
    let (files, findings) = (links.files.clone(), links.findings.clone());
    let version = (files.as_ref().map_or(0, |f| Arc::as_ptr(f) as usize), findings.len());
    let code_files = files.clone();
    rich::framed(look, rich::reading(src), &key, true)
        .key(key)
        .streaming(streaming)
        .link_targets(|url| {
            url.starts_with("https://") || url.starts_with("http://") || url.starts_with("chennai:")
        })
        .text_links(version, move |run: &str| {
            let mut found = findings_in(run, &findings);
            for (range, spot) in files.iter().flat_map(|f| f.places(run)) {
                found.push((range, target(&spot.file, spot.line)));
            }
            found.sort_by_key(|(range, _)| range.start);
            found.into_iter().map(|(range, to)| TextLink::new(range, to)).collect()
        })
        .code_link(k.c.text_accent, move |code: &str| {
            let spot = code_files.as_ref()?.place(code)?;
            Some(target(&spot.file, spot.line))
        })
        .on_link_tx(|s: &mut State, url, tx| s.answer_link(url, tx))
        .render(&look.prose)
}

fn links(s: &State) -> Links {
    Links {
        files: s.explore.files.clone(),
        findings: Arc::new(s.app().map_or_else(Vec::new, |a| a.findings.all.iter().map(|f| f.id.clone()).collect())),
    }
}

/// Words of a model outside the conversation, drawn as its answers are. `streaming` says that
/// there is more to come.
pub fn prose(s: &State, key: &str, words: &str, streaming: bool) -> El {
    markdown(&s.look.last(), &links(s), Markdown::new(words.to_string()), key.to_string(), streaming)
}

fn answer(s: &State, at: usize, answer: &Answer, from: usize, live: bool) -> El {
    let links = links(s);
    let look = s.look.last();
    // The room between the parts is that between two paragraphs.
    let mut out = col().key(format!("answer-{at}")).w_full().gap(12.0);
    for (i, part) in answer.parts.iter().enumerate().skip(from) {
        out = out.child(markdown(&look, &links, Markdown::from_shared(part.clone()), format!("answer-{at}-{i}"), false));
    }
    if !answer.tail.is_empty() {
        let key = format!("answer-{at}-{}", answer.parts.len());
        out = out.child(markdown(&look, &links, Markdown::new(answer.tail.clone()), key, live));
    }
    out
}

/// A row that shows more when it is pressed.
fn head(k: &Kit, at: usize, open: bool, name: &str, about: &str, state: &str, failed: bool) -> El {
    let mark = if open { "\u{25be}" } else { "\u{25b8}" };
    row()
        .key(format!("block-{at}"))
        .w_full()
        .h(28.0)
        .px(8.0)
        .gap(8.0)
        .items_center()
        .radius(k.radius.md)
        .role("button")
        .label(format!("{name} {about}, {state}, {}", if open { "open" } else { "closed" }))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, _: &mut Tx| s.toggle_block(at))
        .hover_fill(k.c.hover)
        .child(text(mark).font(k.ty.small).color(k.c.text_muted))
        .child(text(name.to_string()).font(k.ty.ui_medium).color(k.c.text_base))
        .child(text(about.to_string()).font(k.ty.mono).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate())
        .children(matches!(state, "running" | "thinking").then(|| crate::views::running(k)))
        .child(text(state.to_string()).font(k.ty.small).color(if failed { k.c.danger.fg } else { k.c.text_muted }))
}

/// A titled text of a tool or of the model, with a button that copies all of it.
fn pre(k: &Kit, key: String, title: &str, full: Arc<str>, body: El) -> El {
    let copy = full.clone();
    col()
        .key(key.clone())
        .w_full()
        .gap(4.0)
        .child(
            row()
                .w_full()
                .items_center()
                .child(text(title.to_string()).font(k.ty.small_medium).color(k.c.text_muted).grow(1.0))
                .child(
                    Button::new("Copy")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State, tx: &mut Tx| {
                            tx.copy(copy.to_string());
                            s.toast("Copied", tx);
                        })
                        .build(k)
                        .key(format!("{key}-copy")),
                ),
        )
        .child(body)
}

fn boxed(k: &Kit, header: El, body: Vec<El>) -> El {
    let mut out = col().w_full().radius(k.radius.md).border(1.0, k.c.border_weak).child(header);
    if !body.is_empty() {
        // What opens fades in.
        out = out.child(col().w_full().padding(10.0).gap(8.0).key("body").transition(Transition::opacity()).children(body));
    }
    out
}

fn tool(look: &Rc<Look>, at: usize, tool: &Tool) -> El {
    let k = &look.kit;
    let state = match (&tool.result, tool.failed) {
        (None, _) => "running",
        (Some(_), false) => "done",
        (Some(_), true) => "failed",
    };
    let header = head(k, at, tool.open, &tool.name, &tool.about, state, tool.failed);
    let mut body = Vec::new();
    if tool.open {
        let read = |key: String, markdown: &Arc<str>| {
            let md = rich::reading(Markdown::from_shared(markdown.clone())).key(key).render(&look.prose);
            col().w_full().px(10.0).radius(k.radius.md).fill(rich::card_fill(k)).child(md)
        };
        let asked = read(format!("input-{at}-text"), &tool.asked);
        body.push(pre(k, format!("input-{at}"), "Asked with", tool.input.as_str().into(), asked));
        if let (Some(result), Some(answered)) = (&tool.result, &tool.answered) {
            let answered = read(format!("result-{at}-text"), answered);
            body.push(pre(k, format!("result-{at}"), "Result", result.clone(), answered));
        }
    }
    boxed(k, header, body)
}

/// The block at `at`, the parts of an answer before `from` left out. `live` says that it is the
/// one that still grows.
pub fn view(s: &State, k: &Kit, at: usize, block: &Block, from: usize, live: bool) -> Option<El> {
    Some(match block {
        Block::Question(question) => row().key(format!("question-{at}")).w_full().justify_end().pt(6.0).child(
            text(question.clone())
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap()
                .selectable(true)
                .max_w(560.0)
                .padding(10.0)
                .radius(k.radius.md)
                .fill(k.c.layer_02),
        ),
        Block::Answer(a) => answer(s, at, a, from, live),
        Block::Thinking { text: thought, open } => {
            let first = chennai::views::one_line(thought.lines().find(|l| !l.trim().is_empty()).unwrap_or_default());
            let state = if live { "thinking" } else { "" };
            let header = head(k, at, *open, "Thinking", &first, state, false);
            let body = open.then(|| {
                let words = text(drawn(thought)).font(k.ty.mono).color(k.c.text_base).w_full().wrap().selectable(true);
                pre(k, format!("thought-{at}"), "Reasoning", thought.as_str().into(), words)
            });
            let body = body.into_iter().collect();
            boxed(k, header, body)
        }
        Block::Tool(t) => tool(&s.look.last(), at, t),
        Block::Note { text: words, failed } => {
            let mut out = text(words.clone()).key(format!("note-{at}")).font(k.ty.ui).w_full().wrap().selectable(true);
            out = if *failed {
                out.color(k.c.danger.fg).padding(10.0).radius(k.radius.md).border(1.0, k.c.danger.fg).role("alert").label(format!("Error: {words}"))
            } else {
                out.color(k.c.text_muted)
            };
            out
        }
        Block::End { .. } => {
            if s.agent.transcript.answer_before(at).is_empty() {
                return None;
            }
            row().key(format!("end-{at}")).w_full().gap(8.0).child(
                Button::new("Copy answer as Markdown")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State, tx: &mut Tx| {
                        tx.copy(s.agent.transcript.answer_before(at));
                        s.toast("Copied as Markdown", tx);
                    })
                    .build(k)
                    .key(format!("copy-answer-{at}")),
            )
        }
        Block::Nothing => return None,
    })
}
