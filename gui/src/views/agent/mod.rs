//! The Agent section: the conversation, the question field, and what to do when there is no
//! model.

mod blocks;

pub(super) use blocks::prose;

use crate::state::scrolls::Watched;
use crate::state::State;
use crate::state::agent::{Block, SHOWN};
use chennai::agent::markdown::visible;
use chennai::config::ProviderKind;
use chennai::config::model::key_help;
use crate::views::settings::FROM_THE_DESKTOP;
use chennai::app::ChatProgress;
use rune::{Cx, El, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextArea};

const QUESTION: &str = "question";
/// The widest that the conversation is.
const WIDTH: f32 = 880.0;

fn small(label: impl Into<String>) -> Button {
    Button::new(label.into()).variant(ButtonVariant::Outline).control_size(ControlSize::Small)
}

/// Why there is no model and what to set, with the way there and without ever asking for a key.
fn no_model(s: &State, k: &Kit) -> El {
    let line = |words: String| text(words).font(k.ty.ui).color(k.c.text_base).w_full().wrap().selectable(true);
    let heading = |words: &str| text(words.to_string()).font(k.ty.ui_medium).color(k.c.text_base).role("heading").pt(6.0);
    let Some((provider, key)) = s.app().map(|app| app.provider_and_key()) else { return col() };
    let page = col()
        .key("no-model")
        .role("document")
        .label("The agent has no model")
        .w_full()
        .max_w(600.0)
        .gap(8.0)
        .child(text("The agent has no model").font(k.ty.body_medium).color(k.c.text_base))
        .child(line("The agent asks a language model about the code. Everything else in this window works without one.".into()))
        .child(line(format!("This project was opened with {} as the provider. {key}", match provider {
            ProviderKind::Anthropic => "Anthropic",
            _ => "OpenAI",
        })).key("no-key"))
        .child(heading("1. The provider and the model"))
        .child(line(
            "The settings have the provider and the name of the model. A project that is open keeps what it was opened with, so \
             close it and open it again after a change."
                .into(),
        ))
        .child(
            row().child(
                Button::new("Open the model settings")
                    .variant(ButtonVariant::Submit)
                    .on_press(State::open_model_settings)
                    .build(k)
                    .key("model-settings"),
            ),
        )
        .child(heading("2. The key"))
        .child(line(key_help(&provider)))
        .children(cfg!(unix).then(|| line(FROM_THE_DESKTOP.into())))
        .child(line(
            "A server of your own, such as one on this machine, is named with base_url in config.toml or with CHENNAI_BASE_URL.".into(),
        ));
    col()
        .key("agent-off")
        .w_full()
        .h_full()
        .min_h(0.0)
        .items_center()
        .padding(24.0)
        .scroll(ScrollSpec::default())
        .child(page)
}

fn starters(s: &State, k: &Kit) -> El {
    let questions = s.app().map(|a| a.starter_questions.as_slice()).unwrap_or_default();
    let rows = questions.iter().take(6).enumerate().map(|(i, q)| {
        let command = q.command.clone();
        let label = visible(&q.label);
        row().child(
            small(label)
                .on_press(move |s: &mut State, tx: &mut Tx| {
                    s.ask(&command, tx);
                })
                .help(visible(&q.command))
                .build(k)
                .key(format!("starter-{i}")),
        )
    });
    col()
        .key("starters")
        .w_full()
        .gap(8.0)
        .pt(24.0)
        .child(text("Ask about this project").font(k.ty.body_medium).color(k.c.text_base))
        .child(
            text("The agent reads the code and the analysis with tools, which it shows as it goes.")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .w_full()
                .wrap(),
        )
        .children(rows)
}

fn conversation(s: &State, k: &Kit) -> El {
    let blocks = &s.agent.transcript.blocks;
    // The first part that is drawn: the last ones, counted by the parts of the answers.
    let mut budget = SHOWN + s.agent.earlier;
    let (mut first, mut first_part) = (0, 0);
    for (i, block) in blocks.iter().enumerate().rev() {
        let parts = match block {
            Block::Answer(a) => a.parts.len() + 1,
            _ => 1,
        };
        if parts >= budget {
            first = i;
            first_part = parts - budget;
            break;
        }
        budget -= parts;
    }
    let mut column = col().key("messages").w_full().max_w(WIDTH).gap(10.0);
    if first > 0 || first_part > 0 {
        column = column.child(
            row().w_full().justify_center().child(
                small("Show earlier")
                    .on_press(|s: &mut State, _: &mut Tx| s.agent.earlier += SHOWN)
                    .build(k)
                    .key("earlier"),
            ),
        );
    }
    let live = s.app().is_some_and(|a| a.chat.active);
    for (i, block) in blocks.iter().enumerate().skip(first) {
        let from = if i == first { first_part } else { 0 };
        if let Some(el) = blocks::view(s, k, i, block, from, live && i + 1 == blocks.len()) {
            column = column.child(el);
        }
    }
    column
}

fn transcript(s: &State, k: &Kit) -> El {
    let inside = if s.agent.transcript.is_empty() {
        col().key("nothing-asked").w_full().max_w(WIDTH).child(starters(s, k))
    } else {
        conversation(s, k)
    };
    let inside = crate::views::arrives(s, inside);
    let area = col()
        .key("transcript")
        .role("log")
        .label("Conversation")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .items_center()
        .scroll(ScrollSpec { stick_bottom: !s.agent.held }).watched(&s.scrolls, "transcript")
        .on_scroll_tail_gap(80.0, |s: &mut State, away| {
            s.agent.away = away;
            s.agent.held &= away;
        })
        .child(inside);
    let id = s.app().map_or(0, |a| a.chat.id());
    crate::views::arrives(s, col().key(format!("conversation-{id}")).w_full().grow(1.0).min_h(0.0).child(area))
}

/// What is going on, the tokens and where the report is.
fn status(s: &State, k: &Kit) -> El {
    let Some(app) = s.app() else { return row() };
    let mut out = row().key("agent-status").w_full().max_w(WIDTH).gap(10.0).items_center();
    let working = app.chat.active.then(|| {
        if app.chat.progress() == ChatProgress::Waiting {
            return "Waiting to start".to_string();
        }
        let doing = app.chat.last_tool.as_deref().unwrap_or("thinking");
        format!("Working: {}", visible(doing))
    });
    if let Some(working) = working {
        out = out.child(
            text(working.clone()).key("working").role("status").label(working).font(k.ty.ui).color(k.c.text_accent).shrink().truncate(),
        );
    }
    if app.chat.total_in + app.chat.total_out > 0 {
        let tokens = format!("{} tokens in, {} out", app.chat.total_in, app.chat.total_out);
        out = out.child(text(tokens).key("tokens").font(k.ty.small).color(k.c.text_muted));
    }
    out = out.child(col().grow(1.0));
    if s.agent.away || (s.agent.held && app.chat.active) {
        out = out.child(
            small("Jump to the end  End")
                .on_press(|s: &mut State, tx: &mut Tx| {
                    s.agent.follow_end();
                    tx.scroll_to_bottom("transcript");
                })
                .build(k)
                .key("to-end"),
        );
    }
    if !s.agent.transcript.is_empty() {
        out = out.child(
            small("Copy conversation")
                .on_press(|s: &mut State, tx: &mut Tx| {
                    tx.copy(s.agent.transcript.markdown());
                    s.toast("Copied as Markdown", tx);
                })
                .build(k)
                .key("copy-conversation"),
        );
        out = out.child(crate::views::export::button(s, k));
    }
    out
}

fn report(s: &State, k: &Kit) -> Option<El> {
    let app = s.app().filter(|a| !a.chat.active)?;
    let path = app.chat.report_path.as_ref()?.display().to_string();
    let shown = format!("Report saved at {}", visible(&path));
    Some(
        row()
            .key("report")
            .w_full()
            .max_w(WIDTH)
            .gap(8.0)
            .items_center()
            .child(text(shown).font(k.ty.small).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate().selectable(true))
            .child(
                small("Copy path")
                    .on_press(move |s: &mut State, tx: &mut Tx| {
                        tx.copy(path.clone());
                        s.toast("Copied the path", tx);
                    })
                    .build(k)
                    .key("copy-report"),
            ),
    )
}

fn question_keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let commands = s.agent.commands();
    let at = s.agent.slash.min(commands.len().saturating_sub(1));
    match ev.key {
        Key::Down if !commands.is_empty() => s.agent.slash = (at + 1).min(commands.len() - 1),
        Key::Up if !commands.is_empty() => s.agent.slash = at.saturating_sub(1),
        Key::Tab | Key::Enter if !commands.is_empty() && !ev.mods.shift => s.complete_command(at),
        Key::Escape if !commands.is_empty() => s.agent.slash_closed = true,
        Key::Escape if s.app().is_some_and(|a| a.chat.active) => s.stop_agent(tx),
        _ => return false,
    }
    true
}

fn commands(s: &State, k: &Kit) -> Option<El> {
    let commands = s.agent.commands();
    if commands.is_empty() {
        return None;
    }
    let chosen = s.agent.slash.min(commands.len() - 1);
    let rows = commands.into_iter().enumerate().map(|(i, (command, what))| {
        let mut out = row()
            .key(format!("command-{i}"))
            .w_full()
            .h(24.0)
            .px(10.0)
            .gap(12.0)
            .items_center()
            .radius(k.radius.sm)
            .role("option")
            .a11y_selected(i == chosen)
            .label(format!("{command}. {what}"))
            .hover_fill(k.c.hover)
            .on_press(move |s: &mut State, tx: &mut Tx| {
                s.complete_command(i);
                tx.focus(QUESTION, false);
            })
            .child(text(command).font(k.ty.mono).color(k.c.text_base).w(150.0))
            .child(text(what).font(k.ty.small).color(k.c.text_muted).truncate());
        if i == chosen {
            out = out.fill(k.selection());
        }
        out
    });
    Some(
        col()
            .key("commands")
            .role("listbox")
            .label("Commands of the agent")
            .w_full()
            .max_w(WIDTH)
            .padding(4.0)
            .gap(1.0)
            .radius(k.radius.md)
            .border(1.0, k.c.border_base)
            .fill(k.c.layer_01)
            .children(rows),
    )
}

fn composer(s: &State, k: &Kit) -> El {
    let active = s.app().is_some_and(|a| a.chat.active);
    let placeholder = if s.agent.transcript.is_empty() { "Ask about the code, or / for commands" } else { "Ask a follow-up question" };
    let field = TextArea::new(&s.agent.question)
        .label("Question")
        .placeholder(placeholder)
        .auto_grow(1, 6)
        .on_edit(|s: &mut State| {
            s.agent.slash_closed = false;
            &mut s.agent.question
        })
        .on_key_preview(question_keys)
        .on_submit(State::send_question)
        .build(k)
        .key(QUESTION)
        .w_full();
    let button = if active {
        Button::new("Stop  Esc").variant(ButtonVariant::Outline).on_press(State::stop_agent).build(k).key("stop")
    } else {
        Button::new("Send  \u{21b5}")
            .variant(ButtonVariant::Contrast)
            .disabled(s.agent.question.text.trim().is_empty())
            .on_press(State::send_question)
            .build(k)
            .key("send")
    };
    row()
        .w_full()
        .max_w(WIDTH)
        .gap(8.0)
        .items_end()
        .child(col().grow(1.0).min_w(0.0).child(field))
        .child(button)
}

/// The section's page.
pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    if !s.app().is_some_and(|a| a.agent_enabled) {
        return no_model(s, k);
    }
    let mut page = col()
        .key("agent")
        .w_full()
        .h_full()
        .min_h(0.0)
        .padding(12.0)
        .gap(8.0)
        .items_center()
        .child(super::tabs::view(s, k, cx))
        .child(transcript(s, k))
        .child(status(s, k));
    if let Some(report) = report(s, k) {
        page = page.child(report);
    }
    if let Some(commands) = commands(s, k) {
        page = page.child(commands);
    }
    page.child(composer(s, k))
}

/// A key that nothing else took while this section is open. Returns whether it was used.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    match &ev.key {
        Key::Text(t) if t == "h" => s.list_conversations(tx),
        Key::Function(2) => s.rename_conversation(s.agent.tabs.at, tx),
        Key::Text(t) if t == "/" => {
            s.agent.question.focused = true;
            tx.focus(QUESTION, false);
        }
        Key::Escape if s.app().is_some_and(|a| a.chat.active) => s.stop_agent(tx),
        Key::End => {
            s.agent.follow_end();
            tx.scroll_to_bottom("transcript");
        }
        Key::Home => tx.scroll_to_y("transcript", 0.0),
        Key::PageUp | Key::PageDown => {
            let by: f64 = if ev.key == Key::PageUp { -400.0 } else { 400.0 };
            tx.scroll_by_f64("transcript", None, Some(by));
        }
        _ => return false,
    }
    true
}
