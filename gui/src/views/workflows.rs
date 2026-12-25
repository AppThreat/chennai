//! The Workflows section: what runs beside the project and what ran, with the stages of the
//! chosen run, its log and its result.

use crate::state::State;
use crate::state::diff::{Change, File};
use crate::state::scrolls::Watched;
use crate::state::workflows::{Content, Item, Shown};
use chennai::agent::markdown::visible;
use chennai::hub::workflow::{Record, Stage};
use chennai::hub::{Kind, Past, Start, Status, Workflow};
use rune::{Cx, El, GrowthSpec, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, Kit, TextInput};
use std::borrow::Cow;
use std::sync::Arc;

const LIST: f32 = 300.0;
const LINE: f32 = 19.0;
/// The width of the bar of a stage.
const BAR: f32 = 120.0;

pub fn row_key(item: &Item) -> String {
    match item {
        Item::Now(number) => format!("workflow-{number}"),
        Item::Past(folder) => {
            format!("past-{}", folder.file_name().unwrap_or_default().to_string_lossy())
        }
    }
}

pub fn duration(seconds: f64) -> String {
    let seconds = seconds.max(0.0).round() as u64;
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min {:02} s", seconds / 60, seconds % 60),
        _ => format!("{} h {:02} min", seconds / 3600, seconds % 3600 / 60),
    }
}

/// A number with its thousands apart.
pub fn number(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// What a run is about. A patch is told by its finding, whose id comes after the title.
fn about(kind: &Kind) -> String {
    match kind {
        Kind::Patch(finding) => format!("{} ({})", finding.title, finding.id),
        other => other.about(),
    }
}

/// What the list and the detail say about a run of either kind.
struct Run<'a> {
    kind: String,
    about: String,
    status: String,
    seconds: f64,
    record: &'a Record,
}

impl<'a> Run<'a> {
    fn now(w: &'a Workflow) -> Run<'a> {
        Run {
            kind: w.kind.name().into(),
            about: visible(&about(&w.kind)),
            status: w.status.words().into(),
            seconds: w.time().as_secs_f64(),
            record: &w.record,
        }
    }

    fn past(p: &'a Past) -> Run<'a> {
        Run {
            kind: visible(p.kind()),
            // The name of its folder begins with the time.
            about: visible(&p.name.chars().take(15).collect::<String>()),
            status: p.status().into(),
            seconds: p.seconds(),
            record: &p.record,
        }
    }

    fn title(&self) -> String {
        let mut letters = self.kind.chars();
        let first: String = letters.next().into_iter().flat_map(char::to_uppercase).collect();
        first + letters.as_str()
    }

    fn summary(&self, queued: bool) -> String {
        let mut parts = vec![self.status.clone()];
        if !queued {
            parts.push(duration(self.seconds));
        }
        if self.record.weighted_tokens > 0 {
            parts.push(format!("{} tokens", number(self.record.weighted_tokens)));
        }
        if self.record.findings > 0 {
            parts.push(format!("{} findings", self.record.findings));
        }
        parts.join("  \u{b7}  ")
    }
}

fn run_of<'a>(s: &'a State, item: &Item) -> Option<(Run<'a>, Option<&'a Workflow>)> {
    match item {
        Item::Now(number) => s.workflow(*number).map(|w| (Run::now(w), Some(w))),
        Item::Past(folder) => s.workflows.past.iter().find(|p| p.folder == *folder).map(|p| (Run::past(p), None)),
    }
}

fn small(label: impl Into<String>) -> Button {
    Button::new(label.into()).variant(ButtonVariant::Outline).control_size(ControlSize::Small)
}

/// The buttons that start a workflow.
fn starts(s: &State, k: &Kit) -> El {
    let ticked = s.findings.ticked.len();
    let patch = match ticked {
        0 => "Patch the chosen finding".to_string(),
        1 => "Patch 1 finding".to_string(),
        n => format!("Patch {n} findings"),
    };
    let chosen = s.app().is_some_and(|a| a.selected_finding().is_some());
    row()
        .key("starts")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .child(small("Scan  s").on_press(|s: &mut State, tx: &mut Tx| { s.start_workflow(Start::Scan, tx); }).build(k).key("start-scan"))
        .child(small("Audit...  a").on_press(|s: &mut State, tx: &mut Tx| s.ask_workflow(true, tx)).build(k).key("start-audit"))
        .child(
            small(format!("{patch}  p"))
                .disabled(ticked == 0 && !chosen)
                .on_press(|s: &mut State, tx: &mut Tx| s.patch_findings(tx))
                .build(k)
                .key("start-patch"),
        )
        .child(small("Question...  q").on_press(|s: &mut State, tx: &mut Tx| s.ask_workflow(false, tx)).build(k).key("start-question"))
        .child(small("SBOM  b").on_press(|s: &mut State, tx: &mut Tx| { s.start_workflow(Start::Bom, tx); }).build(k).key("start-bom"))
}

fn list(s: &State, k: &Kit, width: f32) -> El {
    let chosen = s.chosen_workflow();
    let mut group = "";
    let mut parts: Vec<El> = Vec::new();
    for item in s.workflow_items() {
        let Some((run, workflow)) = run_of(s, &item) else { continue };
        let now = match workflow.map(|w| w.status) {
            Some(Status::Running | Status::Stopping) => "Running",
            Some(Status::Queued) => "Queued",
            Some(_) => "Finished",
            None => "Earlier runs",
        };
        if now != group {
            group = now;
            parts.push(
                text(now)
                    .key(format!("group-{now}"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .px(8.0)
                    .pt(8.0)
                    .pb(2.0)
                    .role("heading"),
            );
        }
        let what = if run.about.is_empty() { run.title() } else { format!("{}: {}", run.title(), run.about) };
        let under = run.summary(now == "Queued");
        let selected = chosen.as_ref() == Some(&item);
        let key = row_key(&item);
        let mut out = col()
            .key(key)
            .w_full()
            .px(8.0)
            .py(4.0)
            .gap(1.0)
            .radius(k.radius.md)
            .role("option")
            .a11y_selected(selected)
            .label(format!("{what}, {under}"))
            .focusable(true)
            .press_on_return()
            .on_press(move |s: &mut State, _: &mut Tx| s.choose_workflow(item.clone()))
            .child(text(what).font(k.ty.ui_medium).color(k.c.text_base).w_full().truncate())
            .child(text(under).font(k.ty.small).color(k.c.text_muted).w_full().truncate());
        out = if selected { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) };
        parts.push(out);
    }
    col()
        .key("workflow-list")
        .role("listbox")
        .label("Workflows")
        .w(width)
        .h_full()
        .min_h(0.0)
        .gap(1.0)
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, "workflow-list")
        .children(parts)
}

/// The stages of a run in the order in which they ran, each with a bar of where its time lies.
fn timeline(k: &Kit, stages: &[Stage]) -> El {
    let whole: f64 = stages.iter().filter_map(|s| s.seconds).sum();
    let mut before = 0.0;
    let rows = stages.iter().enumerate().map(|(i, stage)| {
        let name = visible(&stage.name);
        let mut facts = vec![if stage.skipped { "skipped" } else if stage.ended { "ended" } else { "now" }.to_string()];
        facts.extend(stage.seconds.map(duration));
        facts.extend(stage.tokens.filter(|t| *t > 0).map(|t| format!("{} tokens", number(t))));
        facts.extend(stage.findings.filter(|f| *f > 0).map(|f| format!("{f} findings")));
        let facts = facts.join(", ");
        let (start, length) = match (whole > 0.0, stage.seconds) {
            (true, Some(seconds)) => {
                let at = (before / whole) as f32 * BAR;
                before += seconds;
                (at, ((seconds / whole) as f32 * BAR).max(2.0))
            }
            _ => (0.0, 0.0),
        };
        let bar = row()
            .w(BAR + 2.0)
            .h(8.0)
            .radius(k.radius.sm)
            .fill(k.c.border_weak)
            .a11y_hidden()
            .child(col().w(start).h(8.0))
            .child(col().w(length).h(8.0).fill(k.c.text_accent));
        row()
            .key(format!("stage-{i}"))
            .w_full()
            .py(2.0)
            .gap(10.0)
            .items_center()
            .label(format!("{name}: {facts}"))
            .child(text(name).font(k.ty.ui).color(k.c.text_base).w(110.0).truncate())
            .child(bar)
            .child(text(facts).font(k.ty.small).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate())
    });
    col()
        .key("timeline")
        .w_full()
        .role("list")
        .label("Stages")
        .child(text("Stages").font(k.ty.small_medium).color(k.c.text_muted).pb(2.0))
        .children(rows)
}

fn actions(k: &Kit, item: &Item, workflow: Option<&Workflow>) -> El {
    let mut out = row().key("run-actions").w_full().gap(6.0).flex_wrap();
    let status = workflow.map(|w| w.status);
    let act = |label: &str, key: &str, change: fn(&mut State, Item, &mut Tx)| {
        let item = item.clone();
        small(label).on_press(move |s: &mut State, tx: &mut Tx| change(s, item.clone(), tx)).build(k).key(key.to_string())
    };
    let numbered = |label: &str, key: &str, number: u32, change: fn(&mut State, u32, &mut Tx)| {
        small(label).on_press(move |s: &mut State, tx: &mut Tx| change(s, number, tx)).build(k).key(key.to_string())
    };
    if status.is_none_or(Status::is_over) {
        out = out.child(act("Open result  Enter", "open-result", |s, item, tx| s.open_result(item, tx)));
    }
    if status != Some(Status::Queued) {
        out = out.child(act("Log  l", "open-log", |s, item, _| s.open_log(item)));
    }
    out = out.child(act("Open folder  o", "open-run-folder", |s, item, tx| s.open_run_folder(&item, tx)));
    if let Some(w) = workflow {
        let n = w.number;
        match w.status {
            Status::Running => out = out.child(numbered("Stop  x", "stop", n, State::stop_workflow)),
            Status::Stopping => out = out.child(numbered("End at once  x", "stop", n, State::stop_workflow)),
            Status::Queued => out = out.child(numbered("Remove from the queue  x", "unqueue", n, State::remove_workflow)),
            _ => {
                out = out
                    .child(numbered("Run again  r", "again", n, State::run_again))
                    .child(numbered("Remove  Del", "remove", n, State::remove_workflow));
            }
        }
    }
    out
}

fn detail(s: &State, k: &Kit, item: &Item) -> El {
    let Some((run, workflow)) = run_of(s, item) else { return col() };
    let record = run.record;
    let fact = |name: &str, value: String| {
        row()
            .w_full()
            .gap(12.0)
            .py(1.0)
            .child(text(name.to_string()).font(k.ty.ui).color(k.c.text_muted).w(64.0))
            .child(text(value).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).wrap().selectable(true))
    };
    let queued = workflow.is_some_and(|w| w.status == Status::Queued);
    let mut out = col()
        .key("run")
        .w_full()
        .h_full()
        .min_h(0.0)
        .gap(8.0)
        .role("region")
        .label("The chosen run")
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, "run")
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .child(text(run.title()).font(k.ty.body_medium).color(k.c.text_base))
                .child(text(run.status.clone()).key("run-status").font(k.ty.ui_medium).color(k.c.text_muted)),
        );
    if workflow.is_some() && !run.about.is_empty() {
        out = out.child(text(run.about.clone()).font(k.ty.ui).color(k.c.text_base).w_full().wrap().max_lines(4));
    }
    out = out.child(actions(k, item, workflow));
    if let Some(error) = &record.error {
        out = out.child(
            text(visible(error)).key("run-error").font(k.ty.ui).color(k.c.danger.fg).w_full().wrap().max_lines(6).selectable(true),
        );
    }
    for (i, question) in record.questions.iter().enumerate().take(5) {
        let said = format!("It asked, and went on as if the answer were no: {question}");
        out = out.child(text(said).key(format!("asked-{i}")).font(k.ty.ui).color(k.c.warning.fg).w_full().wrap().max_lines(4));
    }
    let mut facts = col().w_full();
    if !queued {
        facts = facts.child(fact("Time", duration(run.seconds)));
    }
    if record.weighted_tokens > 0 {
        let tokens = format!("{} in, {} out", number(record.input_tokens), number(record.output_tokens));
        facts = facts.child(fact("Tokens", tokens));
    }
    if record.findings > 0 {
        facts = facts.child(fact("Findings", record.findings.to_string()));
    }
    if let Some(folder) = s.folder_of(item) {
        facts = facts.child(fact("Folder", super::common::tail(&visible(&folder.display().to_string()), 70)));
    }
    out = out.child(facts);
    if !record.stages.is_empty() {
        out = out.child(timeline(k, &record.stages));
    }
    let going = workflow.is_some_and(|w| !w.status.is_over());
    if going && !record.message.is_empty() {
        out = out.child(text(visible(&record.message)).key("run-message").font(k.ty.small).color(k.c.text_muted).w_full().wrap().max_lines(3));
    }
    out
}

/// Lines of which only those on screen are built.
fn lines(s: &State, k: &Kit, key: &'static str, content: Arc<Content>, file: usize) -> El {
    fn line_of(content: &Content, file: usize, i: usize) -> (Change, &str) {
        match content {
            Content::Text(lines) => (Change::Kept, &lines[i]),
            Content::Patch(files, notes) => match files.get(file) {
                Some(file) if i < file.lines.len() => (file.lines[i].0, &file.lines[i].1),
                // What was found out about the patch follows its lines.
                file => (Change::Kept, &notes[i - file.map_or(0, |f| f.lines.len())]),
            },
        }
    }
    let count = match content.as_ref() {
        Content::Text(lines) => lines.len(),
        Content::Patch(files, notes) => files.get(file).map_or(0, |f| f.lines.len()) + notes.len(),
    };
    let kit = k.clone();
    let rows = col().key(format!("{key}-rows")).w_full().growth(GrowthSpec::default()).virtual_rows(
        count,
        LINE,
        move |_: &State, i| Cow::Owned(format!("line-{i}")),
        move |_: &State, i| {
            let (change, line) = line_of(&content, file, i);
            let (color, fill) = match change {
                Change::Added => (kit.c.text_base, Some(kit.c.success.fg.alpha(0.14))),
                Change::Removed => (kit.c.text_base, Some(kit.c.danger.fg.alpha(0.14))),
                Change::Head => (kit.c.text_muted, None),
                Change::Kept => (kit.c.text_base, None),
            };
            let mut out = row()
                .w_full()
                .h(LINE)
                .px(8.0)
                .items_center()
                .child(text(line.to_string()).font(kit.ty.mono).color(color).truncate());
            if let Some(fill) = fill {
                out = out.fill(fill);
            }
            out
        },
    );
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, key)
        .child(rows)
}

fn file_row(k: &Kit, i: usize, file: &File, chosen: bool) -> El {
    let name = visible(&file.name);
    let counts = format!("+{}  -{}", file.added, file.removed);
    let out = row()
        .key(format!("patch-file-{i}"))
        .w_full()
        .px(8.0)
        .py(3.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .role("tab")
        .a11y_selected(chosen)
        .label(format!("{name}, {} lines added, {} removed", file.added, file.removed))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, _: &mut Tx| {
            if let Some(shown) = &mut s.workflows.shown {
                shown.file = i;
            }
        })
        .child(text(super::common::tail(&name, 48)).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
        .child(text(counts).font(k.ty.small).color(k.c.text_muted));
    if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) }
}

/// The log or the result of a run.
fn shown(s: &State, k: &Kit, shown: &Shown) -> El {
    let title = run_of(s, &shown.item).map_or_else(String::new, |(run, _)| run.title());
    let mut bar = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .flex_wrap()
        .child(text(format!("{title}: {}", shown.title)).font(k.ty.ui_medium).color(k.c.text_base))
        .child(col().grow(1.0));
    let patch = matches!(shown.content.as_deref(), Some(Content::Patch(files, _)) if !files.is_empty());
    let copy = |label: &str, key: &str, all: bool| {
        small(label).on_press(move |s: &mut State, tx: &mut Tx| s.copy_patch(all, tx)).build(k).key(key.to_string())
    };
    if patch {
        bar = bar.child(copy("Copy this file  c", "copy-file", false)).child(copy("Copy all  C", "copy-all", true));
    } else if shown.content.is_some() {
        bar = bar.child(copy("Copy  c", "copy-all", true));
    }
    bar = bar.child(
        small("Back  Esc")
            .on_press(|s: &mut State, _: &mut Tx| s.workflows.shown = None)
            .build(k)
            .key("shown-back"),
    );
    let mut out = col().key("shown").w_full().h_full().min_h(0.0).gap(8.0).child(bar);
    let Some(content) = &shown.content else {
        return out.child(text("Reading...").key("reading").font(k.ty.ui).color(k.c.text_muted));
    };
    let key = match content.as_ref() {
        Content::Patch(..) => "patch-lines",
        Content::Text(_) => "shown-lines",
    };
    if let Content::Patch(files, _) = content.as_ref() {
        if files.is_empty() {
            out = out.child(text("The patch changes no file.").font(k.ty.ui).color(k.c.text_muted));
        } else {
            out = out.child(
                col()
                    .key("patch-files")
                    .role("tablist")
                    .label("Files of the patch")
                    .w_full()
                    .max_h(110.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec::default())
                    .children(files.iter().enumerate().map(|(i, f)| file_row(k, i, f, i == shown.file))),
            );
            out = out.child(text("Nothing was changed in the project. Apply the diff yourself.").font(k.ty.small).color(k.c.text_muted));
        }
    }
    out.child(lines(s, k, key, content.clone(), shown.file))
}

pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    let window = cx.window_size().0;
    let width = if window < 1000.0 { 220.0 } else { LIST };
    let mut out = col().key("workflows-page").w_full().h_full().min_h(0.0).padding(12.0).gap(10.0).child(starts(s, k));
    let body = match s.chosen_workflow() {
        None => super::common::empty(
            k,
            "workflows",
            "Nothing has run yet",
            "A workflow is a run of chennai beside this window: a scan, an audit, a patch, a question or an SBOM. It goes on while you look at other things.",
        ),
        Some(item) => {
            let right = match &s.workflows.shown {
                Some(open) if open.item == item => shown(s, k, open),
                _ => detail(s, k, &item),
            };
            row()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .gap(10.0)
                .child(list(s, k, width))
                .child(col().w(1.0).h_full().fill(k.c.border_weak))
                .child(col().key("run-pane").grow(1.0).min_w(0.0).h_full().min_h(0.0).child(right))
        }
    };
    out = out.child(col().key("workflows-body").w_full().grow(1.0).min_h(0.0).child(body));
    out
}

fn ask_keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.key != Key::Enter {
        return false;
    }
    s.start_asked(tx);
    true
}

/// The question for the objective of an audit, or for a question to the agents.
pub fn ask(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(ask) = &s.workflows.ask else { return };
    let (title, what, placeholder) = match ask.audit {
        true => ("Start an audit", "What to look for. Leave it empty to look at the whole project.", "Such as: command injection"),
        false => ("Ask several agents", "The question about the project.", "Such as: how is a login checked?"),
    };
    let text_field = TextInput::new(&ask.text)
        .label(if ask.audit { "Objective" } else { "Question" })
        .placeholder(placeholder)
        .on_edit(|s: &mut State| &mut s.workflows.ask.get_or_insert_default().text)
        .on_key_preview(ask_keys)
        .build(k)
        .key("ask-text")
        .w_full()
        .mt(10.0)
        .autofocus();
    let mut dialog = Dialog::new("ask", title)
        .open(true)
        .width(500.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.workflows.ask = None)
        .child(text(what).font(k.ty.ui).color(k.c.text_muted).w_full().wrap())
        .child(text_field);
    if ask.audit {
        dialog = dialog.child(
            TextInput::new(&ask.budget)
                .label("Token budget")
                .placeholder("Token budget (optional)")
                .on_edit(|s: &mut State| &mut s.workflows.ask.get_or_insert_default().budget)
                .on_key_preview(ask_keys)
                .build(k)
                .key("ask-budget")
                .w_full()
                .mt(8.0),
        );
        if ask.budget().is_none() {
            dialog = dialog.child(text("The budget is a whole number of tokens.").font(k.ty.small).color(k.c.danger.fg).pt(4.0));
        }
    }
    dialog
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| s.workflows.ask = None)
                        .build(k)
                        .key("ask-cancel"),
                )
                .child(
                    Button::new("Start")
                        .variant(ButtonVariant::Submit)
                        .disabled(!ask.ready())
                        .on_press(|s: &mut State, tx: &mut Tx| s.start_asked(tx))
                        .build(k)
                        .key("ask-start"),
                ),
        )
        .build(k, layer);
}

pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
        return false;
    }
    let chosen = s.chosen_workflow();
    let workflow = match &chosen {
        Some(Item::Now(n)) => s.workflow(*n).map(|w| (w.number, w.status)),
        _ => None,
    };
    let shown = s.workflows.shown.is_some();
    match &ev.key {
        Key::Up => s.move_workflow(-1, tx),
        Key::Down => s.move_workflow(1, tx),
        Key::Left | Key::Right if shown => {
            let count = match s.workflows.shown.as_ref().and_then(|s| s.content.as_deref()) {
                Some(Content::Patch(files, _)) => files.len(),
                _ => 0,
            };
            if let Some(open) = &mut s.workflows.shown
                && count > 0
            {
                let by = if ev.key == Key::Left { count - 1 } else { 1 };
                open.file = (open.file + by) % count;
            }
        }
        Key::Escape if shown => s.workflows.shown = None,
        Key::Enter => {
            if let Some(item) = chosen
                && workflow.is_none_or(|(_, status)| status.is_over())
            {
                s.open_result(item, tx);
            }
        }
        Key::Delete => {
            if let Some((number, _)) = workflow {
                s.remove_workflow(number, tx);
            }
        }
        Key::Text(t) => match t.as_str() {
            "k" => s.move_workflow(-1, tx),
            "j" => s.move_workflow(1, tx),
            "s" => { s.start_workflow(Start::Scan, tx); }
            "a" => s.ask_workflow(true, tx),
            "p" => s.patch_findings(tx),
            "q" => s.ask_workflow(false, tx),
            "b" => { s.start_workflow(Start::Bom, tx); }
            "l" => chosen.into_iter().for_each(|item| s.open_log(item)),
            "o" => chosen.into_iter().for_each(|item| s.open_run_folder(&item, tx)),
            "c" if shown => s.copy_patch(false, tx),
            "C" if shown => s.copy_patch(true, tx),
            "x" => match workflow {
                Some((number, Status::Queued)) => s.remove_workflow(number, tx),
                Some((number, Status::Running | Status::Stopping)) => s.stop_workflow(number, tx),
                _ => {}
            },
            "r" => {
                if let Some((number, status)) = workflow
                    && status.is_over()
                {
                    s.run_again(number, tx);
                }
            }
            _ => return false,
        },
        _ => return false,
    }
    true
}
