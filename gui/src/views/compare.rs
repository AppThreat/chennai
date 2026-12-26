//! The ticked findings beside each other, one column for each.

use super::findings::severity_badge;
use crate::state::State;
use chennai::agent::finding::Finding;
use chennai::agent::markdown::visible;
use chennai::agent::triage::Triage;
use chennai::findings::plain_title;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Dialog, Kit};

/// The most findings that are compared.
pub const MOST: usize = 4;

/// The findings that are compared: the ticked ones, in the order of the list.
pub fn compared(s: &State) -> Vec<&Finding> {
    let Some(app) = s.app() else { return Vec::new() };
    let ids = s.findings.subjects(app);
    ids.iter().filter_map(|id| app.findings.all.iter().find(|f| f.id == *id)).take(MOST).collect()
}

fn place(location: &chennai::agent::finding::Location) -> String {
    let line = location.line.map(|l| format!(":{l}")).unwrap_or_default();
    broken(&format!("{}{line}", location.file))
}

/// A path on as many lines as a column needs, broken after its folders: a path has no spaces to
/// wrap at.
fn broken(path: &str) -> String {
    let (mut out, mut width) = (String::new(), 0);
    for part in path.split_inclusive('/') {
        if width > 0 && width + part.chars().count() > 30 {
            out.push('\n');
            width = 0;
        }
        width += part.chars().count();
        out.push_str(part);
    }
    out
}

/// What is told of each finding, with the name of each fact.
fn facts(finding: &Finding) -> [(&'static str, String); 8] {
    let steps = finding.proof.witness.as_ref().map(|w| w.steps.len()).unwrap_or_default();
    [
        ("Confidence", format!("{:?}", finding.confidence)),
        ("Weakness", finding.cwe.clone().unwrap_or_default()),
        ("Comes from", place(&finding.source)),
        ("Arrives at", place(&finding.sink)),
        ("Steps", if steps == 0 { "no path".into() } else { steps.to_string() }),
        ("Proof", finding.proof.state.words().to_string()),
        ("Decision", finding.triage.as_ref().map(Triage::words).unwrap_or_else(|| "open".into())),
        ("How to fix", finding.remediation.clone().unwrap_or_default()),
    ]
}

pub fn view(s: &State, k: &Kit, layer: &mut Vec<El>) {
    if !s.compare {
        return;
    }
    let findings = compared(s);
    let (window, height) = s.window.get();
    let columns = findings.iter().enumerate().map(|(i, finding)| {
        let mut column = col()
            .key(format!("compared-{i}"))
            .grow(1.0)
            .min_w(150.0)
            .gap(6.0)
            .role("group")
            .label(visible(&finding.title))
            .child(row().child(severity_badge(k, &finding.severity)))
            .child(text(visible(&plain_title(&finding.title))).font(k.ty.ui_medium).color(k.c.text_base).w_full().wrap());
        for (name, value) in facts(finding) {
            let value = if value.is_empty() { "none".to_string() } else { visible(&value) };
            column = column.child(
                col()
                    .w_full()
                    .child(text(name).font(k.ty.small_medium).color(k.c.text_muted))
                    .child(text(value).font(k.ty.ui).color(k.c.text_base).w_full().wrap().selectable(true)),
            );
        }
        column
    });
    let ticked = s.findings.ticked.len();
    let more = (ticked > MOST).then(|| {
        text(format!("The first {MOST} of {ticked} ticked findings are shown.")).font(k.ty.small).color(k.c.text_muted)
    });
    let width = (260.0 * findings.len() as f32 + 40.0).clamp(520.0, (window - 80.0).max(520.0));
    Dialog::new("compare", "Ticked findings")
        .open(true)
        .width(width)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.compare = false)
        .child(
            col()
                .key("compare-columns")
                .w_full()
                .max_h((height - 220.0).max(240.0))
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(row().w_full().gap(16.0).items_start().children(columns)),
        )
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .items_center()
                .justify_end()
                .children(more)
                .child(
                    Button::new("Close  Esc")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| s.compare = false)
                        .build(k)
                        .key("compare-close"),
                )
                .child(
                    Button::new(format!("Patch these {ticked}"))
                        .variant(ButtonVariant::Submit)
                        .on_press(|s: &mut State, tx: &mut Tx| s.patch_findings(tx))
                        .build(k)
                        .key("compare-patch"),
                ),
        )
        .build(k, layer);
}

/// The question before several patches are started, each of which asks a model.
pub fn confirm(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some((ids, hidden)) = &s.patching else { return };
    let count = ids.len();
    let mut said = format!("This starts {count} runs of the model, one for each ticked finding.");
    if *hidden > 0 {
        let are = if *hidden == 1 { "is" } else { "are" };
        said = format!("{said} {hidden} of them {are} hidden by the filter.");
    }
    Dialog::new("patches", format!("Start {count} patches?"))
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| s.patching = None)
        .child(col().w_full().child(text(said).key("patches-said").font(k.ty.ui).color(k.c.text_base).w_full().wrap()))
        .child(
            row()
                .w_full()
                .pt(14.0)
                .gap(8.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut State, _: &mut Tx| s.patching = None)
                        .build(k)
                        .key("patches-cancel"),
                )
                .child(
                    Button::new(format!("Start {count} patches"))
                        .variant(ButtonVariant::Submit)
                        .on_press(|s: &mut State, tx: &mut Tx| s.start_patches(tx))
                        .build(k)
                        .key("patches-start"),
                ),
        )
        .build(k, layer);
}
