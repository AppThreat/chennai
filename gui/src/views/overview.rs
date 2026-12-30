//! The Overview section: what was found and where, what was not looked at, and what did the
//! looking. Every count leads to what it counts.

use super::common;
use super::findings::severity_badge;
use crate::state::scrolls::Watched;
use crate::state::{Section, State};
use chennai::agent::finding::Severity;
use chennai::agent::markdown::visible;
use chennai::app::BgStatus;
use chennai::findings::Progress;
use chennai::findings::per_file::SEVERITIES;
use rune::{Cx, El, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};

/// The room of the page from which two lists stand beside each other.
const TWO_COLUMNS: f32 = 800.0;
/// The most rows of a list. The findings section has them all.
const MOST: usize = 8;

/// Lets a long path break after its separators.
fn breakable(words: &str) -> String {
    words.replace('/', "/\u{200b}")
}

fn heading(k: &Kit, title: &str) -> El {
    text(title.to_string()).font(k.ty.body_medium).color(k.c.text_base).role("heading")
}

fn muted(k: &Kit, words: String) -> El {
    text(words).font(k.ty.ui).color(k.c.text_muted).wrap().w_full()
}

fn card(k: &Kit, key: &str, title: &str) -> El {
    col()
        .key(key.to_string())
        .w_full()
        .gap(6.0)
        .padding(12.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .role("group")
        .label(title.to_string())
        .child(heading(k, title))
}

/// A row that leads somewhere.
fn link(k: &Kit, key: String, label: String, press: impl Fn(&mut State, &mut Tx) + 'static) -> El {
    row()
        .key(key)
        .w_full()
        .min_w(0.0)
        .py(3.0)
        .px(6.0)
        .gap(8.0)
        .items_center()
        .radius(k.radius.sm)
        .role("button")
        .label(label)
        .hover_fill(k.c.hover)
        .focusable(true)
        .press_on_return()
        .on_press(press)
}

fn count(k: &Kit, n: usize) -> El {
    text(n.to_string()).font(k.ty.ui_medium).color(k.c.text_base)
}

/// The count of one severity, which lists its findings.
fn tile(k: &Kit, severity: Severity, n: usize) -> El {
    let tone = common::tone(k, &severity);
    let wanted = severity.clone();
    let mut out = col()
        .key(format!("severity-{severity:?}"))
        .grow(1.0)
        .min_w(92.0)
        .px(12.0)
        .py(8.0)
        .gap(2.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .role("button")
        .label(format!("{n} {severity:?} findings"))
        .child(text(n.to_string()).font(k.ty.body_medium).color(if n == 0 { k.c.text_faint } else { k.c.text_base }))
        .child(text(format!("{severity:?}")).font(k.ty.small_medium).color(if n == 0 { k.c.text_muted } else { tone }));
    if n > 0 {
        out = out
            .fill(tone.alpha(0.10))
            .focusable(true)
            .press_on_return()
            .on_press(move |s: &mut State, tx: &mut Tx| s.findings_where("", Some(wanted.clone()), tx));
    }
    out
}

/// What there is to say before the counts, when the scan is not done or not whole.
fn state_of_scan(s: &State) -> Option<(&'static str, String)> {
    let facts = &s.overview.facts;
    if let Some(said) = super::findings::unfinished(s)
        && s.app().is_some_and(|a| a.findings.looking.is_some())
    {
        return Some(("Not all of the project was looked at yet", said));
    }
    match &facts.progress {
        Progress::Waiting => Some(("Waiting for the analysis", "The rules start when the analysis of the code is there.".into())),
        Progress::Running => Some(("Applying the rules", "The counts appear when that is done.".into())),
        Progress::Failed(why) => Some(("The rules were not applied", format!("{why}. So nothing is known about findings."))),
        Progress::Done if !facts.complete => Some((
            "The scan is not complete",
            "Some of the code or some paths were not looked at, so no count shows that the code is safe.".into(),
        )),
        Progress::Done if facts.open == 0 => Some(("No findings", "That does not show that the code is safe.".into())),
        Progress::Done => None,
    }
}

fn top(s: &State, k: &Kit) -> El {
    let facts = &s.overview.facts;
    let name = s.session().map_or_else(String::new, |p| visible(p.name()));
    let path = s.session().map_or_else(String::new, |p| visible(&p.path.display().to_string()));
    let mut out = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(text(name).font(k.ty.body_medium).color(k.c.text_base))
                .child(text(common::tail(&path, 60)).font(k.ty.small).color(k.c.text_muted).shrink().truncate()),
        );
    out = out.children(common::older_analysis(s, k));
    if let Some((title, what)) = state_of_scan(s) {
        out = out.child(
            col()
                .key("scan-state")
                .w_full()
                .padding(10.0)
                .gap(2.0)
                .radius(k.radius.md)
                .fill(k.c.warning.fg.alpha(0.12))
                .role("status")
                .label(format!("{title}. {what}"))
                .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
                .child(muted(k, what))
                .children(matches!(facts.progress, Progress::Failed(_)).then(|| row().pt(6.0).child(common::analyze_again(k, "overview-analyze")))),
        );
    }
    if facts.progress == Progress::Done {
        let tiles = SEVERITIES.into_iter().zip(facts.severities).map(|(severity, n)| tile(k, severity, n));
        out = out.child(row().key("severities").w_full().gap(8.0).flex_wrap().children(tiles));
        let aside = match facts.set_aside {
            0 => String::new(),
            n => format!(", {n} set aside by a decision"),
        };
        out = out.child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(text(format!("{} open finding{}{aside}", facts.open, if facts.open == 1 { "" } else { "s" })).font(k.ty.ui).color(k.c.text_muted))
                .child(
                    Button::new("All findings  f")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut State, tx: &mut Tx| s.findings_where("", None, tx))
                        .build(k)
                        .key("all-findings"),
                ),
        );
    }
    out
}

fn more(k: &Kit, n: usize, what: &str) -> Option<El> {
    (n > MOST).then(|| muted(k, format!("and {} more {what}", n - MOST)))
}

fn kinds(s: &State, k: &Kit) -> Option<El> {
    let kinds = &s.overview.facts.kinds;
    if kinds.is_empty() {
        return None;
    }
    let rows = kinds.iter().take(MOST).enumerate().map(|(i, kind)| {
        let title = visible(&kind.title);
        let cwe = kind.cwe.as_deref().map(visible).unwrap_or_default();
        // The words that list this kind.
        let words = if cwe.is_empty() { kind.title.clone() } else { cwe.clone() };
        let label = format!("{:?} {title} {cwe}, {} findings", kind.tally.worst, kind.tally.count);
        link(k, format!("kind-{i}"), label, move |s, tx| s.findings_where(&words, None, tx))
            .child(col().w(62.0).items_start().child(severity_badge(k, &kind.tally.worst)))
            .child(text(title).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
            .child(text(cwe).font(k.ty.small).color(k.c.text_muted))
            .child(count(k, kind.tally.count))
    });
    let mut out = card(k, "kinds", "Kinds of weakness").children(rows);
    if let Some(more) = more(k, kinds.len(), "kinds") {
        out = out.child(more);
    }
    Some(out)
}

fn files(s: &State, k: &Kit, most: usize) -> Option<El> {
    let files = &s.overview.facts.files;
    if files.is_empty() {
        return None;
    }
    let rows = files.iter().take(MOST).enumerate().map(|(i, (file, tally))| {
        let shown = visible(file);
        let label = format!("{shown}, {} findings, worst {:?}", tally.count, tally.worst);
        let path = file.clone();
        link(k, format!("file-{i}"), label, move |s, _| s.open_code(&path, None))
            .child(col().w(62.0).items_start().child(severity_badge(k, &tally.worst)))
            .child(text(common::tail(&shown, most)).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
            .child(count(k, tally.count))
    });
    let mut out = card(k, "busiest", "Files with the most findings").children(rows);
    if let Some(more) = more(k, files.len(), "files") {
        out = out.child(more);
    }
    Some(out)
}

fn left_out(s: &State, k: &Kit) -> Option<El> {
    let facts = &s.overview.facts;
    if facts.progress != Progress::Done {
        return None;
    }
    let mut out = card(k, "left-out", "Left out or not assessed");
    if facts.left_out.is_empty() {
        return Some(out.child(muted(k, "The rules name nothing that they left out.".into())));
    }
    let notes = facts.left_out.iter().enumerate();
    out = out.children(notes.map(|(i, note)| muted(k, breakable(note)).key(format!("note-{i}"))));
    Some(out)
}

fn fact(k: &Kit, name: &str, value: String) -> El {
    row()
        .key(format!("fact-{}", name.to_lowercase()))
        .w_full()
        .gap(8.0)
        .label(format!("{name}: {value}"))
        .child(text(name.to_string()).font(k.ty.ui).color(k.c.text_muted).w(96.0))
        .child(text(value).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).wrap())
}

fn analysis(s: &State, k: &Kit) -> El {
    let facts = &s.overview.facts;
    let or_unknown = |v: &str| if v.is_empty() { "not known".to_string() } else { v.to_string() };
    let analyzer = match &facts.version {
        Some(version) => format!("{} {version}", facts.analyzer),
        None if facts.analyzer.is_empty() => "not known".to_string(),
        None => format!("{} (it names no version)", facts.analyzer),
    };
    let components = facts.components.map_or_else(|| "no BOM was read".to_string(), |n| format!("{n} in the BOM"));
    card(k, "analysis", "Analysis")
        .child(fact(k, "Language", or_unknown(&facts.language)))
        .child(fact(k, "Analyzer", analyzer))
        .child(fact(k, "Components", components))
        .child(
            row().child(
                Button::new("Show components  b")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State, _: &mut Tx| s.go(Section::Components))
                    .build(k)
                    .key("show-components"),
            ),
        )
}

fn tasks(s: &State, k: &Kit) -> Option<El> {
    let tasks = &s.overview.facts.tasks;
    if tasks.is_empty() {
        return None;
    }
    let rows = tasks.iter().enumerate().map(|(i, task)| {
        let (word, why) = match &task.status {
            BgStatus::Running => ("running", String::new()),
            BgStatus::Done => ("done", String::new()),
            BgStatus::Failed(why) => ("failed", why.clone()),
        };
        let tone = if word == "failed" { k.c.danger.fg } else { k.c.text_muted };
        let mut out = col().key(format!("task-{i}")).w_full().label(format!("{}: {word} {why}", task.name)).child(
            row()
                .w_full()
                .gap(8.0)
                .child(text(task.name.clone()).font(k.ty.ui).color(k.c.text_base))
                .child(text(word).font(k.ty.ui_medium).color(tone)),
        );
        if !why.is_empty() {
            out = out.child(muted(k, why));
        }
        out
    });
    Some(card(k, "tasks", "Background tasks").children(rows))
}

/// The section's page.
pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    let width = cx.window_size().0 - if s.sidebar.is_open() { 256.0 } else { 16.0 };
    let two = width >= TWO_COLUMNS;
    let most = (((if two { width / 2.0 } else { width }) - 170.0) / 7.0) as usize;
    let left: Vec<El> = [kinds(s, k), left_out(s, k)].into_iter().flatten().collect();
    let right: Vec<El> = [files(s, k, most), Some(analysis(s, k)), Some(card(k, "depscan", "Security of the packages and the code").children(super::depscan::summary(s, k))), tasks(s, k)].into_iter().flatten().collect();
    let half = ((width - 44.0) / 2.0).floor();
    let column = |cards: Vec<El>| col().w(half).gap(12.0).children(cards);
    let over_time = (s.overview.facts.progress == Progress::Done).then(|| super::history::card(s, k, width - 32.0));
    let body = if two && !left.is_empty() {
        row().w_full().gap(12.0).items_start().child(column(left)).child(column(right))
    } else {
        col().w_full().gap(12.0).children(left).children(right)
    };
    // The padding is on the inner box, so that the last card can be scrolled into sight.
    col()
        .key("overview")
        .role("region")
        .label("Overview")
        .w_full()
        .h_full()
        .min_h(0.0)
        .scroll(ScrollSpec::default()).watched(&s.scrolls, "overview")
        .child(col().w_full().padding(16.0).gap(12.0).child(top(s, k)).children(over_time).child(body))
}

/// A key that nothing else took while this section is open. Returns whether it was used.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
        return false;
    }
    match &ev.key {
        Key::Text(t) if t == "f" => s.findings_where("", None, tx),
        Key::Text(t) if t == "b" => s.go(Section::Components),
        _ => return false,
    }
    true
}
