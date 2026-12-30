//! Which findings the list shows, in which order and groups, and which of them is chosen.

use super::{Findings, severity_name, set_aside};
use crate::agent::finding::{Finding, Severity};
use crate::app::{App, Panel};
use std::collections::HashMap;

/// What the findings under one heading have in common.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Grouping {
    /// The file, which most often holds several, so that the list is short.
    #[default]
    File,
    /// The dangerous call they are about.
    Call,
    /// The kind of weakness.
    Cwe,
    Severity,
}

impl Grouping {
    pub fn next(self) -> Grouping {
        match self {
            Grouping::File => Grouping::Call,
            Grouping::Call => Grouping::Cwe,
            Grouping::Cwe => Grouping::Severity,
            Grouping::Severity => Grouping::File,
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Grouping::Call => "call",
            Grouping::File => "file",
            Grouping::Cwe => "CWE",
            Grouping::Severity => "severity",
        }
    }

    /// Whether two findings stand under the same heading.
    pub fn same(self, a: &Finding, b: &Finding) -> bool {
        self.key(a) == self.key(b)
    }

    /// What the findings under one heading have in common.
    fn key(self, f: &Finding) -> Key<'_> {
        match self {
            Grouping::Call => Key::Call(&f.sink.file, f.sink.line),
            Grouping::File => Key::File(&f.sink.file),
            // The heading names the weakness in words too, so those have to agree.
            Grouping::Cwe => Key::Cwe(f.cwe.as_deref(), &f.title),
            Grouping::Severity => Key::Severity(rank(&f.severity)),
        }
    }
}

#[derive(PartialEq, Eq, Hash)]
enum Key<'a> {
    Call(&'a str, Option<u32>),
    File(&'a str),
    Cwe(Option<&'a str>, &'a str),
    Severity(u8),
}

/// `items` with those of one key next to each other, each group where its first one is. It looks
/// at every item once, however many groups there are.
fn by_key<T, K: std::hash::Hash + Eq>(items: impl IntoIterator<Item = T>, key: impl Fn(&T) -> K) -> Vec<Vec<T>> {
    let mut groups: Vec<Vec<T>> = Vec::new();
    let mut at = HashMap::new();
    for item in items {
        let group = *at.entry(key(&item)).or_insert(groups.len());
        match groups.get_mut(group) {
            Some(group) => group.push(item),
            None => groups.push(vec![item]),
        }
    }
    groups
}

fn rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

/// Everything that a word of the filter is looked for in.
fn words_of(finding: &Finding) -> String {
    let steps = finding.proof.witness.iter().flat_map(|w| &w.steps);
    let mut text = format!(
        "{} {} {} {} {}",
        severity_name(&finding.severity),
        finding.cwe.as_deref().unwrap_or_default(),
        finding.title,
        finding.sink.file,
        finding.source.file,
    );
    for step in steps {
        for part in [&step.file, &step.method, &step.code] {
            text.push(' ');
            text.push_str(part);
        }
    }
    text.to_lowercase()
}

impl Findings {
    /// The findings at `indexes`, group by group. A group stands where its first finding is, except
    /// that the groups of severities follow the severity.
    fn grouped(&self, indexes: Vec<usize>) -> Vec<usize> {
        let mut groups = by_key(indexes, |i| self.grouping.key(&self.all[*i]));
        if self.grouping == Grouping::Cwe {
            let mut first = HashMap::new();
            for (at, group) in groups.iter().enumerate() {
                first.entry(self.all[group[0]].cwe.as_deref()).or_insert(at);
            }
            groups.sort_by_key(|g| first[&self.all[g[0]].cwe.as_deref()]);
        }
        if self.grouping == Grouping::Severity {
            groups.sort_by_key(|g| rank(&self.all[g[0]].severity));
        }
        groups.into_iter().flatten().collect()
    }

    /// Make the list again, and keep the chosen finding chosen where it is still listed.
    pub(super) fn rebuild(&mut self) {
        let now = self.selected().map(|f| f.id.clone());
        if now != self.put {
            self.wanted = now.clone();
        }
        let words: Vec<String> = self.filter.to_lowercase().split_whitespace().map(String::from).collect();
        let listed = |aside: bool| {
            let all = self.all.iter().enumerate().filter(|(_, f)| set_aside(f) == aside);
            let all = all.filter(|(_, f)| self.severities.is_empty() || self.severities.contains(&f.severity));
            let fits = all.filter(|(_, f)| {
                words.is_empty() || {
                    let text = words_of(f);
                    words.iter().all(|w| text.contains(w))
                }
            });
            self.grouped(fits.map(|(i, _)| i).collect())
        };
        let mut visible = listed(false);
        visible.extend(listed(true));
        self.visible = visible;
        let at = |id: &Option<String>| {
            let id = id.as_ref()?;
            self.visible.iter().position(|i| self.all[*i].id == *id)
        };
        self.list.selected = at(&self.wanted).or_else(|| at(&now)).unwrap_or(0);
        self.landed();
        self.chosen = None;
    }

    /// Say that the findings or the decisions are others than before.
    pub(crate) fn touch(&mut self) {
        static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        self.revision = LAST.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    }

    /// The number of the state of the findings and decisions, see [`Findings::touch`].
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Note where the list put the choice, to tell it from a choice made by hand.
    pub(super) fn landed(&mut self) {
        self.put = self.selected().map(|f| f.id.clone());
    }

    /// Choose the finding with this id, when it is listed.
    pub(super) fn choose(&mut self, id: &str) {
        if let Some(at) = self.visible.iter().position(|i| self.all[*i].id == id) {
            self.list.selected = at;
            self.wanted = Some(id.to_string());
            self.landed();
        }
    }

    /// How many of the listed findings are not set aside. They come first.
    pub fn visible_open(&self) -> usize {
        self.visible.iter().filter(|i| !set_aside(&self.all[**i])).count()
    }

    /// Put the findings into the order of the list, after a decision changed where one belongs.
    pub(super) fn arrange(&mut self) {
        let now = self.selected().map(|f| f.id.clone());
        let mut all = std::mem::take(&mut self.all);
        // The first place of an id, as a search of `order` would find it.
        let mut order = HashMap::new();
        for (at, id) in self.order.iter().enumerate() {
            order.entry(id.as_str()).or_insert(at);
        }
        all.sort_by_key(|f| order.get(f.id.as_str()).copied());
        let (aside, open): (Vec<_>, Vec<_>) = all.into_iter().partition(set_aside);
        self.all = by_call(open);
        self.all.extend(by_call(aside));
        self.visible.clear();
        self.wanted = now;
        self.put = None;
        let wanted = self.wanted.clone();
        self.rebuild();
        if let Some(id) = wanted {
            self.choose(&id);
        }
        self.touch();
    }

    /// Make the list for findings that a test put into `all`.
    #[cfg(test)]
    pub fn relist(&mut self) {
        self.rebuild();
        self.sync();
    }

    /// List only the findings that have all words of `filter`.
    pub fn set_filter(&mut self, filter: &str) {
        self.filter = filter.to_string();
        self.list_top = 0;
        self.rebuild();
        self.sync();
    }

    /// List only the findings of `severities`, or all of them without any.
    pub fn set_severities(&mut self, severities: Vec<Severity>) {
        self.severities = severities;
        self.list_top = 0;
        self.rebuild();
        self.sync();
    }

    /// Choose the finding with this id, when it is listed.
    pub fn pick(&mut self, id: &str) {
        self.choose(id);
        self.sync();
    }

    /// Put the findings under other headings.
    pub fn set_grouping(&mut self, grouping: Grouping) {
        self.grouping = grouping;
        self.list_top = 0;
        self.rebuild();
        self.sync();
    }
}

/// Findings at the same call next to each other, in the order of the most important of each call.
fn by_call(findings: Vec<Finding>) -> Vec<Finding> {
    // The key borrows from the finding, which the groups take over, so it is owned here.
    let groups = by_key(findings, |f| (f.sink.file.clone(), f.sink.line));
    groups.into_iter().flatten().collect()
}

impl App {
    /// Start typing the filter of the findings.
    pub fn start_finding_filter(&mut self) {
        self.focus = Panel::Output;
        self.findings.pane = super::Pane::List;
        self.findings.filtering = true;
    }

    pub fn type_finding_filter(&mut self, c: char) {
        let filter = format!("{}{c}", self.findings.filter);
        self.findings.set_filter(&filter);
    }

    pub fn erase_finding_filter(&mut self) {
        let mut filter = self.findings.filter.clone();
        filter.pop();
        self.findings.set_filter(&filter);
    }

    /// Keep the filter and go back to the list.
    pub fn end_finding_filter(&mut self) {
        self.findings.filtering = false;
        self.status = self.filter_status();
    }

    pub fn clear_finding_filter(&mut self) {
        self.findings.filtering = false;
        self.findings.set_filter("");
        self.status = "all findings are listed".into();
    }

    fn filter_status(&self) -> String {
        match self.findings.filter.as_str() {
            "" => "all findings are listed".into(),
            _ => {
                let (shown, open) = (self.findings.visible_open(), self.findings.open_count());
                format!("{shown} of {open} listed (Esc: all)")
            }
        }
    }

    /// Group the findings by the next thing: file, call, CWE, severity.
    pub fn cycle_grouping(&mut self) {
        let grouping = self.findings.grouping.next();
        self.findings.set_grouping(grouping);
        self.status = format!("findings grouped by {}", grouping.words());
    }

    /// Go to a finding from anywhere, which shows all of them.
    pub fn jump_to_finding(&mut self, id: &str) {
        if self.chat_in_front() {
            self.status = "the agent is still running; press Esc to stop it".into();
            return;
        }
        self.round = None;
        self.show_findings();
        self.findings.filtering = false;
        self.findings.pane = super::Pane::List;
        self.findings.severities.clear();
        self.findings.set_filter("");
        self.findings.choose(id);
        self.findings.sync();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn grouping_looks_at_each_item_once_however_many_groups_there_are() {
        let looked = Cell::new(0);
        let groups = by_key(0..10_000, |i| {
            looked.set(looked.get() + 1);
            i % 5_000
        });
        assert_eq!((looked.get(), groups.len()), (10_000, 5_000));
        assert_eq!(groups[7], [7, 5_007]);
    }
}
