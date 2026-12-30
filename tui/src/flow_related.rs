//! Which data flows have to do with each other, worked out from their places alone. No model is
//! asked. An [`Index`] is made once for a set of flows, and then the flows related to one of them
//! are found without going through the others.

use crate::model::{Flow, FlowSet, FlowStep};
use crate::views::one_line;
use std::collections::HashMap;

/// The most related flows that are listed, and how many of one kind go before the other kinds.
const MOST: usize = 12;
const OF_A_KIND: usize = 4;
/// The most characters of a name in a reason.
const NAME: usize = 60;

/// Why a flow is related, the closest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// The longer flow that the flow is a part of.
    Longer,
    /// A flow that is a part of it.
    Part,
    /// Both ends are at the same places.
    SameEnds,
    SameSink,
    SameSource,
    /// It passes a place between the ends of the flow.
    SharedStep,
    /// It goes through one of its methods.
    SharedMethod,
}

/// A flow that has to do with another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Related {
    /// Its place in [`FlowSet::flows`].
    pub flow: usize,
    pub kind: Kind,
    /// The same in words, without control characters.
    pub reason: String,
}

/// The related flows, and how many more there are than those listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub list: Vec<Related>,
    pub left_out: usize,
}

/// What some flows have in common: a place or a method, with the flows that have it.
struct Shared {
    name: String,
    flows: Vec<usize>,
}

/// The names of one kind, each with a number.
#[derive(Default)]
struct Names(Vec<Shared>);

impl Names {
    /// The number of `key`, which flow `flow` has.
    fn add<K: std::hash::Hash + Eq>(&mut self, known: &mut HashMap<K, usize>, key: K, flow: usize, name: impl FnOnce() -> String) -> usize {
        let at = *known.entry(key).or_insert_with(|| {
            self.0.push(Shared { name: name(), flows: Vec::new() });
            self.0.len() - 1
        });
        let flows = &mut self.0[at].flows;
        if flows.last() != Some(&flow) {
            flows.push(flow);
        }
        at
    }
}

/// The places and methods of a set of flows, and which flows have them.
#[derive(Default)]
pub struct Index {
    places: Names,
    methods: Names,
    /// The places of each flow in the order of its steps. A step without a place has none.
    steps: Vec<Vec<Option<usize>>>,
    through: Vec<Vec<usize>>,
    by_id: HashMap<i64, usize>,
    parts: HashMap<i64, Vec<usize>>,
}

/// A step's file, else its method, with its line. Without a line the code tells places apart, and
/// with nothing of this the place is not known, so it is not the same as another one.
fn place(step: &FlowStep) -> Option<(&str, i64, &str)> {
    let name = if step.file.is_empty() { &step.method } else { &step.file };
    match step.line {
        _ if name.is_empty() => None,
        line if line > 0 => Some((name, line, "")),
        _ if step.code.is_empty() => None,
        _ => Some((name, 0, &step.code)),
    }
}

/// A place in a few words, such as `app.go:20`.
pub fn place_name(step: &FlowStep) -> String {
    let name = if step.file.is_empty() { &step.method } else { &step.file };
    let name = one_line(name.rsplit(['/', '\\']).next().unwrap_or(name));
    let name = match name.char_indices().rev().nth(NAME) {
        Some((at, _)) => format!("...{}", &name[at..]),
        None => name,
    };
    if step.line > 0 { format!("{name}:{}", step.line) } else { name }
}

impl Index {
    pub fn new(set: &FlowSet) -> Self {
        let mut index = Index::default();
        let (mut places, mut methods) = (HashMap::new(), HashMap::new());
        for (i, flow) in set.flows.iter().enumerate() {
            let at = flow.steps.iter().map(|s| Some(index.places.add(&mut places, place(s)?, i, || place_name(s))));
            index.steps.push(at.collect());
            let named = flow.steps.iter().filter(|s| !s.method.is_empty());
            let mut through: Vec<usize> = named
                .map(|s| index.methods.add(&mut methods, s.method.as_str(), i, || crate::agent::markdown::clip(&one_line(&s.method), NAME)))
                .collect();
            through.sort_unstable();
            through.dedup();
            index.through.push(through);
            index.by_id.entry(flow.id).or_insert(i);
            if let Some(longer) = flow.sub_flow_of {
                index.parts.entry(longer).or_default().push(i);
            }
        }
        index
    }

    /// The flows that have to do with the one at `flow`, the closest first.
    pub fn of(&self, set: &FlowSet, flow: usize) -> Found {
        let (Some(this), Some(steps)) = (set.flows.get(flow), self.steps.get(flow)) else { return Found::default() };
        // Each flow once, for the closest reason, with how much it shares.
        let mut found: HashMap<usize, (Kind, usize, usize)> = HashMap::new();
        let mut note = |other: usize, kind: Kind, much: usize, at: usize| {
            if other != flow {
                found.entry(other).or_insert((kind, much, at));
            }
        };
        if let Some(longer) = this.sub_flow_of.and_then(|id| self.by_id.get(&id)) {
            note(*longer, Kind::Longer, 0, 0);
        }
        // An id that two flows have names the first one.
        if self.by_id.get(&this.id) == Some(&flow) {
            self.parts.get(&this.id).into_iter().flatten().for_each(|&part| note(part, Kind::Part, 0, 0));
        }
        let first = steps.first().copied().flatten();
        let last = steps.last().copied().flatten();
        let starts = |other: usize| first.is_some() && self.steps[other].first().copied().flatten() == first;
        let ends = |other: usize| last.is_some() && self.steps[other].last().copied().flatten() == last;
        if let Some(at) = last {
            for &other in &self.places.0[at].flows {
                match ends(other) {
                    true if starts(other) => note(other, Kind::SameEnds, 0, at),
                    true => note(other, Kind::SameSink, 0, at),
                    false => {}
                }
            }
        }
        if let Some(at) = first {
            for &other in self.places.0[at].flows.iter().filter(|o| starts(**o)) {
                note(other, Kind::SameSource, 0, at);
            }
        }
        let mut middle: Vec<usize> = steps.iter().skip(1).take(steps.len().saturating_sub(2)).copied().flatten().collect();
        middle.sort_unstable();
        middle.dedup();
        middle.retain(|at| Some(*at) != first && Some(*at) != last);
        for (names, kind, shared) in
            [(&self.places, Kind::SharedStep, &middle), (&self.methods, Kind::SharedMethod, &self.through[flow])]
        {
            // How many are shared, and the one of them that the fewest flows have.
            let mut counts: HashMap<usize, (usize, usize)> = HashMap::new();
            for &at in shared {
                for &other in &names.0[at].flows {
                    let (count, rarest) = counts.entry(other).or_insert((0, at));
                    *count += 1;
                    if names.0[at].flows.len() < names.0[*rarest].flows.len() {
                        *rarest = at;
                    }
                }
            }
            counts.into_iter().for_each(|(other, (count, at))| note(other, kind, count, at));
        }
        self.listed(found)
    }

    /// The closest of `found`, with some of each kind.
    fn listed(&self, found: HashMap<usize, (Kind, usize, usize)>) -> Found {
        let all = found.len();
        let mut order: Vec<(Kind, usize, usize, usize)> =
            found.into_iter().map(|(flow, (kind, much, at))| (kind, usize::MAX - much, flow, at)).collect();
        order.sort_unstable();
        let mut before: HashMap<u8, usize> = HashMap::new();
        let mut order: Vec<(bool, (Kind, usize, usize, usize))> = order
            .into_iter()
            .map(|one| {
                let count = before.entry(one.0 as u8).or_default();
                *count += 1;
                (*count > OF_A_KIND, one)
            })
            .collect();
        order.sort_by_key(|(late, _)| *late);
        order.truncate(MOST);
        order.sort_by_key(|(_, one)| *one);
        let list: Vec<Related> = order
            .into_iter()
            .map(|(_, (kind, less, flow, at))| Related { flow, kind, reason: self.reason(kind, usize::MAX - less, at) })
            .collect();
        Found { left_out: all - list.len(), list }
    }

    fn reason(&self, kind: Kind, much: usize, at: usize) -> String {
        let more = match much {
            0 | 1 => String::new(),
            _ => format!(" and {} more", much - 1),
        };
        match kind {
            Kind::Longer => "The longer flow that this one is a part of".into(),
            Kind::Part => "A part of this flow".into(),
            Kind::SameEnds => "Starts and ends at the same lines, on another way".into(),
            Kind::SameSink => format!("Ends at the same line, {}", self.places.0[at].name),
            Kind::SameSource => format!("Starts at the same line, {}", self.places.0[at].name),
            Kind::SharedStep => format!("Also passes {}{more}", self.places.0[at].name),
            Kind::SharedMethod => format!("Also goes through {}{more}", self.methods.0[at].name),
        }
    }
}

/// Which of the switches of the list hide a flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hidden {
    /// Parts of longer flows are not listed.
    pub part: bool,
    /// Flows with a check are hidden.
    pub checked: bool,
    /// Flows that a decision sets aside are hidden.
    pub aside: bool,
}

/// What hides `flow`. `aside` is whether it is left out because it is set aside, see
/// [`crate::flows::decide::Work::hides`].
pub fn hidden_by(flow: &Flow, parts_listed: bool, checked_hidden: bool, aside: bool) -> Hidden {
    Hidden { part: flow.sub_flow_of.is_some() && !parts_listed, checked: checked_hidden && flow.has_check(), aside }
}

/// What is said when a flow that a switch hid is gone to.
pub fn revealed(by: Hidden) -> Option<String> {
    let kinds = [
        (by.part, "parts of longer flows"),
        (by.checked, "flows with a check"),
        (by.aside, "flows that are set aside"),
    ];
    let kinds: Vec<&str> = kinds.into_iter().filter(|(hidden, _)| *hidden).map(|(_, what)| what).collect();
    let (last, others) = kinds.split_last()?;
    let listed = if others.is_empty() { last.to_string() } else { format!("{} and {last}", others.join(", ")) };
    let (first, rest) = listed.split_at(1);
    Some(format!("The flow was hidden. {}{rest} are listed now.", first.to_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(file: &str, line: i64, method: &str) -> FlowStep {
        FlowStep { file: file.into(), line, method: method.into(), code: "x".into(), ..Default::default() }
    }

    fn flow(id: i64, lines: &[i64]) -> Flow {
        Flow { id, steps: lines.iter().map(|l| step("src/a.go", *l, "")).collect(), ..Default::default() }
    }

    fn related(set: &FlowSet, flow: usize) -> Vec<(usize, Kind)> {
        Index::new(set).of(set, flow).list.iter().map(|r| (r.flow, r.kind)).collect()
    }

    #[test]
    fn each_related_flow_is_listed_once_for_its_closest_reason() {
        let mut part = flow(11, &[1, 5]);
        part.sub_flow_of = Some(10);
        let mut by_method = flow(17, &[90, 91]);
        by_method.steps[0].method = "handler".into();
        let mut this = flow(10, &[1, 5, 6, 9]);
        this.steps[1].method = "handler".into();
        let flows = vec![
            this,
            part,
            flow(12, &[1, 7, 9]),
            flow(13, &[2, 5, 9]),
            flow(14, &[1, 5, 30]),
            flow(15, &[40, 5, 6, 41]),
            flow(16, &[50, 6, 51]),
            by_method,
            flow(18, &[70, 71]),
        ];
        let set = FlowSet { flows, ..Default::default() };
        use Kind::*;
        let expected =
            [(1, Part), (2, SameEnds), (3, SameSink), (4, SameSource), (5, SharedStep), (6, SharedStep), (7, SharedMethod)];
        assert_eq!(related(&set, 0), expected);
        assert_eq!(related(&set, 1)[0], (0, Longer));
        assert_eq!(related(&set, 8), []);
        let found = Index::new(&set).of(&set, 0);
        let reasons: Vec<&str> = found.list.iter().map(|r| r.reason.as_str()).collect();
        assert_eq!(reasons[2], "Ends at the same line, a.go:9");
        assert_eq!(reasons[4], "Also passes a.go:6 and 1 more");
        assert_eq!(reasons[6], "Also goes through handler");
    }

    #[test]
    fn steps_without_a_place_are_not_the_same_place_and_names_are_shown_as_text() {
        let nowhere = || Flow { steps: vec![FlowStep::default(), FlowStep::default()], ..Default::default() };
        let set = FlowSet { flows: vec![nowhere(), Flow { id: 1, ..nowhere() }, Flow { id: 2, ..Default::default() }], ..Default::default() };
        assert!((0..3).all(|i| related(&set, i).is_empty()));
        let odd = |id| Flow { id, steps: vec![step("a\u{202e}b.go", 3, "")], ..Default::default() };
        let set = FlowSet { flows: vec![odd(1), odd(2)], ..Default::default() };
        let found = Index::new(&set).of(&set, 0);
        assert_eq!(found.list[0].kind, Kind::SameEnds);
        assert!(!place_name(&set.flows[0].steps[0]).contains('\u{202e}'));
    }

    #[test]
    fn a_list_that_is_cut_has_some_of_each_kind_and_says_how_many_are_left_out() {
        let mut flows = vec![flow(0, &[1, 5, 9])];
        flows.extend((1..=30).map(|i| flow(i, &[100 + i, 9])));
        flows.extend((31..=60).map(|i| flow(i, &[1, 200 + i])));
        flows.push(flow(61, &[300, 5, 301]));
        let set = FlowSet { flows, ..Default::default() };
        let found = Index::new(&set).of(&set, 0);
        assert_eq!((found.list.len(), found.left_out), (MOST, 61 - MOST));
        let count = |kind| found.list.iter().filter(|r| r.kind == kind).count();
        assert_eq!((count(Kind::SameSink), count(Kind::SameSource), count(Kind::SharedStep)), (7, 4, 1));
        assert!(found.list.is_sorted_by_key(|r| r.kind));
    }

    #[test]
    fn thousands_of_flows_are_looked_through_quickly() {
        let flows = (0..5_000).map(|i| flow(i, &(0..20).map(|s| if s % 5 == 0 { s } else { i * 7 % 3_000 + s }).collect::<Vec<_>>()));
        let set = FlowSet { flows: flows.collect(), ..Default::default() };
        let started = std::time::Instant::now();
        let index = Index::new(&set);
        let made = started.elapsed();
        assert_eq!(index.of(&set, 2_500).list.len(), MOST);
        let all = started.elapsed();
        eprintln!("the index took {made:?}, all {all:?}");
        // A slow machine and a build without optimisation are allowed for.
        assert!(all < std::time::Duration::from_secs(3), "{all:?}");
    }

    #[test]
    fn what_hid_a_flow_is_told_with_every_switch() {
        let mut part = flow(1, &[1, 2]);
        part.sub_flow_of = Some(2);
        assert_eq!(revealed(hidden_by(&part, true, true, false)), None);
        let all = revealed(Hidden { part: true, checked: true, aside: true }).unwrap();
        let expected = "The flow was hidden. Parts of longer flows, flows with a check and flows that are set aside are listed now.";
        assert_eq!(all, expected);
        assert!(revealed(hidden_by(&part, true, false, true)).unwrap().ends_with("Flows that are set aside are listed now."));
    }
}
