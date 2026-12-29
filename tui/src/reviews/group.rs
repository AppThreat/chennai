//! Few remarks instead of many: one for a line, one for a problem that is in several places, and no
//! more than were asked for.

use super::{By, LeftOut, Remark};

/// Put remarks that belong together into one, the most severe first, and keep at most `most`.
pub fn group(remarks: Vec<Remark>, most: Option<usize>, left_out: &mut Vec<LeftOut>) -> Vec<Remark> {
    let mut remarks = remarks;
    // What a rule found is written first, because a model cannot take its place.
    remarks.sort_by(|a, b| {
        let rank = |r: &Remark| (r.by != By::Rules, r.severity.clone());
        rank(a).cmp(&rank(b)).then_with(|| a.place.file.cmp(&b.place.file)).then(a.place.line.cmp(&b.place.line))
    });
    let mut kept: Vec<Remark> = Vec::new();
    for remark in remarks {
        if let Some(same) = kept.iter_mut().find(|k| k.is_like(&remark)) {
            for place in std::iter::once(remark.place).chain(remark.also) {
                if !same.place.overlaps(&place) && !same.also.contains(&place) {
                    same.also.push(place);
                }
            }
            same.severity = same.severity.clone().min(remark.severity);
            continue;
        }
        let Some(there) = kept.iter_mut().find(|k| k.place.file == remark.place.file && k.place.side == remark.place.side && k.place.end_line == remark.place.end_line)
        else {
            kept.push(remark);
            continue;
        };
        if there.by == By::Rules {
            left_out.push(LeftOut::of(remark, "a rule already has a comment on this line"));
        } else {
            there.words = format!("{} {}", there.words, remark.words);
            there.severity = there.severity.clone().min(remark.severity);
            // A change of the line for one of the two does not answer the other.
            there.suggestion = None;
            there.also.extend(remark.also);
        }
    }
    kept.sort_by(|a, b| a.severity.cmp(&b.severity));
    if let Some(most) = most
        && kept.len() > most
    {
        let why = format!("only the {most} most severe are kept (--max-comments)");
        left_out.extend(kept.split_off(most).into_iter().map(|r| LeftOut::of(r, &why)));
    }
    kept.sort_by(|a, b| a.place.file.cmp(&b.place.file).then(a.place.line.cmp(&b.place.line)));
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::finding::Severity;
    use crate::reviews::tests::remark;

    fn said(file: &str, line: u32, words: &str, severity: Severity) -> Remark {
        Remark { words: words.into(), topic: words.into(), severity, ..remark(file, line, &format!("code {file} {line}")) }
    }

    #[test]
    fn the_same_problem_is_said_once_with_its_other_places() {
        let mut left_out = Vec::new();
        let all = vec![said("a.py", 1, "Same.", Severity::Low), said("b.py", 2, "Same.", Severity::High), said("a.py", 1, "Same.", Severity::Low)];
        let kept = group(all, None, &mut left_out);
        assert_eq!(kept.len(), 1);
        assert_eq!((kept[0].place.words(), kept[0].severity.clone()), ("b.py:2".into(), Severity::High));
        assert_eq!(kept[0].also.iter().map(|p| p.words()).collect::<Vec<_>>(), ["a.py:1"]);
        assert!(left_out.is_empty());
    }

    #[test]
    fn a_line_has_one_comment_and_a_rule_keeps_its_own() {
        let mut left_out = Vec::new();
        let two = vec![said("a.py", 1, "One.", Severity::Low), said("a.py", 1, "Two.", Severity::Medium)];
        let kept = group(two, None, &mut left_out);
        assert_eq!((kept.len(), kept[0].words.as_str(), left_out.len()), (1, "Two. One.", 0));
        let rule = Remark { by: By::Rules, ..said("a.py", 1, "Rule.", Severity::Low) };
        let kept = group(vec![said("a.py", 1, "All is well.", Severity::Critical), rule], None, &mut left_out);
        assert_eq!((kept[0].words.as_str(), left_out.len()), ("Rule.", 1));
    }

    #[test]
    fn the_least_severe_go_first_when_there_are_too_many() {
        let mut left_out = Vec::new();
        let all = [(1, Severity::Low), (2, Severity::High), (3, Severity::Medium)];
        let all = all.map(|(line, s)| said("a.py", line, &format!("Remark {line}."), s)).to_vec();
        let kept = group(all, Some(2), &mut left_out);
        assert_eq!(kept.iter().map(|r| r.place.line).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(left_out[0].place.line, 1);
    }
}
