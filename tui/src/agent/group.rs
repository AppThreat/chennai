//! Grouping findings with one root cause. Code does it, from what the analyzers and the review
//! recorded, so the groups of the same findings are always the same.
//!
//! Two findings of one CWE family belong together when their paths start in the same method, when
//! they name the same source line, or when their reviews cite the same place as the missing check.

use super::cwe::cwe_family;
use super::finding::{Finding, FindingSet};
use super::record::{Group, Verdict};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// What can make two findings one: the kind of cause, the CWE family and the place, with the
/// words that name it.
type Cause = (u8, String, String);

fn causes(f: &Finding) -> Vec<(Cause, String)> {
    let Some(family) = f.cwe.as_deref().map(cwe_family) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut add = |kind: u8, place: String, words: String| {
        out.push(((kind, family.clone(), place), words));
    };
    // The place of a missing check, as the review that upheld the finding cites it. Citations of
    // the finding's own ends say nothing about a shared cause.
    if let Some(review) = f.review.as_ref().filter(|r| r.verdict == Verdict::Upheld) {
        for c in &review.citations {
            let Some(line) = c.line else { continue };
            let own = [&f.source, &f.sink]
                .iter()
                .any(|l| l.file == c.file && l.line == c.line);
            if !own {
                let place = format!("{}:{line}", c.file);
                add(0, place.clone(), format!("the same missing check at {place}"));
            }
        }
    }
    if let Some(step) = f.proof.witness.as_ref().and_then(|w| w.steps.first()) {
        // Top-level code is not one method in any useful sense.
        let top_level = ["<module>", "<global>", ":program"].iter().any(|m| step.method.ends_with(m));
        if !step.method.is_empty() && !top_level {
            add(
                1,
                format!("{}\0{}", step.file, step.method),
                format!("input read in `{}` of {}", step.method, step.file),
            );
        }
    }
    if let Some(line) = f.source.line {
        let place = format!("{}:{line}", f.source.file);
        add(2, place.clone(), format!("input read at {place}"));
    }
    out
}

fn root(parent: &mut [usize], mut i: usize) -> usize {
    while parent[i] != i {
        parent[i] = parent[parent[i]];
        i = parent[i];
    }
    i
}

/// Group the asserted findings, set `group` on each member, and return the groups with the one
/// holding the most severe finding first. Findings that are not asserted are in none.
pub fn group(findings: &mut FindingSet) -> Vec<Group> {
    findings.rank();
    for f in &mut findings.findings {
        f.group = None;
    }
    let all = &findings.findings;
    let mut parent: Vec<usize> = (0..all.len()).collect();
    let mut seen: BTreeMap<Cause, (usize, String)> = BTreeMap::new();
    let mut joins: BTreeMap<Cause, String> = BTreeMap::new();
    for (i, f) in all.iter().enumerate().filter(|(_, f)| f.asserted) {
        for (cause, words) in causes(f) {
            match seen.get(&cause) {
                Some(&(first, _)) => {
                    let (a, b) = (root(&mut parent, first), root(&mut parent, i));
                    parent[a.max(b)] = a.min(b);
                    joins.insert(cause, words);
                }
                None => {
                    seen.insert(cause, (i, words));
                }
            }
        }
    }

    // `all` is ranked, so members come out with the most severe first and so do the groups.
    let mut members: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in (0..all.len()).filter(|i| all[*i].asserted) {
        let r = root(&mut parent, i);
        members.entry(r).or_default().push(i);
    }
    let mut groups = Vec::new();
    let mut assigned: Vec<(usize, String)> = Vec::new();
    for (top, indices) in members.into_iter().filter(|(_, m)| m.len() > 1) {
        let mut prints: Vec<&str> = indices.iter().map(|&i| all[i].fingerprint.as_str()).collect();
        prints.sort_unstable();
        let digest = Sha256::digest(prints.join("\0").as_bytes());
        let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
        let id = format!("G-{hex}");

        let mut reasons: Vec<&str> = Vec::new();
        for (cause, words) in &joins {
            if root(&mut parent, seen[cause].0) == top && !reasons.contains(&words.as_str()) {
                reasons.push(words);
            }
        }
        let family = all[indices[0]].cwe.as_deref().map(cwe_family).unwrap_or_default();
        groups.push(Group {
            id: id.clone(),
            cause: format!("{} {family} findings share {}", indices.len(), reasons.join(" and ")),
            findings: indices.iter().map(|&i| all[i].id.clone()).collect(),
        });
        assigned.extend(indices.into_iter().map(|i| (i, id.clone())));
    }
    for (i, id) in assigned {
        findings.findings[i].group = Some(id);
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::finding::Location;
    use crate::agent::proof::ProofState;
    use crate::agent::record::{RefutationGround, Review};
    use crate::agent::review::tests::{ctx, finding_at, project, Reply};

    #[test]
    fn one_cause_with_three_sinks_is_one_group_and_two_cwes_on_one_line_are_two() {
        let dir = project();
        std::fs::write(dir.path().join("src/live.py"), "a\nb\nc\nd\ne\nf\n").unwrap();
        let (ctx, _) = ctx(Some(dir.path()), Box::new(|_| Reply::Say("")));
        let add = |lines, cwe| {
            finding_at(&ctx, "src/live.py", lines, cwe, ProofState::Proven, "cli-source")
        };
        let sql: Vec<String> = [(1, 4), (1, 5), (1, 6)].map(|l| add(l, "CWE-89")).into();
        let command = add((2, 3), "CWE-78");
        let path = add((2, 3), "CWE-22");

        let mut findings = ctx.findings.lock().unwrap();
        let groups = group(&mut findings);
        assert_eq!(groups.len(), 1, "{groups:?}");
        assert!(groups[0].cause.starts_with("3 sql-injection findings"), "{}", groups[0].cause);
        let mut members = groups[0].findings.clone();
        members.sort();
        let mut expected = sql.clone();
        expected.sort();
        assert_eq!(members, expected);
        for f in &findings.findings {
            assert_eq!(f.group.is_some(), sql.contains(&f.id), "{}", f.id);
            assert!(![&command, &path].contains(&&f.id) || f.group.is_none());
        }
        assert_eq!(findings.findings.len(), 5);
        // The same findings give the same groups.
        assert_eq!(group(&mut findings), groups);

        // A refuted finding leaves its group.
        let gone = sql[0].clone();
        let own = findings.findings.iter_mut().find(|f| f.id == gone).unwrap();
        own.apply_review(Review {
            verdict: Verdict::Refuted,
            ground: Some(RefutationGround::DeadCode),
            reason: "r".into(),
            citations: vec![],
            check: Some(crate::agent::record::GroundCheck::verified("shown")),
        });
        assert_eq!(group(&mut findings)[0].findings.len(), 2);
    }

    #[test]
    fn a_cited_missing_check_joins_findings() {
        let dir = project();
        let (ctx, _) = ctx(Some(dir.path()), Box::new(|_| Reply::Say("")));
        let ids = ["src/safe.py", "src/dead.py"]
            .map(|f| finding_at(&ctx, f, (2, 3), "CWE-862", ProofState::NotAssessed, "cli-source"));
        let mut findings = ctx.findings.lock().unwrap();
        assert!(group(&mut findings).is_empty());
        for f in &mut findings.findings {
            f.apply_review(Review {
                verdict: Verdict::Upheld,
                ground: None,
                reason: "r".into(),
                citations: vec![Location { file: "src/live.py".into(), line: Some(1), tag: None }],
                check: None,
            });
        }
        let groups = group(&mut findings);
        assert_eq!(groups[0].findings.len(), ids.len());
        assert!(groups[0].cause.contains("missing check at src/live.py:1"), "{}", groups[0].cause);
    }
}
