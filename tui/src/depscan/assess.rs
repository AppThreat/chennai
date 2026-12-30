//! What the results of dep-scan say, in three parts that both interfaces show.
//!
//! A part that was not looked at says so with the reason and what to do about it, because an empty list
//! would read as "there is none". All text comes from the project or from dep-scan and is made safe
//! here.

use super::kept::Kept;
use super::{Check, line};
use crate::agent::finding::{Location, Severity};
use crate::agent::markdown::clip;
use crate::bom::rows::{Package, Vulnerable};
use serde_json::Value;

/// The most rows of a part. Its notes say when there are more.
const MOST: usize = 5000;
const LONG: usize = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartKind {
    Vulnerabilities,
    MemorySafety,
    PostQuantum,
}

impl PartKind {
    pub const ALL: [PartKind; 3] = [PartKind::Vulnerabilities, PartKind::MemorySafety, PartKind::PostQuantum];

    pub fn title(self) -> &'static str {
        match self {
            PartKind::Vulnerabilities => "Vulnerabilities",
            PartKind::MemorySafety => "Memory safety",
            PartKind::PostQuantum => "Post-quantum transition",
        }
    }

    /// The word for it after `:depscan`.
    pub fn command(self) -> &'static str {
        match self {
            PartKind::Vulnerabilities => "vulnerabilities",
            PartKind::MemorySafety => "memory",
            PartKind::PostQuantum => "pqc",
        }
    }

    /// The analyzer of dep-scan whose record says whether it was looked at, and the check to ask for.
    fn analyzer(self) -> (&'static str, Check) {
        match self {
            PartKind::Vulnerabilities => ("vdb", Check::Vulnerabilities),
            PartKind::MemorySafety => ("memory-safety", Check::MemorySafety),
            PartKind::PostQuantum => ("crypto", Check::Crypto),
        }
    }
}

/// Whether a part was looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Assessed,
    NotAssessed {
        why: String,
        /// What to do to have it looked at, when that is known.
        remedy: String,
    },
}

/// Something that was found, or a step to take.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Row {
    /// The identifier of the advisory or the rule. A step of the transition has none.
    pub rule: String,
    pub title: String,
    pub severity: Option<Severity>,
    /// Until when a step of the transition is to be done.
    pub deadline: Option<String>,
    /// The purl of the package that it is about.
    pub purl: String,
    /// The package, or the algorithms of a step.
    pub subject: String,
    pub places: Vec<Location>,
    pub advice: String,
    /// Whether the code can come to it, in the words of dep-scan. Empty where that is not asked.
    pub reach: String,
    /// What else is known, each with its name.
    pub facts: Vec<(&'static str, String)>,
}

impl Row {
    /// The severity, or the deadline of a step.
    pub fn label(&self) -> String {
        match (&self.severity, &self.deadline) {
            (Some(severity), _) => format!("{severity:?}"),
            (None, Some(deadline)) => format!("by {deadline}"),
            (None, None) => String::new(),
        }
    }

    pub fn place(&self) -> Option<&Location> {
        self.places.first()
    }

    /// The first place as text, with its line.
    pub fn place_text(&self) -> String {
        self.place().map(at).unwrap_or_default()
    }

    /// The package with its version, or else the place.
    pub fn whereabouts(&self) -> String {
        match self.place() {
            Some(_) => self.place_text(),
            None => self.subject.clone(),
        }
    }
}

/// A place as text.
pub fn at(place: &Location) -> String {
    place.line.map_or_else(|| line(&place.file), |l| format!("{}:{l}", line(&place.file)))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    pub kind: PartKind,
    pub state: State,
    pub rows: Vec<Row>,
    /// What limits the result, in sentences.
    pub notes: Vec<String>,
    /// Whether some of what it is about was not checked, as the notes say.
    pub in_part: bool,
    /// Whether it is about an SBOM that chennai cannot show to have made.
    pub own_sbom: bool,
}

/// What it means that a scan read an SBOM that came with the project.
pub const OWN_SBOM: &str = "The packages are from an SBOM that came with the project, or that chennai has no record of \
    making. What it leaves out was not checked.";

impl Part {
    /// How much there is, in a few words.
    pub fn count(&self) -> String {
        let part = if self.in_part { ", checked in part" } else { "" };
        match (&self.state, self.rows.len()) {
            (State::NotAssessed { .. }, _) => "not assessed".into(),
            (State::Assessed, 0) if self.own_sbom => format!("none in the project's own SBOM{part}"),
            (State::Assessed, 0) => format!("none found{part}"),
            (State::Assessed, n) => format!("{n}{part}"),
        }
    }

    /// What an empty list of the part means.
    pub fn nothing(&self) -> String {
        let what = match self.kind {
            PartKind::Vulnerabilities => {
                "The database knows no vulnerability of the packages in the SBOM. That does not show that they have none."
            }
            PartKind::MemorySafety => {
                "The rules matched nothing in the native code that was read. That does not show that the code is safe."
            }
            PartKind::PostQuantum => {
                "There is no step to take for the cryptography that the SBOM lists. An SBOM made without cryptography \
                 lists none, whatever the code does."
            }
        };
        let mut said = vec![what.to_string()];
        if self.own_sbom {
            said.push(OWN_SBOM.into());
        }
        if self.in_part {
            said.push("Not all of it was checked.".into());
        }
        said.join(" ")
    }
}

/// All that a run found.
#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    /// When the run ended, in seconds since 1970.
    pub ended: u64,
    pub version: String,
    /// When the vulnerability database was made, as a day.
    pub database: Option<String>,
    /// Whether the SBOM is another one by now.
    pub sbom_changed: bool,
    /// Whether the SBOM is one that chennai cannot show to have made.
    pub own_sbom: bool,
    pub remarks: Vec<String>,
    /// In the order of [`PartKind::ALL`].
    pub parts: Vec<Part>,
}

impl Assessment {
    pub fn part(&self, kind: PartKind) -> Option<&Part> {
        self.parts.iter().find(|p| p.kind == kind)
    }

    /// Where the results are from, in a sentence.
    pub fn origin(&self) -> String {
        let database = self.database.as_ref().map(|day| format!(", with the database of {day}")).unwrap_or_default();
        format!("From {}, by dep-scan {}{database}.", crate::projects::when(self.ended), self.version)
    }

    /// What to say when the results may not be about the project as it is.
    pub fn outdated(&self) -> Option<&'static str> {
        self.sbom_changed.then_some("The SBOM has changed since. Scan again to have results about it.")
    }

    /// What to say beside the counts when the project chose what was checked.
    pub fn about_sbom(&self) -> Option<&'static str> {
        self.own_sbom.then_some(OWN_SBOM)
    }

    /// The count of each part in one line, with whose SBOM they are from.
    pub fn counts(&self) -> String {
        let counts: Vec<String> = self.parts.iter().map(|p| format!("{} {}", p.kind.title().to_lowercase(), p.count())).collect();
        let from = if self.own_sbom { " (packages from the project's own SBOM)" } else { "" };
        format!("{}{from}", counts.join("; "))
    }

    /// Whether it looked for vulnerabilities.
    pub fn knows_packages(&self) -> bool {
        self.part(PartKind::Vulnerabilities).is_some_and(|p| p.state == State::Assessed)
    }

    /// How many vulnerabilities are known of the package with this purl.
    pub fn known_of(&self, purl: &str) -> usize {
        let rows = self.part(PartKind::Vulnerabilities).map_or(&[][..], |p| &p.rows);
        let purl = without_qualifiers(purl);
        rows.iter().filter(|r| !purl.is_empty() && without_qualifiers(&r.purl) == purl).count()
    }

    /// What it means that nothing is known of a package. `found` is what there is of dep-scan.
    pub fn none_known(found: Option<&Assessment>, versioned: bool) -> String {
        let looked = found.filter(|f| f.knows_packages());
        let dep_scan = match looked {
            None => "dep-scan has not looked at it.",
            Some(f) if f.sbom_changed => "the results of dep-scan are about another SBOM.",
            Some(_) if !versioned => "dep-scan checks no package without a version.",
            Some(_) => "dep-scan found none for it. That does not show that it has none.",
        };
        let whose = looked.and_then(|f| f.about_sbom()).map(|s| format!(" {s}")).unwrap_or_default();
        format!("The BOM lists none for it, and {dep_scan}{whose}")
    }

    /// Give each package the vulnerabilities that were found for it, besides those of the SBOM.
    pub fn add_to(&self, packages: &mut [Package]) {
        let Some(part) = self.part(PartKind::Vulnerabilities) else { return };
        let mut of: std::collections::HashMap<&str, Vec<&Row>> = std::collections::HashMap::new();
        for row in &part.rows {
            of.entry(without_qualifiers(&row.purl)).or_default().push(row);
        }
        for package in packages.iter_mut().filter(|p| !p.purl.is_empty()) {
            for row in of.get(without_qualifiers(&package.purl)).into_iter().flatten() {
                if package.vulnerabilities.iter().any(|v| v.id == row.rule) {
                    continue;
                }
                package.vulnerabilities.push(Vulnerable {
                    id: row.rule.clone(),
                    severity: row.label().to_lowercase(),
                    description: match row.reach.as_str() {
                        "" => String::new(),
                        reach => format!("Reach: {reach}"),
                    },
                    recommendation: row.advice.clone(),
                });
            }
        }
    }
}

fn without_qualifiers(purl: &str) -> &str {
    purl.split(['?', '#']).next().unwrap_or_default()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

/// The text at `key`, safe to show and not too long.
fn safe(value: &Value, key: &str) -> String {
    clip(&line(text(value, key)), LONG)
}

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value[key].as_array().into_iter().flatten()
}

fn severity(word: &str) -> Option<Severity> {
    Some(match word.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" => Severity::Low,
        "info" | "informational" | "none" => Severity::Info,
        _ => return None,
    })
}

/// `pkg:npm/%40acme/utils@1.0?x=y` as `@acme/utils 1.0`.
fn package_name(purl: &str) -> String {
    let bare = without_qualifiers(purl).replace("%40", "@");
    let bare = bare.strip_prefix("pkg:").unwrap_or(&bare);
    let name = bare.split_once('/').map_or(bare, |(_, name)| name);
    match name.rsplit_once('@') {
        Some((name, version)) if !name.is_empty() => line(&format!("{name} {version}")),
        _ => line(name),
    }
}

fn places(value: &Value) -> Vec<Location> {
    list(value, "locations")
        .filter(|l| !text(l, "file").is_empty())
        .map(|l| Location {
            file: text(l, "file").to_string(),
            line: l["line"].as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n > 0),
            tag: None,
        })
        .collect()
}

/// A value of dep-scan such as `not_assessed` in words.
fn words(value: &str) -> String {
    line(&value.replace('_', " "))
}

/// Add a fact unless there is nothing to say.
fn fact(facts: &mut Vec<(&'static str, String)>, name: &'static str, value: String) {
    if !value.is_empty() {
        facts.push((name, value));
    }
}

fn row_of(finding: &Value) -> Row {
    let purl = list(finding, "components").next().and_then(Value::as_str).unwrap_or_default();
    let property = |name: &str| {
        list(finding, "properties").find(|p| text(p, "name") == name).map(|p| safe(p, "value")).unwrap_or_default()
    };
    // The title of a rule about memory goes on with details after a dash.
    let title = safe(finding, "title");
    let (title, more) = match title.split_once(" - ") {
        Some((title, more)) => (title.to_string(), more.to_string()),
        None => (title, String::new()),
    };
    let axes = &finding["exploitability"]["axes"];
    let fixed: Vec<String> = list(&finding["fix"], "fixed_versions").filter_map(Value::as_str).map(line).collect();
    let cwes: Vec<String> = list(finding, "cwes").filter_map(Value::as_u64).map(|n| format!("CWE-{n}")).collect();
    let function = list(finding, "locations").next().map(|l| safe(l, "function")).unwrap_or_default();
    let link = list(finding, "references").next().map(|r| safe(r, "url")).unwrap_or_default();
    let mut facts = Vec::new();
    fact(&mut facts, "Details", more);
    fact(&mut facts, "In", function);
    fact(&mut facts, "Fixed in", fixed.join(", "));
    fact(&mut facts, "Weakness", cwes.join(", "));
    fact(&mut facts, "Confidence", words(text(finding, "confidence")));
    fact(&mut facts, "Presence", words(text(axes, "presence")));
    fact(&mut facts, "Exposure", words(text(axes, "exposure")));
    fact(&mut facts, "Exploitability", words(text(&finding["exploitability"], "grade")));
    fact(&mut facts, "Advisory", link);
    let mut advice = safe(&finding["fix"], "recommendation");
    if advice.is_empty() {
        advice = property("crypto:mitigation");
    }
    Row {
        rule: safe(finding, "rule"),
        title,
        severity: severity(text(finding, "severity")),
        deadline: None,
        purl: line(purl),
        subject: package_name(purl),
        places: places(finding),
        advice,
        reach: words(text(axes, "reach")),
        facts,
    }
}

/// A step of the plan for the transition.
fn step(value: &Value) -> Row {
    let mut names: Vec<String> = Vec::new();
    let mut found: Vec<Location> = Vec::new();
    for asset in list(value, "assets") {
        let name = safe(asset, "name");
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
        for place in places(asset) {
            if !found.contains(&place) {
                found.push(place);
            }
        }
    }
    let mut facts = Vec::new();
    fact(&mut facts, "Effort", safe(value, "effort"));
    fact(&mut facts, "Caveat", safe(value, "caveat"));
    fact(&mut facts, "Source", safe(value, "source"));
    let deadline = match &value["deadline"] {
        Value::Number(year) => Some(year.to_string()),
        other => other.as_str().map(line).filter(|d| !d.is_empty()),
    };
    Row {
        title: safe(value, "title"),
        deadline,
        subject: names.join(", "),
        places: found,
        advice: safe(value, "detail"),
        facts,
        ..Row::default()
    }
}

/// Whether the analyzer of a part did its work, as the record of the run says.
fn state(kept: &Kept, manifest: &Value, kind: PartKind) -> State {
    let (analyzer, check) = kind.analyzer();
    if let Some(why) = kept.note.left_out.get(check.name()) {
        return State::NotAssessed { why: line(why), remedy: check.remedy().into() };
    }
    let entries: Vec<&Value> = list(manifest, "analyzers").filter(|a| text(a, "name") == analyzer).collect();
    if entries.iter().any(|a| text(a, "status") == "completed") {
        return State::Assessed;
    }
    let Some(entry) = entries.first() else {
        let why = "The record of the run does not say that dep-scan looked at it.".to_string();
        return State::NotAssessed { why, remedy: "Scan again.".into() };
    };
    let why = match (text(entry, "status"), safe(entry, "reason")) {
        (status, reason) if reason.is_empty() => format!("dep-scan says: {}.", words(status)),
        ("not-applicable", reason) => format!("There is nothing of the kind to look at: {reason}."),
        ("failed", reason) => format!("dep-scan failed at it: {reason}."),
        (_, reason) => format!("dep-scan did not look at it: {reason}."),
    };
    State::NotAssessed { why, remedy: String::new() }
}

/// What the analyzers of a part leave open although they did their work. Returns whether one of them
/// did not.
fn caveats(manifest: &Value, analyzer: &str, notes: &mut Vec<String>) -> bool {
    let before = notes.len();
    let mut in_part = false;
    for entry in list(manifest, "analyzers").filter(|a| text(a, "name") == analyzer) {
        if text(entry, "status") != "completed" {
            in_part = true;
            let why = match safe(entry, "reason") {
                why if why.is_empty() => words(text(entry, "status")),
                why => why,
            };
            notes.insert(before, format!("Part of it was not looked at: {why}."));
        }
        notes.extend(list(entry, "caveats").map(|c| safe(c, "detail")).filter(|d| !d.is_empty()));
    }
    in_part
}

fn vulnerabilities(findings: &Value, manifest: &Value, notes: &mut Vec<String>) -> (Vec<Row>, bool) {
    let mut in_part = caveats(manifest, "vdb", notes);
    let coverage = &manifest["database"]["coverage"];
    let bare = list(coverage, "versionlessComponents").filter_map(Value::as_str).map(package_name).collect::<Vec<_>>();
    if !bare.is_empty() {
        in_part = true;
        let named = bare.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
        notes.push(format!("{} package(s) have no version in the SBOM and were not checked: {named}.", bare.len()));
    }
    let uncovered: Vec<String> = list(coverage, "uncoveredTypes").filter_map(Value::as_str).map(line).collect();
    if !uncovered.is_empty() {
        in_part = true;
        notes.push(format!("The database has nothing about packages of these types: {}.", uncovered.join(", ")));
    }
    let rows: Vec<Row> = list(findings, "findings").filter(|f| text(f, "category") == "vulnerability").map(row_of).collect();
    let engines = || list(manifest, "analyzers").filter(|a| text(a, "capability").starts_with("reachability"));
    if !rows.is_empty() && rows.iter().all(|r| r.reach == "not assessed") {
        let why = engines().map(|a| safe(a, "reason")).find(|r| !r.is_empty());
        let why = why.unwrap_or_else(|| "no analyzer looked for uses in the code".into());
        notes.push(format!("Whether the code reaches them was not assessed: {why}."));
    }
    (rows, in_part)
}

/// The findings about cryptography that is weak today. It is no step of the transition, and is not to be
/// lost either.
fn weak_today(findings: &Value) -> Vec<Row> {
    let misused = list(findings, "findings").filter(|f| {
        text(f, "category") == "crypto"
            && !list(f, "properties").any(|p| text(p, "name") == "crypto.kind" && text(p, "value") == "migration")
    });
    misused
        .map(|f| {
            let mut row = row_of(f);
            let algorithm = list(f, "properties").find(|p| text(p, "name") == "crypto:algorithm");
            row.subject = algorithm.map(|p| safe(p, "value")).unwrap_or_default();
            row.title = format!("Weak today: {}", row.title);
            row
        })
        .collect()
}

/// The steps of the plan, or why there are none.
fn planned(kept: &Kept, notes: &mut Vec<String>) -> Result<(Vec<Row>, bool), String> {
    let plan = kept.plan.as_deref().and_then(|p| serde_json::from_str::<Value>(p).ok());
    let plan = plan.ok_or("dep-scan made no plan for it.")?;
    let open: Vec<String> = list(&plan, "notAssessed")
        .filter_map(|n| n.as_str().map(line).or_else(|| Some(safe(n, "reason")).filter(|r| !r.is_empty())))
        .collect();
    if text(&plan, "outcome") == "not-assessed" {
        return Err(match open.is_empty() {
            true => "dep-scan could not say what is to be done.".into(),
            false => open.join(" "),
        });
    }
    let in_part = !open.is_empty();
    notes.extend(open.into_iter().map(|o| format!("Not assessed: {o}")));
    Ok((list(&plan, "steps").map(step).collect(), in_part))
}

fn post_quantum(kept: &Kept, findings: &Value, manifest: &Value, notes: &mut Vec<String>) -> Result<(Vec<Row>, bool), String> {
    let weak = weak_today(findings);
    let (mut steps, mut in_part) = match planned(kept, notes) {
        Err(why) if weak.is_empty() => return Err(why),
        Err(why) => {
            notes.push(format!("The transition was not planned: {why}"));
            (Vec::new(), true)
        }
        Ok(planned) => planned,
    };
    in_part |= caveats(manifest, "crypto", notes);
    let audits: Vec<&Value> = list(manifest, "analyzers").filter(|a| text(a, "name") == "cdx-audit").collect();
    if !audits.iter().any(|a| text(a, "status") == "completed") {
        in_part = true;
        let why = audits.iter().map(|a| safe(a, "reason")).find(|r| !r.is_empty());
        let why = why.unwrap_or_else(|| "cdx-audit did not run".into());
        notes.push(format!("Cryptography that is weak today was not looked for: {why}."));
    }
    if !weak.is_empty() {
        notes.push(format!("{} of these are about cryptography that is weak today, besides the transition.", weak.len()));
    }
    steps.extend(weak);
    Ok((steps, in_part))
}

/// What the kept results say. `boms` is the digest of the SBOMs as they are now.
pub fn assess(kept: &Kept, boms: &str) -> Assessment {
    let parsed = |text: &str| serde_json::from_str::<Value>(text).unwrap_or_default();
    let (findings, manifest) = (parsed(&kept.findings), parsed(&kept.manifest));
    let part = |kind: PartKind| {
        let mut state = state(kept, &manifest, kind);
        let (mut rows, mut notes, mut in_part) = (Vec::new(), Vec::new(), false);
        let category = match kind {
            PartKind::Vulnerabilities => "vulnerability",
            PartKind::MemorySafety => "memory-safety",
            PartKind::PostQuantum => "crypto",
        };
        // What an analyzer found before it failed is not lost with it.
        let asked = !kept.note.left_out.contains_key(kind.analyzer().1.name());
        if asked
            && let State::NotAssessed { why, .. } = &state
            && list(&findings, "findings").any(|f| text(f, "category") == category)
        {
            notes.push(why.clone());
            in_part = true;
            state = State::Assessed;
        }
        if state == State::Assessed {
            let (found, open) = match kind {
                PartKind::Vulnerabilities => vulnerabilities(&findings, &manifest, &mut notes),
                PartKind::MemorySafety => {
                    let open = caveats(&manifest, "memory-safety", &mut notes);
                    (list(&findings, "findings").filter(|f| text(f, "category") == category).map(row_of).collect(), open)
                }
                PartKind::PostQuantum => post_quantum(kept, &findings, &manifest, &mut notes).unwrap_or_else(|why| {
                    state = State::NotAssessed { why, remedy: String::new() };
                    (Vec::new(), false)
                }),
            };
            rows = found;
            in_part |= open;
            // Two SBOMs can list the same package.
            let mut seen = std::collections::HashSet::new();
            rows.retain(|r| r.rule.is_empty() || seen.insert((r.rule.clone(), r.purl.clone(), r.title.clone(), r.place_text())));
            if kind != PartKind::PostQuantum {
                rows.sort_by(|a, b| {
                    let key = |r: &Row| (r.severity.clone().unwrap_or(Severity::Info), r.subject.clone(), r.place_text(), r.rule.clone());
                    key(a).cmp(&key(b))
                });
            }
        }
        if rows.len() > MOST {
            notes.push(format!("Only the first {MOST} of {} are listed.", rows.len()));
            rows.truncate(MOST);
        }
        // The memory safety is about the code itself.
        let own_sbom = !kept.note.made && kind != PartKind::MemorySafety;
        Part { kind, state, rows, notes, in_part, own_sbom }
    };
    let database = &manifest["database"];
    let made = [&database["vulnerabilityDatabase"]["createdUtc"], &database["coverage"]["buildDate"]];
    Assessment {
        ended: chrono::DateTime::parse_from_rfc3339(&kept.note.ended).map_or(0, |t| t.timestamp().max(0) as u64),
        version: line(&kept.note.version),
        database: made.into_iter().find_map(Value::as_str).map(|t| line(t).chars().take(10).collect()),
        sbom_changed: kept.note.boms != boms,
        own_sbom: !kept.note.made,
        remarks: kept.note.remarks.iter().map(|r| line(r)).collect(),
        parts: PartKind::ALL.into_iter().map(part).collect(),
    }
}
