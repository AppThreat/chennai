//! Reviews of a pull request, a commit, a branch or all of the code, as few remarks as say it.
//!
//! [`run`] gets the change ([`source`]), lets the rules ([`rules`]) and a model ([`model`]) look at
//! it, and puts what belongs together into one remark ([`group`]). Each remark is on a line of the
//! diff, and on the exact columns where one piece of the line is meant. [`post`] writes the chosen
//! ones on GitHub as one review, so that a pull request gets one message and not one for each.
//! Nothing is posted unless a person or the command line asks for it.

pub mod github;
mod group;
mod model;
mod page;
pub mod patch;
mod rules;
mod show;
pub mod source;
pub mod target;
mod words;

pub use page::{Page, Row};
pub use show::{annotations, counted, printed};
pub use source::{Kind, Subject};
pub use target::Target;

use crate::agent::finding::Severity;
use crate::agent::{AgentCtx, seal};
use patch::{Place, Side};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

pub const SCHEMA: &str = "chennai.review.v1";
/// The file of a review in its reports folder.
pub const FILE: &str = "review.json";
/// The most remarks of a review when nothing else is asked for.
pub const MOST: usize = 10;

/// Who made a remark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum By {
    Rules,
    Model,
    /// The person who reads the review.
    You,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Remark {
    /// Names the code that it is about, so that the same remark is not posted twice.
    pub id: String,
    #[serde(flatten)]
    pub place: Place,
    /// The text of its lines.
    pub code: String,
    pub severity: Severity,
    pub words: String,
    /// What the lines can be replaced with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    /// Other places with the same problem.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<Place>,
    pub by: By,
    /// The id of the finding of the rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<String>,
    /// Whether a person wrote the words, which are then posted as they are.
    #[serde(default)]
    pub own_words: bool,
    /// Whether it is to be posted.
    pub chosen: bool,
    #[serde(default)]
    pub posted: bool,
    /// What it is about, to find others like it.
    #[serde(skip)]
    topic: String,
}

impl Remark {
    fn new(place: Place, code: String, severity: Severity, words: String, by: By) -> Remark {
        Remark {
            id: String::new(),
            place,
            code,
            severity,
            topic: words.clone(),
            words,
            suggestion: None,
            also: Vec::new(),
            by,
            finding: None,
            own_words: by == By::You,
            chosen: true,
            posted: false,
        }
    }

    fn is_like(&self, other: &Remark) -> bool {
        self.by == other.by && self.topic == other.topic
    }
}

/// A remark that is not made, and why.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeftOut {
    #[serde(flatten)]
    pub place: Place,
    pub words: String,
    pub why: String,
}

impl LeftOut {
    fn of(remark: Remark, why: &str) -> LeftOut {
        LeftOut { place: remark.place, words: remark.words, why: why.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Review {
    pub schema: String,
    pub subject: Subject,
    pub remarks: Vec<Remark>,
    #[serde(default)]
    pub left_out: Vec<LeftOut>,
    /// What was not looked at, in sentences.
    #[serde(default)]
    pub notes: Vec<String>,
    /// How many files the change has.
    pub files: usize,
    /// The diff, for a page that shows it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub patch: String,
}

pub struct Options<'a> {
    /// The project, or a folder in it.
    pub path: &'a Path,
    pub target: Target,
    /// The chennai that applies the rules. Without it they are not applied.
    pub program: Option<PathBuf>,
    /// The model that reads the change, if any.
    pub model: Option<AgentCtx>,
    pub most: usize,
}

/// Give each remark the id of its code: the file, the text and which of the same lines it is. The
/// words of the model are no part of it, since they differ each time, so chennai says nothing twice
/// about a line. Those of a person are, because they can add to what is there. One that is posted
/// keeps its id, because that is the one that its comment on GitHub has.
fn name(remarks: &mut [Remark], files: &[patch::File]) {
    let mut taken: Vec<String> = remarks.iter().filter(|r| r.posted).map(|r| r.id.clone()).collect();
    for remark in remarks.iter_mut().filter(|r| !r.posted) {
        let place = &remark.place;
        let side = if place.side == Side::Old { "old" } else { "new" };
        let code: Vec<&str> = remark.code.lines().map(str::trim).collect();
        let lines = files.iter().filter(|f| f.name == place.file).flat_map(|f| &f.hunks).flat_map(|h| &h.lines);
        let before = lines
            .filter(|l| l.number(place.side).is_some_and(|n| n < place.line) && Some(&l.text.trim()) == code.first())
            .count();
        let own = if remark.by == By::You { remark.words.as_str() } else { "" };
        let named = format!("{}\0{side}\0{}\0{before}\0{own}", place.file, code.join("\n"));
        let id = (0..).map(|nth: usize| {
            let digest = Sha256::digest(format!("{named}\0{nth}").as_bytes());
            digest[..6].iter().map(|b| format!("{b:02x}")).collect::<String>()
        });
        remark.id = id.into_iter().find(|id| !taken.contains(id)).unwrap_or_default();
        taken.push(remark.id.clone());
    }
}

/// Review what `options` names. It fails when nothing at all looked at the change.
pub fn run(options: Options) -> Result<Review, String> {
    crate::events::progress(|| "getting the change".into());
    let opened = options.target.open(options.path)?;
    let whole = opened.subject.kind == Kind::Project;
    let files = patch::parse(&opened.patch);
    let mut review = Review {
        schema: SCHEMA.into(),
        subject: opened.subject.clone(),
        remarks: Vec::new(),
        left_out: Vec::new(),
        notes: Vec::new(),
        files: files.len(),
        patch: opened.patch.clone(),
    };
    if files.is_empty() && !whole {
        review.notes.push("There is no change to look at.".into());
        return Ok(review);
    }
    let mut model = options.model;
    if let Some(ctx) = &mut model {
        ctx.source_root = opened.root.to_str().map(String::from);
        if whole {
            review.notes.push("A model reads changes, not all of the code: `chennai audit` does that.".into());
        }
    }
    let model = model.filter(|_| !whole);
    if options.program.is_none() && model.is_none() {
        let why = if whole { "only the rules look at all of the code, and they are turned off" } else { "neither the rules nor a model may look at the change" };
        return Err(why.into());
    }

    crate::events::progress(|| "looking at the change".into());
    let (scanned, read) = std::thread::scope(|scope| {
        let scan = options.program.as_deref().map(|program| {
            let opened = &opened;
            scope.spawn(crate::shared::run::scoped(move || rules::scan(program, opened)))
        });
        let read = model.as_ref().map(|ctx| model::read(ctx, &opened, &files));
        (scan.map(|s| s.join().unwrap_or_else(|_| Err("the scan stopped unexpectedly".into()))), read)
    });

    let looked = matches!(scanned, Some(Ok(_))) || matches!(read, Some(Ok(_)));
    let mut remarks = Vec::new();
    let mut lost = Vec::new();
    match scanned {
        Some(Ok((findings, lost))) => {
            review.notes.extend(lost.map(|why| format!("The rules did not see all of the code: {why}.")));
            let root = whole.then_some(opened.root.as_path());
            remarks = rules::remarks(findings, &files, root, &mut review.left_out);
        }
        Some(Err(why)) => lost.push(format!("The rules were not applied: {}.", crate::agent::markdown::clip(&why, 300))),
        None => {}
    }
    match read {
        Some(Ok(read)) => {
            review.notes.extend(read.notes);
            let mut found = read.remarks;
            rules::mark_columns(&mut remarks, &found);
            if let Some(ctx) = &model
                && !found.is_empty()
                && !ctx.cancel.load(Ordering::SeqCst)
            {
                crate::events::progress(|| format!("reading {} remark(s) once more", found.len()));
                found = match model::edit(ctx, &opened, found, &remarks, &mut review.left_out) {
                    Ok(kept) => kept,
                    Err((why, all)) => {
                        review.notes.push(format!("The remarks were not read a second time: {why}."));
                        all
                    }
                };
            }
            remarks.extend(found);
        }
        Some(Err(why)) => lost.push(format!("The model did not read the change: {why}.")),
        None => {}
    }
    if !looked {
        return Err(lost.join(" "));
    }
    crate::events::covers_everything(lost.is_empty());
    review.notes.extend(lost);
    review.remarks = group::group(remarks, (!whole).then_some(options.most), &mut review.left_out);
    name(&mut review.remarks, &files);
    // What this account posted before is not said again.
    let posted: Vec<&str> = opened.said.iter().filter(|s| s.own).flat_map(|s| words::marks(&s.body)).collect();
    review.settle_posted(&posted);
    Ok(review)
}

impl Review {
    /// Mark the remarks that are on GitHub already.
    fn settle_posted(&mut self, posted: &[&str]) {
        for remark in self.remarks.iter_mut().filter(|r| posted.contains(&r.id.as_str())) {
            (remark.posted, remark.chosen) = (true, false);
        }
    }

    pub fn save(&self, folder: &Path) -> Result<PathBuf, String> {
        std::fs::create_dir_all(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        let path = folder.join(FILE);
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        seal::write(&path, &text)?;
        Ok(path)
    }

    /// The review in `folder`, when this user's chennai wrote it. A project could bring one with
    /// remarks of its own, which would be posted in the name of the user.
    pub fn load(folder: &Path) -> Result<Review, String> {
        let path = folder.join(FILE);
        if !path.is_file() {
            return Err(format!("there is no saved review in {}", folder.display()));
        }
        let text = seal::read(&path).ok_or_else(|| format!("{} was not written by your chennai, so it is not used", path.display()))?;
        let review: Review = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if review.schema != SCHEMA { Err(format!("{} is of another version", path.display())) } else { Ok(review) }
    }

    /// The document for other programs, without the diff.
    pub fn document(&self) -> Value {
        let mut document = serde_json::to_value(self).unwrap_or_default();
        if let Some(fields) = document.as_object_mut() {
            fields.remove("patch");
        }
        document
    }

    /// Why nothing of this review can be posted, if so.
    pub fn cannot_post(&self) -> Option<&'static str> {
        match self.subject.kind {
            Kind::Pull => None,
            Kind::Commit if self.subject.repo.is_some() => None,
            Kind::Commit => Some("this commit is of no repository on GitHub"),
            _ => Some("only a pull request or a commit on GitHub can be commented on"),
        }
    }

    /// What the chosen remarks become on GitHub, and where.
    pub fn destination(&self) -> String {
        let repo = self.subject.repo.as_ref().map(|r| r.words()).unwrap_or_default();
        match self.subject.number {
            Some(number) => format!("one review of pull request {number} of {repo}"),
            None => format!("one comment on commit {} of {repo}", self.subject.head.chars().take(10).collect::<String>()),
        }
    }

    pub fn chosen(&self) -> impl Iterator<Item = &Remark> {
        self.remarks.iter().filter(|r| r.chosen && !r.posted)
    }
}

/// What became of a review that was to be posted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posted {
    /// The ids of the remarks that are on GitHub now.
    pub ids: Vec<String>,
    /// How many of them were made now.
    pub new: usize,
    pub url: Option<String>,
}

impl Posted {
    pub fn words(&self) -> String {
        let before = self.ids.len() - self.new;
        let had = if before > 0 { format!("; {before} had been posted before") } else { String::new() };
        match &self.url {
            Some(url) => format!("{} comment(s) posted: {url}{had}", self.new),
            None => "nothing was posted, because all of it had been posted before".into(),
        }
    }
}

/// A comment as the review of a pull request takes it.
fn as_comment(subject: &Subject, remark: &Remark) -> Value {
    let side = if remark.place.side == Side::Old { "LEFT" } else { "RIGHT" };
    let mut comment = json!({ "path": remark.place.file, "line": remark.place.end_line, "side": side, "body": words::comment(subject, remark) });
    if remark.place.end_line > remark.place.line {
        comment["start_line"] = remark.place.line.into();
        comment["start_side"] = side.into();
    }
    comment
}

/// Post the chosen remarks of `review` as one review of the pull request, or as one comment on the
/// commit. Remarks that are there already are passed over.
pub fn post(review: &Review) -> Result<Posted, String> {
    if let Some(why) = review.cannot_post() {
        return Err(why.into());
    }
    let subject = &review.subject;
    let repo = subject.repo.as_ref().ok_or("the review names no repository")?;
    let chosen: Vec<&Remark> = review.chosen().collect();
    if chosen.is_empty() {
        return Err("no remark is chosen".into());
    }
    let there = match subject.number {
        Some(number) => {
            if github::pull(repo, number)?.head != subject.head {
                return Err("the pull request has other commits since it was reviewed; review it again".into());
            }
            github::said(repo, number)?
        }
        None => github::said_on_commit(repo, &subject.head)?,
    };
    let there: Vec<&str> = there.iter().filter(|s| s.own).flat_map(|s| words::marks(&s.body)).collect();
    let new: Vec<&Remark> = chosen.iter().filter(|r| !there.contains(&r.id.as_str())).copied().collect();
    let ids = chosen.iter().map(|r| r.id.clone()).collect();
    if new.is_empty() {
        return Ok(Posted { ids, new: 0, url: None });
    }
    let url = match subject.number {
        Some(number) => {
            let comments: Vec<Value> = new.iter().map(|r| as_comment(subject, r)).collect();
            github::post_review(repo, number, &subject.head, &words::summary(new.len()), &comments)?
        }
        None => github::post_on_commit(repo, &subject.head, &words::on_commit(subject, &new))?,
    };
    Ok(Posted { ids, new: new.len(), url: Some(url) })
}

impl Review {
    /// Note what [`post`] did.
    pub fn was_posted(&mut self, posted: &Posted) {
        let ids: Vec<&str> = posted.ids.iter().map(String::as_str).collect();
        self.settle_posted(&ids);
    }
}

#[cfg(test)]
pub(crate) mod tests;
