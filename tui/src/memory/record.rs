//! One shared fact as a signed line of a git note.
//!
//! Each line is `chennai1 KEY SIGNATURE JSON`. Anyone who can write to the repository can write such
//! a line, so [`parse_note`] is the only way to get a [`Record`] and gives one only for a line that
//! the expected author signed for the expected object, within every limit. A [`Payload`] can only be
//! made by [`Payload::new`], which takes out secrets and hidden characters, so nothing else is
//! ever signed.

use crate::agent::memory::{FactStore, FactType};
use crate::agent::redact::redact_secrets;
use crate::agent::seal;
use crate::shared::programs::RealPath;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::ops::Deref;
use std::path::{Path, PathBuf};

/// The version of the payload.
pub const VERSION: u32 = 1;
pub const MAX_NAME: usize = 60;
/// In characters, as are the next two.
pub const MAX_DESCRIPTION: usize = 200;
pub const MAX_GROUNDED_BY: usize = 100;
pub const MAX_CONFIDENCE: usize = 40;
/// In bytes, as are all that follow.
pub const MAX_BODY: usize = 8 * 1024;
pub const MAX_PATH: usize = 300;
pub const MAX_LABEL: usize = 300;
pub const MAX_LINE: usize = 32 * 1024;
pub const MAX_NOTE: usize = 1024 * 1024;
/// The largest file that a reference is compared with.
pub const MAX_FILE: u64 = 16 * 1024 * 1024;
pub const MAX_REFS: usize = 32;
/// A history rarely has more than one root. Any one of them is enough to find the project again.
pub const MAX_ROOTS: usize = 32;
/// The most lines of a ref that are refused after their signature was checked, which is what costs time.
pub const MAX_FAILED_CHECKS: usize = 64;
/// The most reasons that are kept for one note.
pub const MAX_REFUSALS: usize = 100;

/// The first word of a line.
const MAGIC: &str = "chennai1";
/// Stands before the signed bytes, so that a signature made for another purpose does not fit.
const DOMAIN: &[u8] = b"chennai-memory-v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Set,
    Forget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Project,
    Commit,
    Tag,
    Branch,
}

/// Whom a fact is for. It is signed, so that a private line that got out does not count as shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Audience {
    Private,
    Shared,
}

/// Who worded the fact: the user, or the agent of the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    User,
    Agent,
}

/// A file that a fact is about, as it was when the fact was saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRef {
    /// Relative to the project, with `/` between its parts.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Absent when the file could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// The fields of a fact, not checked yet. [`Payload::new`] makes them fit to be signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    /// Set by [`Payload::new`].
    pub v: u32,
    /// One more with every change of this fact, see [`next_rev`].
    pub rev: u64,
    pub op: Op,
    /// To share a private fact, make a new payload with this changed and sign it again.
    pub audience: Audience,
    pub scope: Scope,
    /// The name of the tag or the branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The full id of the object that the note is attached to.
    pub object: String,
    /// The root commits of the history that the fact was saved in.
    pub root: Vec<String>,
    /// The commit that was checked out when the fact was saved.
    pub commit: String,
    pub name: String,
    pub description: String,
    #[serde(rename = "type", serialize_with = "write_type", deserialize_with = "read_type")]
    pub fact_type: FactType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grounded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    pub origin: Origin,
    pub refs: Vec<FileRef>,
    /// Times are as [`now`] writes them, so that they sort as text.
    pub created: String,
    pub updated: String,
    pub body: String,
}

/// What makes two payloads of an author the same fact: the object, the name, and the root commits of
/// the project when it is about that.
pub type FactId<'a> = (&'a str, &'a str, Option<&'a [String]>);

impl Draft {
    /// Facts about the whole project hang on the same empty tree in every repository. Without the root
    /// commits, one of another project would take the place of the one here.
    pub fn id(&self) -> FactId<'_> {
        (&self.object, &self.name, (self.scope == Scope::Project).then_some(self.root.as_slice()))
    }
}

fn write_type<S: Serializer>(fact_type: &FactType, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(fact_type.as_str())
}

fn read_type<'de, D: Deserializer<'de>>(from: D) -> Result<FactType, D::Error> {
    let name = String::deserialize(from)?;
    FactType::parse(&name).ok_or_else(|| serde::de::Error::custom("not a type of fact"))
}

/// The fields of a fact that are clean and within every limit. They can be read and not changed: to
/// change a fact, clone the [`Draft`] in it and make a new payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload(Draft);

impl Deref for Payload {
    type Target = Draft;
    fn deref(&self) -> &Draft {
        &self.0
    }
}

impl Payload {
    /// Clean `draft`, take secrets out of it and check it. A text that is too long is an error and is
    /// not cut, so that nobody loses the end of a fact without knowing. Only a name is shortened.
    pub fn new(mut draft: Draft) -> Result<Self, String> {
        draft.v = VERSION;
        // Hidden characters go first, since one inside of a secret would keep it from being found.
        draft.name = name_of(&draft.name);
        draft.root.sort();
        draft.root.dedup();
        draft.root.truncate(MAX_ROOTS);
        if draft.op == Op::Forget {
            // What is forgotten must not live on in the line that says so.
            draft.description.clear();
            draft.body.clear();
            draft.refs.clear();
            (draft.grounded_by, draft.confidence) = (None, None);
        }
        draft.description = redact_secrets(&clean_line(&draft.description));
        draft.body = redact_secrets(&clean_text(&draft.body));
        for text in [&mut draft.grounded_by, &mut draft.confidence] {
            *text = text.take().map(|t| redact_secrets(&clean_line(&t))).filter(|t| !t.is_empty());
        }
        for file in &mut draft.refs {
            file.path = plain_path(&file.path);
        }
        // These name something, so a changed one would name something else.
        for name in draft.refs.iter().map(|r| &r.path).chain(&draft.label) {
            if redact_secrets(name) != *name {
                return Err("the name of a file, tag or branch looks like a secret".into());
            }
        }
        check(&draft)?;
        Ok(Payload(draft))
    }
}

/// The rules for a payload, the same when it is written and when it is read.
fn check(draft: &Draft) -> Result<(), String> {
    let refuse = |refused: bool, why: String| if refused { Err(why) } else { Ok(()) };
    refuse(draft.v != VERSION, "unknown version".into())?;
    refuse(draft.rev == 0, "revisions are counted from 1".into())?;
    refuse(draft.name.is_empty() || slug(&draft.name) != draft.name, "the name needs letters or digits".into())?;
    refuse(!is_oid(&draft.object) || !is_oid(&draft.commit), "not the full id of an object".into())?;
    let sorted = draft.root.windows(2).all(|pair| pair[0] < pair[1]);
    let roots = draft.root.len() <= MAX_ROOTS && sorted && draft.root.iter().all(|r| is_oid(r));
    refuse(!roots, "not a sorted list of root commits".into())?;
    for (what, text, limit) in [
        ("description", Some(&draft.description), MAX_DESCRIPTION),
        ("grounded_by", draft.grounded_by.as_ref(), MAX_GROUNDED_BY),
        ("confidence", draft.confidence.as_ref(), MAX_CONFIDENCE),
    ] {
        let Some(text) = text else { continue };
        refuse(text.chars().nth(limit).is_some(), format!("{what} is longer than {limit} characters"))?;
        refuse(text.chars().any(is_hidden), format!("{what} has hidden characters"))?;
    }
    refuse(draft.body.len() > MAX_BODY, format!("the text is longer than {MAX_BODY} bytes"))?;
    refuse(draft.body.chars().any(|c| is_hidden(c) && !matches!(c, '\n' | '\t')), "the text has hidden characters".into())?;
    let label = |l: &String| !l.is_empty() && l.len() <= MAX_LABEL && !l.starts_with('-') && !l.chars().any(is_hidden);
    refuse(!draft.label.as_ref().is_none_or(label), "not the name of a tag or branch".into())?;
    refuse(draft.refs.len() > MAX_REFS, format!("more than {MAX_REFS} files"))?;
    for file in &draft.refs {
        refuse(!is_inner_path(&file.path), "a file must be named by its path below the project, without '..' or ':'".into())?;
        refuse(!file.sha256.as_ref().is_none_or(|h| unhex::<32>(h).is_some()), "not a SHA-256 of a file".into())?;
    }
    refuse(!is_time(&draft.created) || !is_time(&draft.updated), "not a time in UTC".into())
}

/// Whether `c` changes how text looks or reads without being seen. The tag characters and variation
/// selectors are here because whole sentences can be hidden from a person, and not from a model, in
/// them.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// Untrusted text as one line without hidden characters.
pub fn clean_line(text: &str) -> String {
    let seen: String = text.chars().filter(|c| c.is_whitespace() || !is_hidden(*c)).collect();
    seen.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Untrusted text of several lines without hidden characters.
fn clean_text(text: &str) -> String {
    let lines = text.replace("\r\n", "\n").replace(['\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}'], "\n");
    let seen: String = lines.chars().filter(|c| matches!(c, '\n' | '\t') || !is_hidden(*c)).collect();
    seen.trim().to_string()
}

/// The name of a fact as the file store writes it, without the dash that shortening can leave.
pub(super) fn slug(name: &str) -> String {
    FactStore::slugify(name).trim_end_matches('-').to_string()
}

/// The name of a fact from the one that was given. A secret goes first, while it can still be told.
pub(super) fn name_of(given: &str) -> String {
    slug(&redact_secrets(&clean_line(given)))
}

/// Whether the name of a file was made of something like a secret. Such a name has small letters, and
/// a dash for each `_`.
pub(super) fn was_secret(name: &str) -> bool {
    let changed = |name: &str| redact_secrets(name) != name;
    changed(name) || changed(&name.replace('-', "_")) || changed(&name.to_uppercase())
}

/// `path` without `./` at its start, and with `/` where Windows has `\`.
fn plain_path(path: &str) -> String {
    let path = if cfg!(windows) { path.replace('\\', "/") } else { path.to_string() };
    path.strip_prefix("./").unwrap_or(&path).to_string()
}

/// A path that stays inside a project on every system. A `\` or `:` could lead out of it on Windows.
fn is_inner_path(path: &str) -> bool {
    path.len() <= MAX_PATH
        && !path.chars().any(|c| is_hidden(c) || matches!(c, '\\' | ':'))
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

/// The time now, in the only form that a payload may have.
pub fn now() -> String {
    chrono::Utc::now().format(TIME).to_string()
}

const TIME: &str = "%Y-%m-%dT%H:%M:%SZ";

pub(super) fn is_time(text: &str) -> bool {
    // Written again it must be the same, since the parser takes other forms of a number as well.
    text.len() == 20
        && chrono::NaiveDateTime::parse_from_str(text, TIME).is_ok_and(|t| t.format(TIME).to_string() == text)
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `text` is the full id of a git object, with SHA-1 or SHA-256.
pub fn is_oid(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && is_lower_hex(text)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Exactly `N` bytes in lower-case hex, the only way to write them.
fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !is_lower_hex(text) {
        return None;
    }
    let digit = |b: u8| if b.is_ascii_digit() { b - b'0' } else { b - b'a' + 10 };
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = digit(pair[0]) << 4 | digit(pair[1]);
    }
    Some(out)
}

/// The public key that `text` is the full hex of. A weak key is none, since a signature that fits
/// almost any text can be made for it.
fn public_key(text: &str) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(&unhex(text)?).ok().filter(|key| !key.is_weak())
}

/// Whether `text` names an author: a full key that can sign.
pub fn is_key(text: &str) -> bool {
    public_key(text).is_some()
}

/// Signs facts for the user.
pub struct Signer(SigningKey);

impl Signer {
    /// `None` when the user has no key, as in a home folder that cannot be written.
    pub fn of_user() -> Option<Self> {
        Some(Signer(SigningKey::from_bytes(&seal::signing_seed()?)))
    }

    #[cfg(test)]
    pub(crate) fn for_test(n: u8) -> Self {
        Signer(SigningKey::from_bytes(&[n; 32]))
    }

    /// The public key in hex, which names the author.
    pub fn key(&self) -> String {
        hex(self.0.verifying_key().as_bytes())
    }

    /// The line of a note for `payload`, without a newline.
    pub fn sign(&self, payload: &Payload) -> Result<String, String> {
        let json = serde_json::to_string(&payload.0).map_err(|e| e.to_string())?;
        let line = self.sign_json(&json);
        if line.len() > MAX_LINE {
            return Err(format!("the fact with its files is longer than {MAX_LINE} bytes"));
        }
        Ok(line)
    }

    pub(super) fn sign_json(&self, json: &str) -> String {
        let signature = self.0.sign(&signed_bytes(json));
        format!("{MAGIC} {} {} {json}", self.key(), hex(&signature.to_bytes()))
    }
}

fn signed_bytes(json: &str) -> Vec<u8> {
    [DOMAIN, json.as_bytes()].concat()
}

/// A fact that its author signed for the object it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    key: String,
    payload: Payload,
    line: String,
}

impl Record {
    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn payload(&self) -> &Payload {
        &self.payload
    }

    /// The line as it stands in the note.
    pub fn line(&self) -> &str {
        &self.line
    }

    fn fact(&self) -> (FactId<'_>, &str, Audience) {
        (self.payload.id(), &self.key, self.payload.audience)
    }

    /// The last part decides between two that differ in nothing else, so that all readers agree.
    fn order(&self) -> (u64, &str, &str) {
        (self.payload.rev, &self.payload.updated, &self.line)
    }
}

/// Why a line or a whole note was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The note or the line is over its limit.
    TooLarge,
    /// Not a line that chennai writes.
    NotARecord,
    /// Written by a later chennai.
    Version,
    /// The key is not that of the expected author.
    OtherAuthor,
    Signature,
    /// Signed for another object than the one the note is attached to.
    OtherObject,
    /// Signed as private and found among shared facts, or the other way round.
    OtherAudience,
    /// Too many lines of the ref failed, so the rest of the note was not read.
    Stopped,
    /// Signed, and against the rules for a payload.
    Content,
}

impl Refusal {
    /// Whether it can have cost the check of a signature.
    fn after_check(self) -> bool {
        !matches!(self, Refusal::TooLarge | Refusal::NotARecord | Refusal::OtherAuthor)
    }
}

/// How many more lines of one ref may fail. Use one for all notes of a ref, since a ref can hold
/// thousands of notes that each stay below the limit.
#[derive(Debug)]
pub struct Checks {
    left: usize,
}

impl Default for Checks {
    fn default() -> Self {
        Checks { left: MAX_FAILED_CHECKS }
    }
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub records: Vec<Record>,
    /// Why lines were refused, for the first [`MAX_REFUSALS`] of them, or [`Refusal::TooLarge`] alone
    /// for a whole note. [`Refusal::Stopped`] comes last, and then `records` may lack later changes:
    /// a writer must not put them in the place of the note.
    pub refused: Vec<Refusal>,
    /// How many lines were refused, also those without a reason in `refused`.
    pub refused_lines: usize,
}

/// Read the note attached to `expected_object`, from the ref of the author `expected_key` that is for
/// `expected_audience`. A line that is there twice is read once.
pub fn parse_note(
    text: &str,
    expected_key: &str,
    expected_audience: Audience,
    expected_object: &str,
    checks: &mut Checks,
) -> Parsed {
    let mut parsed = Parsed::default();
    if text.len() > MAX_NOTE {
        (parsed.refused, parsed.refused_lines) = (vec![Refusal::TooLarge], 1);
        return parsed;
    }
    let author = public_key(expected_key);
    // Copies of a good line would cost a check each and never fail.
    let mut read = HashSet::new();
    // `lines` would drop a carriage return, which the signature does not cover.
    for line in text.split('\n').filter(|line| !line.is_empty()) {
        if checks.left == 0 {
            parsed.refused.push(Refusal::Stopped);
            break;
        }
        if read.contains(line) {
            continue;
        }
        let result = match &author {
            Some(author) => parse_line(line, author, expected_key, expected_audience, expected_object),
            None => Err(Refusal::OtherAuthor),
        };
        match result {
            Ok(record) => {
                read.insert(line);
                parsed.records.push(record);
            }
            Err(why) => {
                if why.after_check() {
                    checks.left -= 1;
                }
                parsed.refused_lines += 1;
                if parsed.refused.len() < MAX_REFUSALS {
                    parsed.refused.push(why);
                }
            }
        }
    }
    parsed
}

fn parse_line(
    line: &str,
    author: &VerifyingKey,
    key: &str,
    audience: Audience,
    object: &str,
) -> Result<Record, Refusal> {
    if line.len() > MAX_LINE {
        return Err(Refusal::TooLarge);
    }
    let mut words = line.splitn(4, ' ');
    let mut word = || words.next().ok_or(Refusal::NotARecord);
    let (magic, signer, signature, json) = (word()?, word()?, word()?, word()?);
    if magic != MAGIC {
        let later = magic.strip_prefix("chennai").is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
        return Err(if later { Refusal::Version } else { Refusal::NotARecord });
    }
    if signer != key {
        return Err(Refusal::OtherAuthor);
    }
    // Nothing of the payload is looked at before its signature is known to be good.
    let signature = Signature::from_bytes(&unhex(signature).ok_or(Refusal::Signature)?);
    author.verify_strict(&signed_bytes(json), &signature).map_err(|_| Refusal::Signature)?;
    // First the version alone, because a later one can have other fields.
    #[derive(Deserialize)]
    struct Versioned {
        v: u32,
    }
    let versioned: Versioned = serde_json::from_str(json).map_err(|_| Refusal::Content)?;
    if versioned.v != VERSION {
        return Err(Refusal::Version);
    }
    let draft: Draft = serde_json::from_str(json).map_err(|_| Refusal::Content)?;
    if draft.object != object {
        return Err(Refusal::OtherObject);
    }
    if draft.audience != audience {
        return Err(Refusal::OtherAudience);
    }
    check(&draft).map_err(|_| Refusal::Content)?;
    Ok(Record { key: key.into(), payload: Payload(draft), line: line.into() })
}

/// The latest record of every fact, those that say to forget it included. Two copies of the same
/// notes give the same result in either order. Facts of different authors, objects, projects or
/// audiences stay apart.
pub fn union(one: &[Record], other: &[Record]) -> Vec<Record> {
    let mut latest: BTreeMap<_, &Record> = BTreeMap::new();
    for record in one.iter().chain(other) {
        let kept = latest.entry(record.fact()).or_insert(record);
        if record.order() > kept.order() {
            *kept = record;
        }
    }
    latest.into_values().cloned().collect()
}

/// The facts that hold: the latest record of each, without those that were forgotten.
pub fn current(records: &[Record]) -> Vec<Record> {
    let mut facts = union(records, &[]);
    facts.retain(|r| r.payload.op == Op::Set);
    facts
}

/// What a purge keeps: the latest record of each fact, and for a forgotten one the record that says
/// so, which has its name and none of its text. A purge must not drop these. An older copy of the
/// notes, on another machine of the user or on a server, still has the fact, and the next [`union`]
/// would bring it back. The revisions would start again as well, so that a new fact of the same name
/// would lose to the old one.
pub fn purged(records: &[Record]) -> Vec<Record> {
    union(records, &[])
}

/// The revision for the next change of the fact `name`, also of one that was forgotten.
pub fn next_rev(records: &[Record], name: &str) -> u64 {
    let last = records.iter().filter(|r| r.payload.name == name).map(|r| r.payload.rev).max();
    last.unwrap_or(0).saturating_add(1)
}

/// Whether the files that a fact is about are still as they were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Freshness {
    Unchanged,
    /// These differ, are gone, or could not be read when the fact was saved.
    Changed(Vec<String>),
    /// The fact has the hash of no file.
    NoReference,
}

/// The files of a project, each hashed once however many facts name it.
pub struct Files {
    root: PathBuf,
    hashes: HashMap<PathBuf, Option<String>>,
    /// How many more bytes are read, since every prompt asks about the files of many facts. What is
    /// not read counts as changed.
    left: u64,
}

impl Files {
    /// The most that is read of all files together.
    const MAX_READ: u64 = 256 * 1024 * 1024;

    /// `None` when the folder of the project cannot be found.
    pub fn of(project: &Path) -> Option<Self> {
        Some(Files { root: project.real_path().ok()?, hashes: HashMap::new(), left: Self::MAX_READ })
    }

    /// A reference to `path` as the file is now.
    pub fn reference(&mut self, path: &str, line: Option<u32>) -> FileRef {
        let path = plain_path(path);
        FileRef { sha256: self.hash(&path), path, line }
    }

    /// The SHA-256 of a file with its line ends as LF, so that a checkout on Windows has the same.
    /// `None` for what is not a plain file inside the project, or is too large. No link is followed: a
    /// tracked one can lead to a file such as `.env`, whose hash is not for others.
    pub fn hash(&mut self, path: &str) -> Option<String> {
        if !is_inner_path(path) || leads_through_link(&self.root, path) {
            return None;
        }
        // Looked at again, since the project can put a link there in between.
        let real = self.root.join(path).real_path().ok().filter(|real| real.starts_with(&self.root))?;
        if let Some(known) = self.hashes.get(&real) {
            return known.clone();
        }
        let size = real.metadata().map_or(0, |m| m.len());
        let hash = if size > MAX_FILE || size > self.left { None } else { hash_file(&real) };
        self.left -= if hash.is_some() { size.min(self.left) } else { 0 };
        self.hashes.insert(real, hash.clone());
        hash
    }

    pub fn freshness(&mut self, refs: &[FileRef]) -> Freshness {
        if refs.iter().all(|r| r.sha256.is_none()) {
            return Freshness::NoReference;
        }
        let mut changed: Vec<String> = Vec::new();
        // What has no hash cannot be compared, and says nothing about the others.
        for file in refs.iter().filter(|r| r.sha256.is_some()) {
            let same = self.hash(&file.path) == file.sha256;
            if !same && !changed.contains(&file.path) {
                changed.push(file.path.clone());
            }
        }
        if changed.is_empty() { Freshness::Unchanged } else { Freshness::Changed(changed) }
    }
}

/// Whether `path` below `root`, or a folder on the way to it, is a link.
pub(super) fn leads_through_link(root: &Path, path: &str) -> bool {
    let mut at = root.to_path_buf();
    path.split('/').any(|part| {
        at.push(part);
        at.is_symlink()
    })
}

fn hash_file(path: &Path) -> Option<String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // The project can put a pipe or a link there after the path was looked at. Neither is waited for
    // or followed.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK | libc::O_NOFOLLOW);
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE {
        return None;
    }
    let mut content = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut content).ok()?;
    if content.len() as u64 > MAX_FILE {
        return None;
    }
    let mut hash = Sha256::new();
    let mut rest = content.as_slice();
    while let Some(at) = rest.windows(2).position(|pair| pair == b"\r\n") {
        hash.update(&rest[..at]);
        rest = &rest[at + 1..];
    }
    hash.update(rest);
    Some(hex(&hash.finalize()))
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;
