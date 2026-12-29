//! `chennai memory`: the facts about a project, in files or in git notes.

use super::args::*;
use super::commands::agreed;
use chennai::agent::markdown::visible;
use chennai::agent::memory::{Fact, FactMeta, FactStore, FactType};
use chennai::memory::command::{self, About, Filter};
use chennai::memory::notes::{Author, Found, NoteStore, Place, Problem, Pulled, Sent, in_force_of};
use chennai::memory::record::{self, Audience, Op, Origin, Record};
use chennai::memory::remote::Remote;
use chennai::memory::store::{self, Opened, Store};
use chennai::memory::trust::{Trust, TrustFile};
use chennai::memory::{remote, show};
use chennai::shared;
use chennai::views::escaped_json;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{IsTerminal, Read};
use std::path::Path;

/// How many keys of people who are not trusted are printed.
const MAX_KEYS: usize = 20;
/// The most that is read as the text of a fact, which is more than a fact can hold.
const MAX_TEXT: u64 = 1024 * 1024;

/// What an action came to: words for a person, and the fields of the JSON document.
struct Said {
    text: String,
    json: Value,
    /// Whether a part of it failed.
    failed: bool,
}

impl Said {
    fn new(text: impl Into<String>, json: Value) -> Self {
        Said { text: text.into(), json, failed: false }
    }

    /// An action that says what it did and has nothing more for a program.
    fn done(text: String) -> Self {
        let json = json!({ "message": text });
        Said::new(text, json)
    }
}

pub fn run(action: Option<&MemoryCommand>, path: &Path, json: bool) -> Result<(), String> {
    if !path.is_dir() {
        return Err(format!("{} is not a folder", path.display()));
    }
    // git is not taken from the project, and the project can ask for the sandbox.
    shared::run::about(path);
    let list = MemoryCommand::List { filter: MemoryFilter::default() };
    let action = action.unwrap_or(&list);
    let root = path.to_str().ok_or("the path is not Unicode")?;
    let Opened { store, notice } = store::open(Some(root)).ok_or("the folder for the facts cannot be made")?;
    let mut notices: Vec<String> = notice.into_iter().collect();
    let done = match &store {
        Store::Files(files) => of_files(files, action, &notices),
        Store::Notes(notes) => of_notes(notes, action, json).map_err(|e| e.to_string()),
    };
    if let Store::Notes(notes) = &store {
        notices.extend(store::of_notes(notes));
    }
    notices.iter().filter(|_| !json).for_each(|notice| eprintln!("chennai: {}", visible(notice)));
    let done = done.map_err(|why| visible(&why))?;
    if json {
        let name = if matches!(store, Store::Files(_)) { "files" } else { "git-notes" };
        let mut document = json!({ "store": name, "notices": notices });
        if let (Some(all), Value::Object(more)) = (document.as_object_mut(), done.json) {
            all.extend(more);
        }
        println!("{}", escaped_json(&serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?));
    } else {
        println!("{}", visible(done.text.trim_end()));
    }
    if done.failed {
        shared::run::exit(1);
    }
    Ok(())
}

fn text_of(given: &str) -> Result<String, String> {
    if given != "-" {
        return Ok(given.to_string());
    }
    let mut text = String::new();
    std::io::stdin().take(MAX_TEXT).read_to_string(&mut text).map_err(|e| format!("standard input: {e}"))?;
    Ok(text)
}

fn type_of(word: Option<&String>) -> Option<FactType> {
    word.and_then(|word| FactType::parse(word))
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

fn of_files(files: &FactStore, action: &MemoryCommand, notices: &[String]) -> Result<Said, String> {
    let needs = |what: &str| {
        // Why git notes are not used, when they are chosen, is said already.
        let how = if notices.is_empty() { "; set memory_store = \"git-notes\" in ~/.config/chennai/config.toml" } else { "" };
        Err(format!("{what} needs the facts to be in git notes{how}"))
    };
    let listed = |facts: Vec<FactMeta>, filter: &MemoryFilter| {
        let MemoryFilter { commit, tag, branch, fact_type, author, untrusted, all: _ } = filter;
        if [commit, tag, branch, author].iter().any(|f| f.is_some()) || *untrusted {
            return needs("this filter");
        }
        let wanted = type_of(fact_type.as_ref());
        let facts: Vec<FactMeta> = facts.into_iter().filter(|f| wanted.is_none_or(|t| f.fact_type == t)).collect();
        let foreign = files.foreign();
        let line = |f: &FactMeta| format!("{} ({}): {}", f.name, f.fact_type.as_str(), record::clean_line(&f.description));
        let mut lines: Vec<String> = facts.iter().map(line).collect();
        if lines.is_empty() {
            lines.push("no facts".into());
        }
        if !foreign.is_empty() {
            let names = record::clean_line(&foreign.join(", "));
            lines.push(format!("not used, because chennai did not write them for you: {names} (read the file, then `chennai memory trust <name>`)"));
        }
        let rows = facts.iter().map(|f| json!({"name": f.name, "description": f.description, "type": f.fact_type.as_str(), "updated": f.updated}));
        Ok(Said::new(lines.join("\n"), json!({ "facts": rows.collect::<Vec<_>>(), "foreign": foreign })))
    };
    let saved = |name: &str, refs: &[String]| {
        let gone = |r: &&String| !files.has_file(r);
        let missing = command::missing(&refs.iter().filter(gone).cloned().collect::<Vec<_>>());
        [Some(format!("fact '{name}' saved")), missing].into_iter().flatten().collect::<Vec<_>>().join("\n")
    };
    let load = |name: &str| files.load(name).ok_or_else(|| format!("Fact '{name}' not found."));
    match action {
        MemoryCommand::List { filter } => listed(files.list(), filter),
        MemoryCommand::Search { query, filter } => listed(files.search(query), filter),
        MemoryCommand::Show { name, author, .. } => {
            if author.is_some() {
                return needs("--author");
            }
            let f = load(name)?;
            let text = FactStore::format_fact_file(
                &f.name, &f.description, f.fact_type, f.grounded_by.as_deref(), f.confidence.as_deref(),
                &f.source_refs, &f.created, &f.updated, f.commit.as_deref(), &f.body,
            );
            let fact = json!({
                "name": f.name, "description": f.description, "type": f.fact_type.as_str(), "grounded_by": f.grounded_by,
                "confidence": f.confidence, "source_refs": f.source_refs, "created": f.created, "updated": f.updated,
                "commit": f.commit, "body": f.body,
            });
            Ok(Said::new(text, json!({ "fact": fact })))
        }
        MemoryCommand::Save(MemorySave { name, text, about, scope, .. }) => {
            if scope.as_ref().is_some_and(|s| s != "project") {
                return needs("--scope");
            }
            let body = text_of(text)?;
            let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
            files.save(&Fact {
                name: name.clone(),
                description: about.description.clone().unwrap_or_else(|| command::description_of(&body)),
                fact_type: type_of(about.fact_type.as_ref()).unwrap_or(FactType::Project),
                grounded_by: Some("user".into()),
                confidence: Some("high".into()),
                source_refs: about.refs.clone(),
                created: today.clone(),
                updated: today,
                commit: None,
                body,
            })?;
            Ok(Said::done(saved(name, &about.refs)))
        }
        MemoryCommand::Update(MemoryUpdate { name, text, about }) => {
            let old = load(name)?;
            let body = text.as_deref().map(text_of).transpose()?;
            files.save(&Fact {
                description: about.description.clone().unwrap_or(old.description),
                fact_type: type_of(about.fact_type.as_ref()).unwrap_or(old.fact_type),
                source_refs: about.refs.clone(),
                body: body.unwrap_or(old.body),
                ..old
            })?;
            Ok(Said::done(saved(name, &about.refs)))
        }
        MemoryCommand::Forget { name } => {
            load(name)?;
            files.delete(name)?;
            Ok(Said::done(format!("fact '{name}' deleted")))
        }
        MemoryCommand::Prune => {
            let report = files.prune(&Default::default());
            Ok(Said::done(format!("prune: {} demoted, {} evicted", report.demoted, report.evicted)))
        }
        MemoryCommand::Trust(MemoryTrust { name: Some(_), .. }) => needs("trusting a person"),
        MemoryCommand::Trust(MemoryTrust { key, name: None, .. }) => {
            files.trust(key)?;
            Ok(Said::done(format!("fact '{key}' is trusted from now on")))
        }
        MemoryCommand::Import => needs("import"),
        MemoryCommand::Purge { .. } => needs("purge"),
        MemoryCommand::Authors => needs("authors"),
        MemoryCommand::Distrust { .. } => needs("distrust"),
        MemoryCommand::Share(_) => needs("share"),
        MemoryCommand::Unshare { .. } => needs("unshare"),
        MemoryCommand::Push(_) => needs("push"),
        MemoryCommand::Pull(_) => needs("pull"),
    }
}

// ---------------------------------------------------------------------------
// Git notes
// ---------------------------------------------------------------------------

fn of_notes(notes: &NoteStore, action: &MemoryCommand, json: bool) -> Result<Said, Problem> {
    let about = |about: &MemoryAbout| About {
        description: about.description.clone(),
        fact_type: type_of(about.fact_type.as_ref()),
        refs: about.refs.clone(),
    };
    let filter = |given: &MemoryFilter, query: Option<&String>| Filter {
        commit: given.commit.clone(),
        tag: given.tag.clone(),
        branch: given.branch.clone(),
        fact_type: type_of(given.fact_type.as_ref()),
        author: given.author.clone(),
        untrusted: given.untrusted,
        all: given.all,
        query: query.cloned(),
    };
    match action {
        MemoryCommand::List { filter: given } => {
            let mut said = list(notes, &filter(given, None))?;
            let exposing = notes.exposing();
            if let Some(warning) = command::exposed(&exposing) {
                said.text = format!("{}\n{warning}", said.text);
            }
            said.json["exposing"] = json!(exposing);
            let in_files = command::not_imported(notes)?;
            if let Some(line) = command::in_files(&in_files) {
                said.text = format!("{}\n{line}", said.text);
            }
            said.json["only_in_files"] = json!(in_files);
            Ok(said)
        }
        MemoryCommand::Search { query, filter: given } => list(notes, &filter(given, Some(query))),
        MemoryCommand::Show { name, untrusted, author } => show_one(notes, name, *untrusted, author.as_deref()),
        MemoryCommand::Save(MemorySave { name, text, about: given, scope, at }) => {
            let place = place(scope.as_deref(), at.clone())?;
            command::save(notes, name, text_of(text)?, about(given), place, Origin::User).map(Said::done)
        }
        MemoryCommand::Update(MemoryUpdate { name, text, about: given }) => {
            let text = text.as_deref().map(text_of).transpose()?;
            command::update(notes, name, text, about(given)).map(Said::done)
        }
        MemoryCommand::Forget { name } => command::forget(notes, name).map(Said::done),
        MemoryCommand::Import => {
            let came = command::import(notes)?;
            let left: Vec<Value> = came.left.iter().map(|(name, why)| json!({ "name": name, "why": why })).collect();
            let json = json!({ "taken": came.taken, "known": came.known, "forgotten": came.forgotten, "left": left });
            Ok(Said { text: command::imported(&came), json, failed: !left.is_empty() })
        }
        MemoryCommand::Prune => command::prune(notes).map(Said::done),
        MemoryCommand::Purge { shared } => purge(notes, *shared).map(Said::done),
        MemoryCommand::Authors => authors(notes),
        MemoryCommand::Trust(MemoryTrust { key, name, everywhere }) => trust(notes, key, name.as_deref(), *everywhere).map(Said::done),
        MemoryCommand::Distrust { key } => distrust(key).map(Said::done),
        MemoryCommand::Share(MemoryShare { names, findings, yes }) => share(notes, names, *findings, *yes, json),
        MemoryCommand::Unshare { name } => match notes.forget(name, Audience::Shared)? {
            0 => Err(Problem::Plain(format!("'{name}' is not shared"))),
            _ => Ok(Said::done(format!(
                "'{name}' is no longer shared here. If it was sent, `chennai memory push` tells others to forget it; copies that they have cannot be recalled"
            ))),
        },
        MemoryCommand::Push(MemoryPush { remote, replace, yes, allow_local_remote }) => {
            push(notes, remote, *replace, *yes, *allow_local_remote, json)
        }
        MemoryCommand::Pull(MemoryPull { remote, from, accept_rewrite, allow_local_remote }) => {
            pull(notes, remote, from, accept_rewrite, *allow_local_remote)
        }
    }
}

fn place(scope: Option<&str>, at: Option<String>) -> Result<Place, Problem> {
    let needs = |what: &str| Problem::Plain(format!("--scope {what} needs --at with the name of the {what}"));
    Ok(match (scope, at) {
        (None, _) => Place::Same,
        (Some("commit"), at) => Place::Commit(at),
        (Some("branch"), at) => Place::Branch(at.ok_or_else(|| needs("branch"))?),
        (Some("tag"), at) => Place::Tag(at.ok_or_else(|| needs("tag"))?),
        (Some(_), None) => Place::Project,
        (Some(_), Some(_)) => return Err(Problem::Plain("--at does not go with --scope project".into())),
    })
}

fn list(notes: &NoteStore, filter: &Filter) -> Result<Said, Problem> {
    let selection = command::select(notes, filter)?;
    let mut files = notes.files();
    let facts: Vec<Value> = selection.facts.iter().map(|f| show::json(notes, f, &mut files)).collect();
    let mut text = command::list(notes, &selection);
    if filter.untrusted && !facts.is_empty() {
        text = format!("UNTRUSTED: anybody can have written these. No agent gets to see them.\n{text}");
    }
    Ok(Said::new(text, json!({ "facts": facts, "elsewhere": selection.elsewhere, "authors_not_read": selection.authors_left })))
}

fn show_one(notes: &NoteStore, name: &str, untrusted: bool, author: Option<&str>) -> Result<Said, Problem> {
    // Nearly always one. The others are there when nothing tells which of them counts.
    let said = |facts: &[&Found]| {
        let mut rows: Vec<Value> = facts.iter().map(|fact| show::json(notes, fact, &mut notes.files())).collect();
        let others = rows.split_off(1.min(rows.len()));
        Said::new(show::all(notes, facts), json!({ "fact": rows.pop(), "others_of_this_name": others }))
    };
    let Some(author) = author else { return Ok(said(&notes.view()?.find_all(name)?)) };
    let filter = Filter { author: Some(author.into()), untrusted, all: true, ..Filter::default() };
    let facts = command::select(notes, &filter)?.facts;
    let wanted = name.split('@').next().unwrap_or_default();
    match in_force_of(&facts.iter().filter(|f| f.payload().name == wanted).collect::<Vec<_>>()) {
        found if found.is_empty() => Err(Problem::Plain(format!("Fact '{name}' of this author not found."))),
        found => Ok(said(&found)),
    }
}

fn purge(notes: &NoteStore, shared: bool) -> Result<String, Problem> {
    let audience = if shared { Audience::Shared } else { Audience::Private };
    if !notes.purge(audience)? {
        return Ok("there is nothing to purge".into());
    }
    let mut text = "the notes were written again without the text and history of forgotten facts. The old objects stay in the repository until `git gc --prune=now`".to_string();
    if shared {
        text.push_str("\ncopies that were sent or fetched cannot be recalled. `chennai memory push <remote>` leaves only the present facts at a remote");
    }
    Ok(text)
}

/// Ask before something is given away. Without somebody to ask, only `yes` allows it. A no is an
/// error, so that a script sees that nothing was done.
fn may(what: &str, question: &str, yes: bool) -> Result<(), Problem> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(Problem::Plain(format!("{what} needs --yes when it cannot ask")));
    }
    answered(what, agreed(question, false).map_err(|e| Problem::Plain(e.to_string()))?)
}

fn answered(what: &str, yes: bool) -> Result<(), Problem> {
    match yes {
        true => Ok(()),
        false => Err(Problem::Plain(format!("nothing was done, because you did not agree to {what}"))),
    }
}

/// Refuse before anything is shown when there will be nobody to answer.
fn can_ask(what: &str, yes: bool, json: bool) -> Result<(), Problem> {
    match yes || !json && std::io::stdin().is_terminal() {
        true => Ok(()),
        false => Err(Problem::Plain(format!("{what} needs --yes when it cannot ask"))),
    }
}

/// A fact as it goes to others.
fn shown(notes: &NoteStore, fact: &Found) -> String {
    let warning = match fact.payload().origin {
        Origin::Agent => "Your agent worded this fact, so read it closely: the project can have misled it.\n",
        Origin::User => "",
    };
    format!("----\n{}{warning}", show::full(notes, fact))
}

fn share(notes: &NoteStore, names: &[String], findings: bool, yes: bool, json: bool) -> Result<Said, Problem> {
    can_ask("share", yes, json)?;
    let view = notes.view()?;
    let mut facts: Vec<&Found> = Vec::new();
    for name in names {
        for fact in view.find_all(name)? {
            if fact.author != Author::Me || fact.payload().audience != Audience::Private {
                return Err(Problem::Plain(format!("'{name}' is not a private fact of yours")));
            }
            if fact.payload().fact_type == FactType::Finding && !findings {
                return Err(Problem::Plain(format!(
                    "'{name}' is about a finding, and can tell others of a weakness that is not fixed; add --findings to share it"
                )));
            }
            if !facts.iter().any(|f| f.record == fact.record) {
                facts.push(fact);
            }
        }
    }
    let exposing = remote::exposing(notes.repo())?;
    if !json {
        facts.iter().for_each(|fact| println!("{}", visible(&shown(notes, fact))));
        println!("----\nThis goes to refs/notes/chennai/shared/{} of this repository.", notes.key());
        println!("With each fact go the time of the change, the commit that was checked out, the first commits of the history,");
        println!("and the SHA-256 of the files it names, if git tracks them.");
        println!("`chennai memory push <remote>` sends it to everybody who can read that remote.");
        command::exposed(&exposing).into_iter().for_each(|warning| println!("{warning}"));
    }
    may("share", &format!("Share {} fact(s)?", facts.len()), yes)?;
    let records: Vec<Record> = facts.iter().map(|f| f.record.clone()).collect();
    let count = notes.share(&records)?;
    let names: Vec<&str> = records.iter().map(|r| r.payload().name.as_str()).collect();
    let text = if count == 0 { "they were shared before, as they are".into() } else { format!("{count} fact(s) shared, and not sent yet") };
    Ok(Said::new(text, json!({ "shared": names, "new": count, "exposing": exposing })))
}

fn open_remote(notes: &NoteStore, name: &str, local: bool) -> Result<Remote, Problem> {
    Remote::open(notes.repo(), name, local).map_err(|e| Problem::Plain(e.to_string()))
}

fn push(notes: &NoteStore, name: &str, replace: bool, yes: bool, local: bool, json: bool) -> Result<Said, Problem> {
    can_ask("push", yes, json)?;
    notes.can_send()?;
    let shared = notes.to_send()?;
    if notes.own(Audience::Shared)?.is_empty() {
        return Err(Problem::Plain("nothing is shared yet; `chennai memory share <name>` does that".into()));
    }
    let remote = open_remote(notes, name, local)?;
    let there = notes.look_there(&remote, &shared)?;
    let ahead = there.ahead.join(", ");
    let lost = match &there.unread {
        Some(why) => format!("What the remote has of you cannot all be read, so facts can be lost there: {why}"),
        None => format!("These facts of yours at the remote are not here, or were changed there later: {ahead}"),
    };
    let lost = (there.unread.is_some() || !ahead.is_empty()).then_some(lost);
    if let Some(lost) = lost.as_ref().filter(|_| !replace) {
        return Err(Problem::Plain(format!(
            "{lost}\nPerhaps another machine sent them. Run `chennai memory pull {name}` first, or put yours in their place with --replace"
        )));
    }
    let before = notes.sent_before(remote.name())?;
    let is_new = |r: &Record| !before.iter().any(|b| b.line() == r.line());
    let facts: Vec<&Record> = shared.iter().filter(|r| r.payload().op == Op::Set).collect();
    if !json {
        // Of what is kept, only that which goes there for the first time has to be read.
        let first = there.kept.iter().filter(|r| r.payload().op == Op::Set && is_new(r) && !there.has(r));
        for (record, applies) in facts.iter().filter(|r| is_new(r)).map(|r| (*r, true)).chain(first.map(|r| (r, false))) {
            let fact = Found { record: record.clone(), author: Author::Me, applies, shared: None, one_of: None };
            println!("{}", visible(&shown(notes, &fact)));
        }
        println!("----");
        let named = |what: &str, records: Vec<&str>| {
            if !records.is_empty() {
                println!("{what}: {}", records.join(", "));
            }
        };
        named("Sent before, and still the same", facts.iter().filter(|r| !is_new(r)).map(|r| r.payload().name.as_str()).collect());
        let was_sent = |r: &&Record| before.iter().any(|b| b.payload().op == Op::Set && b.payload().name == r.payload().name);
        let forgotten = shared.iter().chain(&there.kept).filter(|r| r.payload().op == Op::Forget && is_new(r));
        named("Others are told to forget", forgotten.filter(was_sent).map(|r| r.payload().name.as_str()).collect());
        println!("Everybody who can read {} gets these facts, signed with your key {}.", remote.push_destination(), notes.key());
        lost.iter().for_each(|lost| println!("{}\nThey are given up there.", visible(lost)));
        command::exposed(remote.exposing()).into_iter().for_each(|warning| println!("{warning}"));
    }
    let kept: BTreeSet<&str> = there.kept.iter().filter(|r| r.payload().op == Op::Set).map(|r| r.payload().name.as_str()).collect();
    let kept: Vec<&str> = kept.into_iter().collect();
    let keeping = match kept.is_empty() {
        true => String::new(),
        false => format!(" (kept there, about another history: {})", kept.join(", ")),
    };
    let question = match (&lost, ahead.is_empty()) {
        (None, _) => format!("Send them to {}{keeping}?", remote.push_destination()),
        (Some(_), false) => format!("Send them to {} and lose {ahead} there{keeping}?", remote.push_destination()),
        (Some(_), true) => format!("Send them to {} and lose what cannot be read there{keeping}?", remote.push_destination()),
    };
    may("push", &question, yes)?;
    let text = match notes.push(&remote, &shared, &there)? {
        Sent::UpToDate => format!("the remote has all of it already{keeping}"),
        Sent::Sent => format!("{} fact(s) are at {} now{keeping}", facts.len(), remote.push_destination()),
        Sent::Moved => return Err(Problem::Plain("the remote changed meanwhile; try again".into())),
        Sent::Rejected(why) => return Err(Problem::Plain(format!("the remote did not take it\n{why}"))),
    };
    let sent: Vec<&str> = facts.iter().map(|r| r.payload().name.as_str()).collect();
    Ok(Said::new(text, json!({ "destination": remote.push_destination(), "facts": sent, "kept": kept, "replaced": there.ahead, "exposing": remote.exposing() })))
}

fn load_trust() -> Result<Trust, String> {
    TrustFile::of_user().map_or_else(|| Ok(Trust::default()), |file| file.load())
}

fn pull(notes: &NoteStore, name: &str, from: &[String], accept: &[String], local: bool) -> Result<Said, Problem> {
    for key in from.iter().chain(accept) {
        if !record::is_key(key) {
            return Err(Problem::Plain("a key is 64 lower-case hex digits, in full, as its owner gives it".into()));
        }
    }
    let remote = open_remote(notes, name, local)?;
    // A damaged list trusts nobody, which is said with the notices.
    let trusted = notes.trusted_here(&load_trust().unwrap_or_default());
    let known = |key: &str| key == notes.key() || trusted.iter().any(|(k, _)| k == key);
    let mut keys: BTreeSet<String> = trusted.iter().map(|(key, _)| key.clone()).chain(from.iter().cloned()).collect();
    keys.insert(notes.key().to_string());
    let accept: BTreeSet<String> = accept.iter().cloned().collect();
    keys.extend(accept.iter().cloned());
    let there = remote.list_authors(notes.repo(), &keys)?;

    let mut lines = vec![format!("from {}", remote.destination())];
    let (mut rows, mut failed) = (Vec::new(), false);
    for (key, pulled) in notes.pull(&remote, &there, &keys, &accept) {
        let who = match trusted.iter().find(|(k, _)| *k == key) {
            Some((_, name)) => name.clone(),
            None if key == notes.key() => "you".into(),
            None => format!("{key} (UNTRUSTED)"),
        };
        let (word, said) = match &pulled {
            Pulled::UpToDate => ("up-to-date", "nothing new".to_string()),
            Pulled::New => ("new", "fetched for the first time".into()),
            Pulled::Updated => ("updated", "fetched".into()),
            Pulled::Replaced => ("replaced", "fetched, in the place of what was here".into()),
            Pulled::Missing => ("missing", "has no facts there".into()),
            Pulled::WentBack(gone) => (
                "went-back",
                format!(
                    "NOT fetched: what the remote had before is gone or older now: {}. That happens when somebody brings back an old state, and when the author replaced the facts there. Ask, and then add --accept-rewrite {key}",
                    gone.join(", ")
                ),
            ),
            Pulled::Failed(why) => ("failed", format!("NOT fetched: {why}")),
        };
        // Nobody misses facts that the user never sent.
        if key != notes.key() || word != "missing" {
            lines.push(format!("{who}: {said}"));
        }
        let bad = ["went-back", "failed"].contains(&word);
        failed |= bad;
        if key == notes.key() && !bad && word != "missing" && notes.take_own(remote.name())? {
            lines.push("your facts from another machine were added to the shared ones here".into());
        }
        let unused = if bad || word == "missing" { 0 } else { notes.unused(remote.name(), &key)? };
        if unused > 0 {
            let stay = if key == notes.key() { "they stay at the remote, also when you push" } else { "they are kept and not used" };
            lines.push(format!("{who}: {unused} fact(s) are about a history that no branch or tag here has; {stay}"));
        }
        let name = trusted.iter().find(|(k, _)| *k == key).map(|(_, name)| name);
        let gone = if let Pulled::WentBack(gone) = &pulled { gone.as_slice() } else { &[] };
        rows.push(json!({ "key": key, "name": name, "own": key == notes.key(), "trusted": known(&key), "result": word, "gone": gone, "unused": unused }));
    }
    let unknown: Vec<&str> = there.found.iter().map(|(key, _)| key.as_str()).filter(|key| record::is_key(key) && !known(key)).collect();
    if !unknown.is_empty() {
        lines.push(format!("{} author(s) there are not trusted in this project, and no fact of theirs is used:", unknown.len()));
        lines.extend(unknown.iter().take(MAX_KEYS).map(|key| format!("  {key}")));
        if unknown.len() > MAX_KEYS {
            lines.push(format!("  and {} more, which --json lists", unknown.len() - MAX_KEYS));
        }
        lines.push(format!("to read one: chennai memory pull {name} --from KEY, then chennai memory list --untrusted --author KEY"));
        lines.push("to trust one, after its owner told you the key: chennai memory trust KEY --name NAME".into());
    }
    let left = there.malformed + there.beyond;
    if left > 0 {
        lines.push(format!("{left} more ref(s) there were not looked at"));
    }
    let json = json!({ "source": remote.destination(), "authors": rows, "unknown": unknown, "not_looked_at": left });
    Ok(Said { text: lines.join("\n"), json, failed })
}

fn authors(notes: &NoteStore) -> Result<Said, Problem> {
    let list = load_trust().unwrap_or_default();
    let here = notes.trusted_here(&list);
    let fetched = notes.fetched()?;
    let counts = |key: &str| notes.view().map(|v| v.facts.iter().filter(|f| f.record.key() == key).count());
    let mut lines = vec![format!("your key, for others to trust: {}", notes.key())];
    let mut rows = Vec::new();
    for person in list.list() {
        let is_here = here.iter().any(|(key, _)| *key == person.key);
        let place = match (is_here, &person.roots) {
            (true, None) => "trusted in every project",
            (true, Some(_)) => "trusted in this project",
            (false, _) => "trusted in other projects only",
        };
        let count = counts(&person.key)?;
        lines.push(format!("{}: {}, {place}, {count} fact(s) here", person.name, person.key));
        rows.push(json!({ "key": person.key, "name": person.name, "trusted": is_here, "everywhere": person.roots.is_none(), "facts": count }));
    }
    let others = fetched.iter().filter(|key| *key != notes.key() && !list.list().iter().any(|p| p.key == **key));
    for key in others {
        lines.push(format!("UNTRUSTED: {key}, fetched"));
        rows.push(json!({ "key": key, "name": null, "trusted": false, "everywhere": false }));
    }
    Ok(Said::new(lines.join("\n"), json!({ "own": notes.key(), "authors": rows })))
}

fn trust_file() -> Result<TrustFile, Problem> {
    TrustFile::of_user().ok_or_else(|| Problem::Plain("there is no folder of yours for the list of trusted people".into()))
}

fn trust(notes: &NoteStore, key: &str, name: Option<&str>, everywhere: bool) -> Result<String, Problem> {
    let name = name.ok_or_else(|| Problem::Plain("trust needs --name with what you call this person".into()))?;
    if key == notes.key() {
        return Err(Problem::Plain("this is your own key, which is always trusted".into()));
    }
    let roots = notes.roots().unwrap_or_default();
    let person = trust_file()?.trust(key, name, (!everywhere).then_some(roots.as_slice()))?;
    let place = if person.roots.is_none() { "every project" } else { "this project" };
    Ok(format!(
        "{} is trusted in {place}: facts signed with this key are given to your agent as hints. `chennai memory distrust {key}` ends that",
        person.name
    ))
}

fn distrust(who: &str) -> Result<String, Problem> {
    let file = trust_file()?;
    let list = file.load()?;
    let person = list.list().iter().find(|p| p.key == who || p.name.to_lowercase() == who.to_lowercase());
    let Some(key) = person.map(|p| p.key.as_str()).or(Some(who).filter(|who| record::is_key(who))) else {
        return Err(Problem::Plain("nobody of this name is trusted".into()));
    };
    match file.distrust(key)? {
        true => Ok(format!("{} is no longer trusted, in any project", person.map_or(who, |p| p.name.as_str()))),
        false => Err(Problem::Plain("this key is not on the list of trusted people".into())),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_no_is_an_error() {
        assert!(super::answered("push", true).is_ok());
        assert!(super::answered("push", false).unwrap_err().to_string().contains("did not agree"));
    }
}
