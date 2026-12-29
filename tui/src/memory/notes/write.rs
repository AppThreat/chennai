//! Changing the facts of the user.

use super::*;

impl NoteStore {
    /// Add the records that `edit` makes of the own ones to a ref, or with `afresh` write all of it
    /// again without what is out of date.
    ///
    /// Nothing is written when a part of the ref could not be read, because a later change could be in
    /// it. Lines that are no records stay in the notes as they are, those of a later chennai among
    /// them. Only writing afresh drops them, and keeps those of a later chennai even then.
    pub(super) fn change(
        &self,
        audience: Audience,
        afresh: bool,
        mut edit: impl FnMut(&[Record]) -> Result<Vec<Record>, String>,
    ) -> Result<bool, Problem> {
        let name = self.own_ref(audience)?;
        let unread = || {
            Err(format!(
                "a part of {name} cannot be read, so nothing is written to it. Look at it with `git log -p {name}`; \
                 `git update-ref -d {name}` starts anew"
            ))
        };
        let work = |old: &Notes| -> Result<NoteMap, String> {
            if old.skipped.large + old.skipped.beyond > 0 {
                return unread();
            }
            let mut checks = Checks::default();
            let mut there: BTreeMap<&Oid, Vec<Record>> = BTreeMap::new();
            for (object, note) in &old.notes {
                let parsed = parse_note(&String::from_utf8_lossy(note), &self.key, audience, object.as_str(), &mut checks);
                if parsed.refused.last() == Some(&Refusal::Stopped) || note.len() > record::MAX_NOTE {
                    return unread();
                }
                there.insert(object, parsed.records);
            }
            let all = union(&there.values().flatten().cloned().collect::<Vec<_>>(), &[]);
            let new = edit(&all)?;
            let touched: BTreeSet<Oid> = match afresh {
                true => old.notes.keys().cloned().collect(),
                false => new.iter().filter_map(|r| Oid::parse(&r.payload().object)).collect(),
            };
            let mut notes = old.notes.clone();
            for object in touched {
                let before = there.get(&object).map(Vec::as_slice).unwrap_or_default();
                let added: Vec<Record> = new.iter().filter(|r| r.payload().object == object.as_str()).cloned().collect();
                let mut records = purged(&union(before, &added));
                if audience == Audience::Private {
                    drop_oldest_forgotten(&mut records);
                }
                let mut note: Vec<u8> = records.iter().flat_map(|r| format!("{}\n", r.line()).into_bytes()).collect();
                let raw = old.notes.get(&object).map(Vec::as_slice).unwrap_or_default();
                for line in other_lines(raw, before) {
                    if !afresh || self.is_later(line, audience, &object) {
                        note.extend_from_slice(line);
                        note.push(b'\n');
                    }
                }
                if note.len() > record::MAX_NOTE {
                    let about = added.first().map_or_else(|| "one commit".into(), |r| about(r.payload()));
                    return Err(format!(
                        "there is no more room for facts about {about}: they would take {} KiB, and git notes hold {} KiB of them. \
                         Forget or shorten some",
                        note.len().div_ceil(1024),
                        record::MAX_NOTE / 1024
                    ));
                }
                match note.is_empty() {
                    true => notes.remove(&object),
                    false => notes.insert(object, note),
                };
            }
            Ok(notes)
        };
        let written = if afresh { self.repo.purge(&name, work)? } else { self.repo.update(&name, work)? };
        Ok(written.changed)
    }

    /// Whether a later chennai wrote this line.
    pub(super) fn is_later(&self, line: &[u8], audience: Audience, object: &Oid) -> bool {
        let parsed = parse_note(&String::from_utf8_lossy(line), &self.key, audience, object.as_str(), &mut Checks::default());
        parsed.refused.contains(&Refusal::Version)
    }

    /// Sign a fact, and read it back as others will.
    pub(super) fn sign(&self, draft: Draft) -> Result<Record, String> {
        let payload = Payload::new(draft)?;
        let line = self.signer.sign(&payload)?;
        let parsed = parse_note(&line, &self.key, payload.audience, &payload.object, &mut Checks::default());
        parsed.records.into_iter().next().ok_or_else(|| "the fact cannot be read back".into())
    }

    pub(super) fn spot(&self, place: &Place) -> Result<Option<Spot>, Problem> {
        let shallow = "a shallow clone does not tell which project this is, so a fact can only be about a commit, a tag or a branch here";
        let missing = |what: &str, name: &str| Problem::Plain(format!("there is no {what} '{name}'"));
        let (scope, anchor, label) = match place {
            Place::Same => return Ok(None),
            Place::At(spot) => return Ok(Some(spot.clone())),
            Place::Project if self.repo.is_shallow() => return Err(Problem::Plain(shallow.into())),
            Place::Project => {
                return Ok(Some(Spot { scope: Scope::Project, object: self.repo.empty_tree().to_string(), label: None, root: None }));
            }
            Place::Commit(None) => {
                return Ok(Some(Spot { scope: Scope::Commit, object: self.repo.checked_out().to_string(), label: None, root: None }));
            }
            Place::Commit(Some(rev)) => (Scope::Commit, self.repo.resolve_commit(rev)?.ok_or_else(|| missing("commit", rev))?, None),
            Place::Branch(name) => {
                (Scope::Branch, self.repo.resolve_branch(name)?.ok_or_else(|| missing("branch", name))?, Some(name.clone()))
            }
            Place::Tag(name) => (Scope::Tag, self.repo.resolve_tag(name)?.ok_or_else(|| missing("tag", name))?, Some(name.clone())),
        };
        Ok(Some(Spot { scope, object: anchor.object.to_string(), label, root: None }))
    }

    /// `path` or `path:line`, as [`Self::place_of`] writes it or with the full path of the project, as
    /// the file from the top of the repository.
    ///
    /// A path that leads out of the repository is an error, because it means nothing to others and can
    /// tell the name of a user.
    pub(super) fn file(&self, files: &mut Option<Files>, text: &str) -> Result<FileRef, String> {
        let text = text.trim();
        let outside = || format!("the file '{text}' is not in the repository of the project");
        let (from_top, rest) = text.strip_prefix(":/").map_or((false, text), |rest| (true, rest));
        // The colon of a drive on Windows is not the one before a line.
        let drive = if cfg!(windows) && rest.as_bytes().get(1) == Some(&b':') { 2 } else { 0 };
        let (path, line) = match rest[drive..].find(':') {
            Some(at) => (&rest[..drive + at], &rest[drive + at + 1..]),
            None => (rest, ""),
        };
        let line: String = line.chars().take_while(char::is_ascii_digit).collect();
        let line = line.parse().ok();
        let given = Path::new(path);
        let below = if given.is_absolute() {
            // The folder of a file without links, so that the path of the user leads to the same place as
            // that of git. A file that is a link stays the link.
            let real = given.parent().zip(given.file_name()).map(|(folder, name)| places::resolved(folder).join(name));
            let inside = |path: &Path| path.strip_prefix(self.repo.top()).map(Path::to_path_buf).ok();
            inside(given).or_else(|| real.as_deref().and_then(inside)).ok_or_else(outside)?
        } else if from_top || self.prefix.is_empty() {
            given.to_path_buf()
        } else {
            Path::new(&self.prefix).join(given)
        };
        let mut parts: Vec<String> = Vec::new();
        for part in below.components() {
            match part {
                Component::Normal(name) => parts.push(name.to_string_lossy().into_owned()),
                Component::CurDir => {}
                Component::ParentDir => drop(parts.pop().ok_or_else(outside)?),
                Component::RootDir | Component::Prefix(_) => return Err(outside()),
            }
        }
        if parts.is_empty() {
            return Err(outside());
        }
        let path = parts.join("/");
        Ok(match files {
            Some(files) => files.reference(&path, line),
            None => FileRef { path, line, sha256: None },
        })
    }

    /// Those of `paths` that git tracks. The others can be known to nobody else. A link is not one of
    /// them, since git tracks where it leads and not what is there.
    pub(super) fn tracked(&self, paths: &BTreeSet<&str>) -> BTreeSet<String> {
        if paths.is_empty() {
            return BTreeSet::new();
        }
        let args: Vec<&str> = ["ls-files", "-z", "--"].into_iter().chain(paths.iter().copied()).collect();
        // When git does not tell, none is.
        let listed = git_text(self.repo.top(), &args).unwrap_or_default();
        let plain = |path: &&str| !path.is_empty() && !record::leads_through_link(self.repo.top(), path);
        listed.split('\0').filter(plain).map(str::to_string).collect()
    }

    /// Why the agent may not change the fact `name`, when the user worded it.
    pub(super) fn refuse_words_of_user(&self, private: &[Record], name: &str) -> Result<(), String> {
        let shared = self.own(Audience::Shared).map_err(|e| e.to_string())?;
        let of_user = |r: &Record| r.payload().name == name && r.payload().origin == Origin::User;
        match current(private).iter().chain(&current(&shared)).any(of_user) {
            true => Err(format!(
                "Fact '{name}' is in the words of the user, so only the user can change it, \
                 with `chennai memory update` or `chennai memory forget` in a terminal. \
                 If you know better, save it under another name and tell the user"
            )),
            false => Ok(()),
        }
    }

    /// Save a private fact, or change the one of that name.
    pub fn save(&self, fact: NewFact) -> Result<Saved, Problem> {
        check_name(&fact.name)?;
        let name = record::name_of(&fact.name);
        let spot = self.spot(&fact.place)?;
        let private = self.own_ref(Audience::Private)?;
        let first = !self.refs.found.iter().any(|(name, _)| *name == private);
        let roots = self.roots().unwrap_or_default();
        let mut files = self.files();
        let given = fact.refs.iter().filter(|r| !r.trim().is_empty());
        let refs: Vec<FileRef> = given.map(|r| self.file(&mut files, r)).collect::<Result<_, _>>()?;
        let gone = |r: &&FileRef| !self.repo.top().join(&r.path).exists();
        let missing: Vec<String> = refs.iter().filter(gone).map(|r| self.place_of(r)).collect();
        let mut saved = Saved::default();
        let shared = current(&self.own(Audience::Shared)?);
        self.change(Audience::Private, false, |own| {
            if fact.by_agent {
                self.refuse_words_of_user(own, &name)?;
            }
            let held = current(own);
            let same: Vec<&Record> = held.iter().filter(|r| r.payload().name == name).collect();
            let same: Vec<&Record> = match &spot {
                Some(Spot { root: Some(root), object, .. }) => {
                    same.into_iter().filter(|r| r.payload().object == *object && r.payload().root == *root).collect()
                }
                Some(spot) if spot.scope != Scope::Project => same.into_iter().filter(|r| r.payload().object == spot.object).collect(),
                Some(_) => {
                    let same: Vec<&Record> = same.into_iter().filter(|r| r.payload().scope == Scope::Project).collect();
                    same.iter().zip(self.applying(&same)).filter(|(_, applies)| *applies).map(|(r, _)| *r).collect()
                }
                None => same.iter().zip(self.applying(&same)).filter(|(_, applies)| *applies).map(|(r, _)| *r).collect(),
            };
            let count = strongest(&same);
            // Where nothing tells which fact counts, the new one is about all of the history that is
            // here, and so takes the place of all of them. A shared one can be the other one.
            let several = matches!(spot, None | Some(Spot { scope: Scope::Project, root: None, .. })) && {
                let shared: Vec<&Record> = shared.iter().filter(|r| r.payload().name == name).collect();
                let here = shared.iter().zip(self.applying(&shared)).filter(|(_, applies)| *applies).map(|(r, _)| *r);
                strongest(&same.iter().copied().chain(here).collect::<Vec<_>>()).len() > 1
            };
            let old = count.first().filter(|_| !several).map(|at| same[*at]);
            let spot = match (&spot, old) {
                (Some(spot), Some(old)) if spot.scope == Scope::Project => Spot::of(old.payload()),
                (Some(spot), _) => spot.clone(),
                (None, Some(old)) => Spot::of(old.payload()),
                (None, None) => {
                    let place = if self.repo.is_shallow() { Place::Commit(None) } else { Place::Project };
                    self.spot(&place).map_err(|e| e.to_string())?.ok_or("there is nothing to attach the fact to")?
                }
            };
            // They are compared with the files as they are now, since the fact is said again now.
            let mut all = refs.clone();
            for file in old.filter(|_| fact.keep_refs).map(|r| r.payload().refs.as_slice()).unwrap_or_default() {
                if !all.iter().any(|f| (&f.path, f.line) == (&file.path, file.line)) {
                    all.extend(files.as_mut().map(|files| files.reference(&file.path, file.line)));
                }
            }
            all.truncate(record::MAX_REFS.max(refs.len()));
            let draft = Draft {
                v: record::VERSION,
                rev: next_rev(own, &name),
                op: Op::Set,
                audience: Audience::Private,
                scope: spot.scope,
                label: spot.label,
                object: spot.object,
                root: spot.root.unwrap_or_else(|| roots.clone()),
                commit: self.repo.checked_out().to_string(),
                name: name.clone(),
                description: fact.description.clone(),
                fact_type: fact.fact_type,
                grounded_by: fact.grounded_by.clone(),
                confidence: fact.confidence.clone(),
                origin: fact.origin,
                refs: all,
                created: old.map_or_else(now, |old| old.payload().created.clone()),
                updated: now(),
                body: fact.body.clone(),
            };
            let record = self.sign(draft)?;
            let mark = "***redacted***";
            let count = |text: &str| text.matches(mark).count();
            saved = Saved {
                name: name.clone(),
                about: about(record.payload()),
                missing: missing.clone(),
                redacted: name != record::slug(&fact.name) || count(&record.payload().body) + count(&record.payload().description) > count(&fact.body) + count(&fact.description),
                ..Saved::default()
            };
            let (more, evicted) = self.evict(own, &record)?;
            saved.evicted = evicted;
            Ok([vec![record], more].concat())
        })?;
        if first {
            saved.exposing = crate::memory::remote::exposing(&self.repo).unwrap_or_default();
        }
        Ok(saved)
    }

    /// The records that forget the oldest facts of the agent, when there are too many with `new`.
    pub(super) fn evict(&self, own: &[Record], new: &Record) -> Result<(Vec<Record>, usize), String> {
        let held = current(&union(own, std::slice::from_ref(new)));
        let over = held.len().saturating_sub(MAX_OWN);
        let goes = |r: &&Record| {
            let kind = matches!(r.payload().fact_type, FactType::Finding | FactType::Reference);
            kind && r.payload().origin == Origin::Agent && r.line() != new.line()
        };
        let mut old: Vec<&Record> = held.iter().filter(goes).collect();
        old.sort_by(|a, b| a.payload().updated.cmp(&b.payload().updated));
        old.truncate(over);
        let count = old.len();
        // An older one of the same name that is about a part of the project would count again.
        let hidden = |r: &&Record| {
            let below = |g: &&Record| {
                g.payload().name == r.payload().name && g.payload().scope == Scope::Project && strongest(&[*g, *r]) == [0]
            };
            r.payload().scope == Scope::Project && !old.contains(r) && old.iter().any(below)
        };
        let hidden: Vec<&Record> = held.iter().filter(hidden).collect();
        let gone = old.into_iter().chain(hidden).map(|r| self.forgotten(own, r)).collect::<Result<_, _>>()?;
        Ok((gone, count))
    }

    /// The record that forgets `record`.
    pub(super) fn forgotten(&self, own: &[Record], record: &Record) -> Result<Record, String> {
        let rev = next_rev(own, &record.payload().name);
        self.sign(Draft { op: Op::Forget, rev, updated: now(), ..Draft::clone(record.payload()) })
    }

    /// Forget every own fact of this name and kind. Returns how many there were.
    pub fn forget(&self, name: &str, audience: Audience) -> Result<usize, Problem> {
        self.forget_all(name, audience, false)
    }

    /// Forget the private facts of this name for the agent, unless the user worded one.
    pub fn forget_for_agent(&self, name: &str) -> Result<usize, Problem> {
        self.forget_all(name, Audience::Private, true)
    }

    pub(super) fn forget_all(&self, name: &str, audience: Audience, by_agent: bool) -> Result<usize, Problem> {
        check_name(name)?;
        let name = record::name_of(name);
        let mut count = 0;
        self.change(audience, false, |own| {
            if by_agent {
                self.refuse_words_of_user(own, &name)?;
            }
            let gone = current(own).iter().filter(|r| r.payload().name == name).map(|r| self.forgotten(own, r)).collect::<Result<Vec<_>, _>>()?;
            count = gone.len();
            Ok(gone)
        })?;
        Ok(count)
    }

    /// Lower the confidence of the private facts of which no file is left. Returns how many.
    pub fn prune(&self) -> Result<usize, Problem> {
        let gone = |r: &Record| {
            let refs = &r.payload().refs;
            !refs.is_empty() && refs.iter().all(|f| !self.repo.top().join(&f.path).exists())
        };
        let mut count = 0;
        self.change(Audience::Private, false, |own| {
            let held = current(own);
            let held: Vec<&Record> = held.iter().filter(|r| r.payload().confidence.as_deref() != Some("low") && gone(r)).collect();
            let mut new = Vec::new();
            for (record, _) in held.iter().zip(self.applying(&held)).filter(|(_, applies)| *applies) {
                let mut draft = Draft::clone(record.payload());
                draft.rev = next_rev(own, &draft.name);
                (draft.confidence, draft.updated) = (Some("low".into()), now());
                new.push(self.sign(draft)?);
            }
            count = new.len();
            Ok(new)
        })?;
        Ok(count)
    }

    /// Write the ref of the private or shared facts again, without the text of what was forgotten.
    /// `false` when there is none.
    pub fn purge(&self, audience: Audience) -> Result<bool, Problem> {
        self.change(audience, true, |_| Ok(Vec::new()))
    }

    /// Take over the facts of the store of files that are not here yet.
    pub fn import(&self, files: &FactStore) -> Result<Imported, Problem> {
        self.take_files(files, true)
    }

    /// The names of the facts that [`Self::import`] would take now.
    pub fn to_import(&self, files: &FactStore) -> Result<Vec<String>, Problem> {
        Ok(self.take_files(files, false)?.taken)
    }

    fn take_files(&self, files: &FactStore, write: bool) -> Result<Imported, Problem> {
        let spot = self.spot(&if self.repo.is_shallow() { Place::Commit(None) } else { Place::Project })?;
        let spot = spot.ok_or_else(|| Problem::Plain("there is nothing to attach the facts to".into()))?;
        let own = self.of_this_project(&self.own(Audience::Private)?);
        let had = |own: &[Record], name: &str| own.iter().any(|r| r.payload().name == name);
        let mut facts = files.list();
        if !write {
            // Most are here already, and a list should not take long.
            facts.retain(|meta| !had(&own, &record::name_of(&meta.name)));
        }
        let facts: Vec<Fact> = facts.iter().filter_map(|meta| files.load(&meta.name)).collect();
        let roots = self.roots().unwrap_or_default();
        let commits: Vec<String> = facts.iter().map(|f| self.commit_of(f.commit.as_deref())).collect();
        let mut came = Imported::default();
        let mut choose = |own: &[Record]| {
            came = Imported::default();
            // A name that is only known from another project says nothing about this one.
            let here = self.of_this_project(own);
            let held = current(&here);
            let mut new: Vec<Record> = Vec::new();
            for (fact, commit) in facts.iter().zip(&commits) {
                let name = record::name_of(&fact.name);
                if record::was_secret(&fact.name) {
                    came.left.push((name, "the name looks like a secret; save it again under another one".into()));
                    continue;
                }
                if had(&here, &name) && !held.iter().any(|r| r.payload().name == name) {
                    came.forgotten.push(name);
                    continue;
                }
                let day = |day: &str| Some(format!("{day}T00:00:00Z")).filter(|t| record::is_time(t)).unwrap_or_else(now);
                let by_user = fact.grounded_by.as_deref() == Some("user") && !crate::memory::command::has_output(&fact.body);
                let refs = fact.source_refs.iter().filter(|r| !r.trim().is_empty()).map(|r| self.file(&mut None, r));
                let refs = match refs.collect::<Result<Vec<FileRef>, String>>() {
                    Ok(refs) => refs,
                    Err(why) => {
                        came.left.push((name, why));
                        continue;
                    }
                };
                let draft = Draft {
                    v: record::VERSION,
                    rev: next_rev(own, &name),
                    op: Op::Set,
                    audience: Audience::Private,
                    scope: spot.scope,
                    label: None,
                    object: spot.object.clone(),
                    root: roots.clone(),
                    commit: commit.clone(),
                    name: name.clone(),
                    description: description_of_file(fact),
                    fact_type: fact.fact_type,
                    grounded_by: fact.grounded_by.clone(),
                    confidence: fact.confidence.clone(),
                    origin: if by_user { Origin::User } else { Origin::Agent },
                    // How the files were then is not known.
                    refs,
                    created: day(&fact.created),
                    updated: day(&fact.updated),
                    body: fact.body.clone(),
                };
                let record = match self.sign(draft) {
                    Ok(record) => record,
                    Err(why) => {
                        came.left.push((name, why));
                        continue;
                    }
                };
                let words = |r: &Record| (r.payload().description.clone(), r.payload().body.clone());
                match held.iter().chain(&new).find(|r| r.payload().name == name) {
                    None => {
                        came.taken.push(name);
                        new.push(record);
                    }
                    Some(old) if words(old) == words(&record) => came.known.push(name),
                    Some(_) => came.left.push((name, "there is another fact of this name".into())),
                }
            }
            Ok(new)
        };
        if write {
            self.change(Audience::Private, false, choose)?;
        } else {
            choose(&own).map_err(Problem::Plain)?;
        }
        Ok(came)
    }

    /// The full id of a commit that the store of files has the start of, or else the one checked out.
    pub(super) fn commit_of(&self, short: Option<&str>) -> String {
        let hex = |s: &&str| s.len() >= 7 && s.bytes().all(|b| b.is_ascii_hexdigit());
        let found = short.filter(hex).and_then(|s| self.repo.resolve_commit(s).ok().flatten());
        found.map_or_else(|| self.repo.checked_out().to_string(), |anchor| anchor.commit.to_string())
    }
}
