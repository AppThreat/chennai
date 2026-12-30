//! Sharing facts, sending them and taking those of others.

use super::*;

impl There {
    /// Whether this very line is at the remote.
    pub fn has(&self, record: &Record) -> bool {
        self.records.iter().any(|r| r.line() == record.line())
    }
}

impl NoteStore {
    /// Sign private facts again as shared ones, just as they were shown to the user. Returns how many
    /// are new or say something else than before.
    ///
    /// The hash of a file that git does not track goes out of them. Somebody could try what is in a
    /// file such as `.env` until the hash fits.
    pub fn share(&self, facts: &[Record]) -> Result<usize, Problem> {
        let hashed = facts.iter().flat_map(|f| &f.payload().refs).filter(|r| r.sha256.is_some());
        let tracked = self.tracked(&hashed.map(|r| r.path.as_str()).collect());
        let mut count = 0;
        self.change(Audience::Shared, false, |shared| {
            let held = current(shared);
            let mut new = Vec::new();
            for fact in facts {
                let there = |r: &&Record| r.payload().id() == fact.payload().id();
                let clean = |r: &Record| r.payload().refs.iter().all(|f| f.sha256.is_none() || tracked.contains(&f.path));
                if held.iter().find(there).is_some_and(|r| says_the_same(r.payload(), fact.payload()) && clean(r)) {
                    continue;
                }
                let mut draft = Draft::clone(fact.payload());
                (draft.audience, draft.rev, draft.updated) = (Audience::Shared, next_rev(shared, &draft.name), now());
                for file in draft.refs.iter_mut().filter(|file| !tracked.contains(&file.path)) {
                    file.sha256 = None;
                }
                new.push(self.sign(draft)?);
            }
            count = new.len();
            Ok(new)
        })?;
        Ok(count)
    }

    /// The own shared records that the user is asked to send. Those about a history that is not here go
    /// along in [`There::kept`].
    pub fn to_send(&self) -> Result<Vec<Record>, Problem> {
        Ok(self.of_this_project(&self.own(Audience::Shared)?))
    }

    /// Whether all of the own shared ref was read, so that it can be sent.
    pub fn can_send(&self) -> Result<(), Problem> {
        match self.own_read(Audience::Shared)?.later {
            true => Err(Problem::Plain("a later chennai wrote some of the shared facts; use it to send them".into())),
            false => Ok(()),
        }
    }

    /// What was sent to `remote` last, or fetched from there.
    pub fn sent_before(&self, remote: &str) -> Result<Vec<Record>, Problem> {
        let name = RefName::remote(remote, &self.key)?;
        match self.repo.tip(&name)? {
            Some(tip) => Ok(self.read_ref(&name, &tip, Audience::Shared)?.records.clone()),
            None => Ok(Vec::new()),
        }
    }

    /// Look at the own facts at the remote, to compare them with `shared`, those of [`Self::to_send`].
    pub fn look_there(&self, remote: &Remote, shared: &[Record]) -> Result<There, Problem> {
        let there = remote.look(&self.repo, &self.key)?;
        let read = match there.notes {
            Ok(notes) => read(&notes, &self.key, Audience::Shared),
            Err(why) => {
                let kept = self.own(Audience::Shared)?.into_iter().filter(|r| !shared.contains(r)).collect();
                return Ok(There { tip: there.tip, kept, unread: Some(why.to_string()), ..There::default() });
            }
        };
        let unread = match (read.later, read.cut) {
            (true, _) => Some("a later chennai wrote some of them".to_string()),
            (_, true) => Some("there is more than is read".to_string()),
            _ => None,
        };
        // Others can put lines there that the user signed for another project. They are no reason to wait,
        // and cannot be told from facts about a branch that is not here, which must not get lost.
        let (mut here, mut elsewhere) = (Vec::new(), Vec::new());
        for (record, known) in read.records.iter().zip(self.is_known_here(&read.records)) {
            let known = known || shared.iter().any(|r| r.payload().id() == record.payload().id());
            if known { here.push(record.clone()) } else { elsewhere.push(record.clone()) }
        }
        let own: Vec<Record> = self.own(Audience::Shared)?.into_iter().filter(|r| !shared.contains(r)).collect();
        let mut kept = union(&own, &elsewhere);
        let mut unread = unread;
        if notes_of(&[shared, &kept].concat()).values().any(|note| note.len() > record::MAX_NOTE) {
            unread = unread.or(Some("facts about another history leave no room for yours".into()));
            kept = own;
        }
        let ahead = union(shared, &here).into_iter().filter(|r| !shared.contains(r));
        let ahead: BTreeSet<String> = ahead.map(|r| r.payload().name.clone()).collect();
        Ok(There { tip: there.tip, records: read.records, kept, ahead: ahead.into_iter().collect(), unread })
    }

    /// Send `shared` as the user was shown them, in the place of what is `there`. The user has agreed to
    /// lose what is ahead or unread there. Only these lines and those that are kept there can go out, and
    /// nothing of the repository.
    pub fn push(&self, remote: &Remote, shared: &[Record], there: &There) -> Result<Sent, Problem> {
        self.can_send()?;
        // Nobody has to be told to forget what was never sent.
        let before = self.sent_before(remote.name())?;
        let known = |r: &Record| there.records.iter().chain(&before).any(|o| o.payload().id() == r.payload().id());
        let records: Vec<Record> = shared.iter().chain(&there.kept).filter(|r| r.payload().op == Op::Set || known(r)).cloned().collect();
        // In one order on every machine, so that the same facts make the same commit.
        let notes = notes_of(&union(&records, &[]));
        let sent = match remote.push(&self.repo, &self.key, &notes, there.tip.as_ref())? {
            Pushed::UpToDate => Sent::UpToDate,
            Pushed::Sent => Sent::Sent,
            Pushed::Moved => return Ok(Sent::Moved),
            Pushed::Rejected(why) => return Ok(Sent::Rejected(why)),
        };
        let name = RefName::remote(remote.name(), &self.key)?;
        self.repo.keep(&name, self.repo.tip(&name)?.as_ref(), &notes)?;
        Ok(sent)
    }

    /// Fetch the facts of `keys` that `there` has. What is not signed by its author stays away, and so
    /// does a state in which something is missing that was there before, unless the key is in `accept`:
    /// whoever can write to the remote could bring back what was forgotten.
    pub fn pull(&self, remote: &Remote, there: &Authors, keys: &BTreeSet<String>, accept: &BTreeSet<String>) -> Vec<(String, Pulled)> {
        let mut results = BTreeMap::new();
        let mut wanted = Vec::new();
        for key in keys {
            let tip = RefName::remote(remote.name(), key).and_then(|name| self.repo.tip(&name));
            let at = there.found.iter().find(|(found, _)| found == key).map(|(_, tip)| tip);
            match (tip, at) {
                (Err(why), _) => drop(results.insert(key.clone(), Pulled::Failed(why))),
                (Ok(Some(here)), Some(there)) if here == *there => drop(results.insert(key.clone(), Pulled::UpToDate)),
                (Ok(None), None) => drop(results.insert(key.clone(), Pulled::Missing)),
                // The own ones are sent again with the next push.
                (Ok(_), None) if *key == self.key => drop(results.insert(key.clone(), Pulled::Missing)),
                (Ok(tip), None) => {
                    let taken = self.take(remote, key, tip.as_ref(), &Notes::default(), accept.contains(key));
                    results.insert(key.clone(), taken.unwrap_or_else(Pulled::Failed));
                }
                (Ok(tip), Some(_)) => wanted.push((key, tip)),
            }
        }
        let asked: Vec<&str> = wanted.iter().map(|(key, _)| key.as_str()).collect();
        for ((key, tip), notes) in wanted.iter().zip(remote.fetch(&self.repo, &asked)) {
            let taken = notes.and_then(|notes| self.take(remote, key, tip.as_ref(), &notes, accept.contains(*key)));
            results.insert((*key).clone(), taken.unwrap_or_else(Pulled::Failed));
        }
        results.into_iter().collect()
    }

    /// Keep what the remote has of `key` now, when nothing that was known is missing in it.
    pub(super) fn take(&self, remote: &Remote, key: &str, tip: Option<&Oid>, notes: &Notes, accept: bool) -> Result<Pulled, Error> {
        let name = RefName::remote(remote.name(), key)?;
        let known = match tip.map(|tip| self.repo.read_commit(tip)).transpose() {
            Ok(notes) => notes.map(|notes| read(&notes, key, Audience::Shared).records).unwrap_or_default(),
            // What cannot be read cannot be compared, and is only given up on request.
            Err(_) if accept => Vec::new(),
            Err(why) => return Err(why),
        };
        // A line that somebody copied from another project may go again without a word.
        let known = self.of_this_project(&known);
        let new = read(notes, key, Audience::Shared);
        if new.later {
            self.note(format!("a later chennai wrote some of the facts of {key} at {}, which are not read", remote.name()));
        }
        let same = |r: &Record, old: &Record| r.payload().id() == old.payload().id();
        let is_there = |old: &Record| new.records.iter().any(|r| same(r, old) && r.payload().rev >= old.payload().rev);
        let gone: BTreeSet<String> = known.iter().filter(|old| !is_there(old)).map(|r| r.payload().name.clone()).collect();
        if !gone.is_empty() && !accept {
            return Ok(Pulled::WentBack(gone.into_iter().collect()));
        }
        if tip.is_none() && new.records.is_empty() {
            return Ok(Pulled::Missing);
        }
        let kept = self.repo.keep(&name, tip, &notes_of(&new.records))?;
        Ok(match tip {
            None => Pulled::New,
            Some(old) if *old == kept => Pulled::UpToDate,
            Some(_) if gone.is_empty() => Pulled::Updated,
            Some(_) => Pulled::Replaced,
        })
    }

    /// How many facts of `key`, as fetched from `remote`, are about a history that no branch or tag here
    /// has. They are kept as they were fetched and are not used.
    pub fn unused(&self, remote: &str, key: &str) -> Result<usize, Problem> {
        let name = RefName::remote(remote, key)?;
        let Some(tip) = self.repo.tip(&name)? else { return Ok(0) };
        let read = self.read_ref(&name, &tip, Audience::Shared)?;
        let known = self.is_known_here(&read.records);
        Ok(read.records.iter().zip(known).filter(|(r, known)| r.payload().op == Op::Set && !known).count())
    }

    /// Take in what was fetched of the own shared facts, which another machine of the user sent.
    /// Returns whether there was anything new. One about a history that is not here stays at the remote:
    /// somebody can have copied it there from another project, and it must not go on from here.
    pub fn take_own(&self, remote: &str) -> Result<bool, Problem> {
        let theirs = self.sent_before(remote)?;
        let known = self.is_known_here(&theirs);
        self.change(Audience::Shared, false, |own| {
            let mine = |r: &Record| own.iter().any(|o| o.payload().id() == r.payload().id());
            let theirs: Vec<Record> = theirs.iter().zip(&known).filter(|(r, known)| **known || mine(r)).map(|(r, _)| r.clone()).collect();
            let all = union(own, &theirs);
            Ok(all.into_iter().filter(|r| !own.iter().any(|o| o.line() == r.line())).collect())
        })
    }
}
