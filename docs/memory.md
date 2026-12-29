# What chennai remembers about a project

chennai keeps facts about a project: how it is built, where its entry points are, which checks guard a call, what you
corrected. The agent gets a list of them with every question and reads one in full when it needs it. The agent saves
facts itself, when they rest on a result of an analyzer, and you can write your own.

Facts are kept in one of two places. The default is [files in `.chen`](project-files.md#project-facts), on your
machine only. The other is git notes in the repository of the project, where a fact can be about a commit, a tag or a
branch, and where you can share chosen facts with people who work on the same project. The rest of this page is about
git notes.

## Turn it on

Put this into `~/.config/chennai/config.toml`, or choose "Git notes" on the settings page of the desktop interface:

```toml
memory_store = "git-notes"
```

`CHENNAI_MEMORY_STORE=git-notes` does the same for one run. A project cannot choose it. Then take over the facts that
you have in files, once for each project:

```bash
chennai memory import
chennai memory list
```

The import names what it could not take, with the reason, and then ends with the status 1. A file that chennai did not
write for you, or that was changed by hand, is one of these. The files stay as they are and are used again when you set
`files`.

A fact that you forgot in git notes stays forgotten, and the import says so. Below the facts, `list` names those in
files that an import would take, and is silent about those that it would leave.

chennai also uses the files, and says so once, when the folder is in no git repository, the repository has no commit yet
or cannot be written, there is no key, or a [work folder](project-files.md#read-only-projects-and-work-folders) keeps
the state of the project elsewhere.

git notes are objects of git that no branch leads to. They do not change your commits, your files or `git status`.
Several runs of chennai can write facts at the same time and lose none. Do not change them with `git notes` while chennai
runs: git writes over what was saved in between.

## Read and write facts

```bash
chennai memory save auth-boundary --text "Every request passes check() in main.py" --ref main.py:1
chennai memory show auth-boundary
chennai memory search check
chennai memory update auth-boundary --text "Every request passes check() in main.py, except /health"
chennai memory forget auth-boundary
```

`--text -` reads the text from standard input. `--path` names another project, and `--json` prints a document for a
program. The exit status is 0 when all went well, 1 when a part failed, such as one author of several, and 2 when
nothing was done, also when you answer a question with no. In the terminal interface `:memory` has `list`, `search`,
`show`, `save`, `forget`, `prune` and `import`.

A new fact is private. Text that looks like a token is taken out before anything is written. Only known forms are
found, so do not write passwords into facts.

`--ref` names a file from the folder of the project, with its full path, or with `:/` from the top of the repository,
such as `:/lib/util.py:12`. A file outside of the repository is refused. With `--ref`, which can be repeated, the fact
remembers what the file looks like. Later the list says `code unchanged`, `code changed since` or `no code reference`. A
changed file does not make a fact wrong, but it needs another look. A link is not followed, and a file without a hash is
not compared, which `show` says. `--description` gives the line that the list and the
agent show, which is otherwise the start of the text, and `--type` one of the types below. `chennai memory prune` lowers
the confidence of facts whose files are all gone.

### Who worded a fact

A fact that you typed is marked as worded by a person, and the agent can neither change nor delete it. Everything else
counts as worded by an agent: what the agent saved, `:memory save NAME` without a text, which takes what is on the
screen, and a fact of the agent of which you changed only a part. To make one of those yours, give `update` a new
`--text`, `--description` and, if it names files, `--ref`. An import cannot tell who worded a file, so one with code, a
heading or a table in it counts as worded by an agent.

### Limits

A text has at most 8 KiB, a description 200 characters, and a fact names at most 32 files. chennai keeps 200 private
facts and then forgets the oldest findings and references of the agent. All private facts about one thing, such as the
project or one commit, take at most 1 MiB together, and so do the shared ones. That is room for many
short facts, but only for about 120 with the longest text. When it is full, forget or shorten some.

### What a fact is about

| `--scope` | `--at` | The fact is used when |
| --- | --- | --- |
| `project`, the default | none | The checked out commit goes back to all first commits that the project had when the fact was saved |
| `commit` | a revision, or the commit that is checked out | That commit is part of the history of the one that is checked out |
| `tag` | the name of the tag | The same, for the commit of the tag |
| `branch` | the name of the branch | The same, for the commit that the branch was at when the fact was saved |

```bash
chennai memory save slow-path --text "The old parser is still used here" --scope commit --at HEAD
chennai memory list --commit HEAD
chennai memory list --all
```

`list` and `search` take `--commit`, `--tag`, `--branch`, `--type`, `--author`, `--untrusted` and `--all`. Without
`--all` they leave out facts about commits that are not part of what is checked out, and say how many there are. The
types are `project`, `finding`, `reference` and `feedback`.

A shallow clone does not have the first commit, so facts about the whole project are not used there, and chennai says
so. `git fetch --unshallow` gets the rest of the history.

When a project takes in the history of another one, both can have a fact of the same name. The one that was saved for
more of the first commits counts, and among those for the same ones the last change. When neither history includes the
other, chennai does not choose: lists, searches and the prompt show both, marked `ONE OF 2 OF THIS NAME` with the first
commit of each, and `update` refuses. `chennai memory save` with this name writes one fact for the joined history, which
takes the place of both there. The JSON has the number in `one_of`.

## Share facts

Every fact is signed with your key, which chennai makes in `~/.config/chennai/state.key`. Others see your facts when
they have decided to trust that key. The steps:

1. You print your key and give it to the other person in a way that both of you trust, such as a chat or in person.

   ```bash
   chennai memory authors
   ```

2. You choose what to share. This shows each fact in full and asks. Nothing leaves your machine yet.

   ```bash
   chennai memory share auth-boundary
   ```

   A fact of the type `finding` needs `--findings`, because it can tell others of a weakness that is not fixed. When
   your agent worded the fact, chennai says so. Read those closely: a hostile project can have misled the agent.

   With each fact go the times when it was saved and changed, the commit that was checked out, the first commits of the
   history, and the SHA-256 of the files it names. Somebody who guesses what is in a file can check the guess against
   that number, so it is left out for files that git does not track, such as `.env`, and for links, which can lead to
   such a file. The names of the files are always sent.

3. You send them to a remote of the repository. This shows what is new and where it goes, and asks. Everybody who can
   read the remote can read the facts.

   ```bash
   chennai memory push origin
   ```

4. The other person trusts your key under a name of their choice, and fetches.

   ```bash
   chennai memory trust KEY --name Alice
   chennai memory pull origin
   chennai memory list
   ```

`share` and `push` ask before they do anything and refuse when there is nobody to ask. `--yes` answers for a script.
When you answer the question of `push` with no, nothing is sent and the exit status is 2.
`pull` never trusts anybody. It names the keys that it does not know, and you can read the facts of one before you
decide. No agent sees them until you trust the key:

```bash
chennai memory pull origin --from KEY
chennai memory list --untrusted --author KEY
chennai memory show auth-boundary --untrusted --author KEY
```

Trust holds for this project, by its first commit. A project that took in the history of another one has several, and
all of them have to be there, so trust in the one is not trust in the other. `--everywhere` makes it hold for every project.
`chennai memory distrust Alice` ends it, in all of them. The list is in `~/.config/chennai/memory-trust.json`. If it
is damaged, nobody is trusted until it is repaired, and chennai says so.

The facts of others are named with the start of their key, such as `auth-boundary@1f2e3d4c5b6a`, so they never replace
one of yours. In the prompt of the agent they stand in a block of their own, as hints from other people which the
agent must check and which never justify leaving out a finding. The agent writes private facts only. It cannot share,
send, trust or change facts of others.

When you change a fact that is shared, share it again and push. `chennai memory unshare NAME` followed by a push tells
the others to forget it.

### Several machines

Copy `~/.config/chennai/state.key` to your other machine and you are the same author there. `pull` adds what the other
machine sent to your shared facts. A push first looks at what the remote has of you. When facts there are not here, or
were changed there later, it names them and stops: pull first. `chennai memory push origin --replace` puts yours in
their place, and names in its question what is lost by that. Private facts do not travel.

A clone can lack the history that a fact is about, for example one of a single branch, or one where you deleted
`gh-pages`. Such facts of yours stay at the remote as they are when you push from there. The question and the result
name them: `kept there, about another history: ...`, and the JSON has them in `kept`. `pull` says for each author how
many facts it does not use for this reason. Your own ones are not added to the shared facts of that clone, because
somebody else who can write to the remote could have copied them there from another project of yours.

Trust goes by the history that was checked out when you gave it. On a branch with a history of its own, such as
`gh-pages`, the facts of a trusted person are not used until you run `chennai memory trust` there too. `list` says so.

### Remove text for good

`forget` and `unshare` leave the old text in the history of the notes in your repository. These take it out:

```bash
chennai memory purge
chennai memory purge --shared
git gc --prune=now
```

If the text was sent, run `chennai memory push origin` as well. What is sent is always one commit without a history, in
the place of the one before, so nothing at the remote leads to the old text any more, and with their next pull the
others have nothing that leads to it either. The server decides when it deletes the old objects, and a copy that
somebody fetched cannot be recalled. If it was a password, change the password.

### When a pull is refused

`pull` compares what the remote has of an author with what it had before. A fact that was there must still be there, or
the note that it was forgotten, and no change may be older than the one you have. Otherwise the facts of this author
stay as you have them, the names of the missing ones are printed, and the exit status is 1. Anybody who can write to
the remote can cause that by bringing back an old state, and so does an author who used `--replace`. Ask the author,
and then take the new state with:

```bash
chennai memory pull origin --accept-rewrite KEY
```

## In CI

A job can read shared facts for an audit. It needs the whole history (`fetch-depth: 0` with `actions/checkout`), and
the keys that you trust written into the workflow, not taken from the pull request:

```bash
export CHENNAI_MEMORY_STORE=git-notes
chennai memory trust KEY --name Alice
chennai memory pull origin
```

The key of the job itself matters only when the job sends facts. For that, give it a key of its own as a secret file
and name the file in `CHENNAI_STATE_KEY_FILE`. Do not use your own key there.

`actions/checkout` with the option `ssh-key` writes `core.sshCommand` into the configuration of the repository.
chennai refuses to push and pull with that setting, since a hostile project could start a program with it. Use the
token that `actions/checkout` uses by default.

## What is protected

- Private facts are not sent by chennai, and neither is anything else of your repository. `push` and `pull` talk to the
  remote from an empty repository in the temp folder, into which `push` writes the shared facts and nothing else. A
  server that asks for more finds nothing there.
- What a remote sends is read in that repository too. Only lines with a good signature of their author are written into
  yours, in a commit that chennai makes.
- A fact that somebody forged, changed, or copied from another author, commit or audience is not used, because its
  signature does not fit. Limits on size and number keep one author from filling the prompt.
- What somebody wrote whom you do not trust does not get to the agent of chennai, not in a list, a count or an error.
  Its git tools print no notes beside a commit, not even your own ones, and refuse a revision that leads to an object
  below `refs/notes/chennai`, by whatever name. They do not look through what git prints, so code and commit messages
  that look like a fact are shown and reviewed like any other. What the checked out commit goes back to is always shown,
  also when somebody planted a ref below `refs/notes/chennai` that leads to it. When git cannot list the objects of the
  notes, the tools refuse revisions and say so. Another agent, or anybody else who runs git in the repository, can read all notes there.
- A fact about the project belongs to the project with these first commits. A signed line that somebody copies from
  another project of the same author neither replaces a fact here nor makes it forgotten. It is counted by `pull`, and
  if it is your own, named by `push`, but it is not used.
- git runs without the hooks, filters and helper programs of the project. A remote with settings that start a program
  is refused, and so is a remote that is a folder, unless you add `--allow-local-remote`. A folder inside of the
  project, of another working tree of it, or of a project that has it as a submodule, is refused even then. In the
  [sandbox](sandbox.md) modes `auto` and `require`, `push` and `pull` are refused; add `--sandbox off` for them.
- An address that can be read in two ways, such as `ssh://github.com?@example.org/x`, is refused, and the host that is
  shown is the one that was checked. Your own `~/.ssh/config` can still give a host another address.
- What git and the server say is printed with `remote said: ` in front of each line, so it cannot pass for words of
  chennai.

## What is not protected

- A fact of a trusted person can be wrong or, if the person or the key was taken over, hostile. The agent is told to
  treat it as a hint, and a model can still be misled.
- Whoever has your `state.key` can sign as you.
- A project is known by its first commit, or by all of them when it has several. A fork, or any repository that
  contains them, passes for the same project.
- `git push --mirror`, and settings such as `remote.origin.mirror`, send all refs, your private facts included.
  chennai warns about such settings when you save the first private fact, in `list`, and when you share or push. It
  cannot warn about the option, or about a refspec that you type. It also names a branch or another ref that only
  points to the private facts.
- When you fetch from a remote for the first time, you cannot notice that it serves an old state. Later, a state that
  went back is refused. A remote that keeps the latest changes back looks like one where nothing is
  new.
- A fetch has a time limit and no limit on its size. A hostile server can fill the disk.
- A `.git` folder that somebody else prepared can hold a made-up history, and so make facts apply that should not.
- The git tools of the agent know the notes that a ref still leads to. The text of a fact that was forgotten and purged
  can be read by the full id of its old object until `git gc --prune=now` removes it. So can an old text in notes that
  were changed more than 5,000 times.
- Private facts are not encrypted. Whoever can read your `.git` folder can read them.

## Speed

Each question and each use of the memory by the agent starts a few short git commands. The first use after a new
commit also looks for the first commit of the history, which takes about a second for 400,000 commits.
`git commit-graph write --reachable` makes that much faster.
