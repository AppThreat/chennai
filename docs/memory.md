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
`files`. `list` names the facts that are only in files. chennai also uses the files, and says so once,
when the folder is in no git repository, the repository has no commit yet or cannot be written, there is no key, or a
[work folder](project-files.md#read-only-projects-and-work-folders) keeps the state of the project elsewhere.

git notes are objects of git that no branch leads to. They do not change your commits, your files or `git status`.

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
changed file does not make a fact wrong, but it needs another look. `--description` gives the line that the list and the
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
| `project`, the default | none | The checked out commit has the same first commit |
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
   that number, so it is left out for files that git does not track, such as `.env`. The names of the files are always
   sent.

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
`pull` never trusts anybody. It names the keys that it does not know, and you can read the facts of one before you
decide. No agent sees them until you trust the key:

```bash
chennai memory pull origin --from KEY
chennai memory list --untrusted --author KEY
chennai memory show auth-boundary --untrusted --author KEY
```

Trust holds for this project, by its first commit. `--everywhere` makes it hold for every project.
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
machine sent to your shared facts. When a push says that the remote has facts that are not here, pull first. Private
facts do not travel.

### Remove text for good

`forget` and `unshare` leave the old text in the history of the notes. These take it out:

```bash
chennai memory purge
chennai memory purge --shared
git gc --prune=now
```

If the text was sent, `chennai memory push origin --replace` puts the new history in the place of the old one at the
remote. Run `git gc --prune=now` after that, because until then your repository remembers what was sent. The others then
see that the history was written anew and have to accept it with `chennai memory pull origin --accept-rewrite KEY`. The
server decides when it deletes the old objects, and a copy that somebody fetched cannot be recalled. If it was a
password, change the password.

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

- Private facts are not sent by chennai. `push` makes a new commit from the shared facts that it showed, so neither
  private facts nor text that was forgotten before the first push are in it.
- A fact that somebody forged, changed, or copied from another author, commit or audience is not used, because its
  signature does not fit. Limits on size and number keep one author from filling the prompt.
- What somebody wrote whom you do not trust does not get to the agent of chennai, not in a list, a count or an error.
  Its git tools do not read `refs/notes/chennai`, and leave out facts that git would print in another way. Another
  agent, or anybody else who runs git in the repository, can read all notes there.
- git runs without the hooks, filters and helper programs of the project. A remote with settings that start a program
  is refused, and so is a remote that is a folder, unless you add `--allow-local-remote`. In the
  [sandbox](sandbox.md) modes `auto` and `require`, `push` and `pull` are refused; add `--sandbox off` for them.

## What is not protected

- A fact of a trusted person can be wrong or, if the person or the key was taken over, hostile. The agent is told to
  treat it as a hint, and a model can still be misled.
- Whoever has your `state.key` can sign as you.
- A project is known by its first commit. A fork, or any repository that contains that commit, passes for the same
  project.
- `git push --mirror`, and settings such as `remote.origin.mirror`, send all refs, your private facts included.
  chennai warns about such settings when you save the first private fact, in `list`, and when you share or push. It
  cannot warn about the option.
- When you fetch from a remote for the first time, you cannot notice that it serves an old state. Later, a state that
  went back is refused.
- A fetch has a time limit and no limit on its size. A hostile server can fill the disk.
- A `.git` folder that somebody else prepared can hold a made-up history, and so make facts apply that should not.
- Private facts are not encrypted. Whoever can read your `.git` folder can read them.

## Speed

Each question and each use of the memory by the agent starts a few short git commands. The first use after a new
commit also looks for the first commit of the history, which takes about a second for 400,000 commits.
`git commit-graph write --reachable` makes that much faster.
