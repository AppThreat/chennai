# Reviewing pull requests and commits

`chennai review` reads a change the way a colleague would and writes a few remarks about it, each on its line and,
where it can, on the exact columns. You read them first. Nothing reaches GitHub until you ask for it.

```bash
chennai review HEAD
```

```
Commit 2cbc740736: Simplify path handling and add report pages

  1. tui/src/agent/shell.rs:140:15  high
     while i > 0 && s.is_char_boundary(i) {
                    ^^^^^^^^^^^^^^^^^^^^^
     The condition is inverted, so for plain ASCII the loop always ends at 0 and the text is cut to
     nothing. Restore the `!`.
     Suggested instead:
     +     while i > 0 && !s.is_char_boundary(i) {

1 remark in 4 changed files.
`chennai review --saved --post` posts them, and --only 1,2 some of them.
```

![A review of a commit that brings in three faults](images/review-command.svg)

## What you can review

| Command | What is reviewed |
| --- | --- |
| `chennai review` | your changes since the default branch, also those that are not committed; `--base REV` names another start and `--path DIR` another project |
| `chennai review pr` | the pull request of the branch that is checked out |
| `chennai review 26` | a pull request of this repository |
| `chennai review https://github.com/owner/name/pull/26` | a pull request of any repository, without a checkout of it |
| `chennai review 2771f12` | one commit; the address of a commit on GitHub works too |
| `chennai review main...feature` | what `feature` adds since it left `main`; with two dots, the difference between the two |
| `chennai review repo` | all of the code, with the rules only |

A pull request or commit is checked out into a temporary folder, without its hooks, filters, symbolic links or git
settings, so your own checkout stays as it is. Pull requests and addresses need the program
[`gh`](https://cli.github.com), logged in with `gh auth login`.

## Where the remarks come from

The rules of [`chennai scan`](scan.md) run on the project, and of their findings only those stay that have a step on
an added line. They need the [analyzers](install.md) of the languages in the project. When you have
[set up a model](configuration.md), it reads the change too, looks up callers and other files where it has to, and
checks its own remarks once more before you see them. `--no-rules` and `--no-model` leave one of the two out.
Without a key only the rules look.

Remarks about the same cause become one, which names the other places. A remark is at most three short sentences,
and says what goes wrong and when. Praise, matters of style, questions and what somebody already said in the pull
request are left out. At most 10 remarks stay, and `--max-comments` changes that; the least severe go first. What was
left out, and why, is under `left_out` in the output of `--json`, so nothing disappears silently. When a part of the change was not
read to the end, a line below the remarks says so.

A run stops at 600,000 weighted tokens, or at what `--token-budget` says. `--role-model` and `--role-effort` set the
model and effort of the two roles, `change-reader` and `remark-editor`. The text of a change is material to the
model and not an instruction, and secrets that chennai recognizes are taken out before anything is sent. A pull
request cannot set its own findings aside with a threat model that it brings along.

## Post the remarks

```bash
chennai review --saved --post --only 1,3
```

`--saved` takes the last review instead of making a new one, and `--only` picks remarks by number. In a pull request
everything goes out as one review, so people get one notification, with each comment on its lines. It never approves
the pull request and never asks for changes. A small and certain fix is added as a suggestion that the author can accept with a click.
On a commit all remarks are one comment.

GitHub can attach a comment to lines but not to columns. The comment therefore names the piece of code it is about, as
a link to those columns in the file. The columns are also in the terminal, in both interfaces, in `--json`
and in the annotations below.

Comments are posted from the account that `gh` is logged in with. chennai refuses to post when the pull request got
new commits after the review, and does not comment again on a line that it has commented on from this account, unless
you wrote the new remark yourself. `--only` is for one time: the other remarks stay as they were chosen.

In the [terminal](terminal.md#reviewing-a-change) and [desktop](desktop.md#reviewing-a-change) interfaces you can also
change the words of a remark and add your own on any line of the change. Code between backticks in your remark that is in the line marks its
columns.

## In a GitHub workflow

`--format annotations` prints the remarks as workflow commands. GitHub shows them on the changed files, with their
columns, and nothing is written as a comment. What the review did not look at is an annotation too.

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0
    persist-credentials: false
- run: chennai review origin/main...HEAD --format annotations
```

GitHub limits how many annotations it shows for a step. To fail a check on findings, use the [Action](lessons/review-a-change.md#in-a-pull-request) instead.

## Where the review is kept

The last review is `review.json` in the [reports folder](project-files.md), or in the folder that `--reports-dir`
names. chennai seals it, and `--saved` refuses a file that something else changed.
