# Editors

`chennai lsp` is a language server. An editor starts it and then shows the findings of the last scan
in the code, with what `chennai` knows about each, and records your decisions about them. It speaks
the Language Server Protocol on standard input and output. No model and no API key is used.

Scan the project once, with `chennai scan` or with the action "chennai: Scan again", and open its
folder in the editor.

## What the editor shows

Each finding is a diagnostic at its dangerous call, with the source `chennai`, the CWE as its code,
and the places of the path as related information. Critical and high findings are errors, medium
ones warnings, low ones information and the rest hints.

Hovering over that line, or over a place of the path, shows the finding in words: how the value gets
there, why that is dangerous and how it is usually fixed, as [`chennai explain`](scan.md) does.

The code actions of the line are these.

| Action | What it does |
|---|---|
| chennai: Accept | Says that the finding is real. It stays. |
| chennai: Dismiss... | Asks why: false positive, input cannot come from someone untrusted, checked or cleaned where the path does not show it, test or example code, or the risk is accepted. |
| chennai: Postpone for 30 days | Hides it until then. |
| chennai: Take back the decision | Makes it open again. |
| chennai: Take back the last decision | Restores what was there before your last decision in this editor. |
| chennai: Scan again | Runs `chennai scan` of the folder. |

Closing the question records nothing. An editor that cannot ask such a question has one action
"chennai: Dismiss..." for each reason in its place. The protocol cannot ask you for a text, which is
why the reasons are a list. A reason of your own is given with
[`chennai triage dismiss`](triage.md). The decisions are the same ones that the other
interfaces of `chennai` write, and a dismissed or postponed finding is no longer a diagnostic. Its
line still offers "Take back the decision".

An action decides only about what it was offered for. When the code or the decision changed since
you opened the menu, nothing is recorded, and you are asked to open it again. The same holds for a
reason you give after the finding was decided elsewhere. "Take back the last decision" likewise
leaves alone what was scanned or decided since.

What another `chennai` writes, a new report or a decision, shows within a few seconds.

## When the code changed since the scan

A finding follows its code, also while the file is not saved. In a file with a carriage return that
no line feed follows, which an editor counts as the end of a line and the analyzer does not, findings
are hidden. When the statements of its path are no
longer what was scanned, it is not shown, and the log of the editor says how many are hidden. It is
never shown at a line that it may not be about. When the server starts and a file has changed
already, a finding is found again only where its lines moved together. Scan again to see the code as
it is now.

## A project that you do not trust

Opening a folder runs nothing and writes nothing into it. Only reports that `chennai` wrote for you
on this machine are read, so a project cannot bring findings or decisions of its own. A link that
leads out of the folder is not followed. A scan starts only when you choose "Scan again", and it is
the same scan as on the command line, with your [settings](configuration.md) and your
[sandbox](sandbox.md).

## Neovim

Neovim 0.11 or newer, in `init.lua`:

```lua
vim.lsp.config('chennai', {
  cmd = { 'chennai', 'lsp' },
  root_markers = { '.chen', '.git' },
  workspace_required = true,
})
vim.lsp.enable('chennai')
```

Without a `filetypes` list the server is used for every file of such a folder. Hover is `K`, the
code actions are `gra`.

## Helix

Helix attaches servers by language, in `~/.config/helix/languages.toml`. A `language-servers` list
takes the place of the built-in one, so name the servers that you use beside `chennai`, for each
language that you want findings in:

```toml
[language-server.chennai]
command = "chennai"
args = ["lsp"]

[[language]]
name = "python"
language-servers = ["pylsp", "chennai"]
```

Diagnostics and code actions of all servers are shown together.

## Sublime Text

With the [LSP](https://github.com/sublimelsp/LSP) package, add this to
`Packages/User/LanguageServers.sublime-settings` (older versions of the package read it under
`clients` in `LSP.sublime-settings`):

```json
{
  "chennai": {
    "enabled": true,
    "command": ["chennai", "lsp"],
    "selector": "source | text"
  }
}
```

## Zed

Zed starts the language servers that it knows and those that an extension registers. Its settings
can change how such a server is started, but cannot add a new one, so `chennai lsp` needs an
extension. The extension registers a language server for the languages that you want, and returns
`chennai` with the argument `lsp` as its command. See
[language extensions](https://zed.dev/docs/extensions/languages). `chennai` does not publish such an
extension.

## Visual Studio Code

VS Code needs an extension to start a language server, and `chennai` does not publish one. A small
one of your own is two files in a folder below `~/.vscode/extensions`, after `npm install
vscode-languageclient` there. `package.json`:

```json
{
  "name": "chennai-lsp",
  "publisher": "local",
  "version": "0.0.1",
  "engines": { "vscode": "^1.82.0" },
  "main": "./extension.js",
  "activationEvents": ["onStartupFinished"],
  "dependencies": { "vscode-languageclient": "^9.0.0" }
}
```

`extension.js`:

```js
const { LanguageClient } = require('vscode-languageclient/node')
let client

exports.activate = () => {
  client = new LanguageClient(
    'chennai',
    'chennai',
    { command: 'chennai', args: ['lsp'] },
    { documentSelector: [{ scheme: 'file' }] },
  )
  return client.start()
}

exports.deactivate = () => client && client.stop()
```

The client passes `--stdio` to some servers, which `chennai lsp` accepts.

## Limits

A message of the editor may have 16 MiB. Of more than 500 open documents, or 64 MiB of them, the
further ones show no findings. With very many findings they appear bit by bit. A file of more than 4 MiB is not looked at, and of a report
the 2000 most severe findings are shown. A finding of a binary or a package, which has no line, is
shown at the first line of its file. The server takes `CHENNAI_ENGINE`, `--sandbox` and `--work-dir`
like the other commands, so an editor that is started from a desktop icon may need them in its
settings or in [config.toml](configuration.md).
