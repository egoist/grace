# Editor Integration

`grace` ships a JSON-RPC 2.0 Language Server over stdio (`grace lsp`) plus
`fmt`, `lint`, `audit`, and `check` commands that can be wired into any editor.

## Current LSP capabilities

| Method | Behavior |
|---|---|
| `initialize` | Advertises `textDocumentSync: 1` (full) and `documentFormattingProvider: true` |
| `textDocument/didOpen`, `textDocument/didChange` | Parses and checks the buffer, publishes `textDocument/publishDiagnostics` |
| `shutdown`, `exit` | Standard lifecycle |

Hover, completion, and go-to-definition are not implemented yet. Verify the
server locally with:

```sh
python3 tools/lsp_smoke.py
```

## Neovim (0.11+)

```lua
vim.filetype.add({ extension = { grace = "grace" } })

vim.lsp.config("grace", {
  cmd = { "grace", "lsp" },
  filetypes = { "grace" },
  root_markers = { "package.grace", ".git" },
})
vim.lsp.enable("grace")
```

## VS Code

Use a minimal language-client extension that launches `grace lsp` with
`documentSelector: [{ language: "grace", scheme: "file" }]` and
`transport: StreamInfo.stdio()`. A VS Code extension is not bundled in this
repository; the built-in server speaks standard LSP framing so any generic
LSP client can connect.

Add a tasks.json entry for source checks:

```json
{
  "version": "2.0.0",
  "tasks": [
    { "label": "grace: check", "type": "shell", "command": "grace check src/main.grace", "group": "build" },
    { "label": "grace: fmt", "type": "shell", "command": "grace fmt src/main.grace" },
    { "label": "grace: lint", "type": "shell", "command": "grace lint src/main.grace" }
  ]
}
```

## Any editor (command line)

```sh
grace check src/main.grace     # type, borrow, effect and DBM diagnostics
grace fmt --check src/main.grace
grace lint src/main.grace
grace audit src/main.grace     # effects, capabilities and extern FFI blocks
```
