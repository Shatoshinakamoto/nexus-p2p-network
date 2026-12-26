# Desktop: folders for AI apps

## 1. Overview

AI apps such as Claude Code or Cursor can work with files on this computer through P2P-AI Desktop, and get only the folders that
you chose. It can take the place of `@modelcontextprotocol/server-filesystem`, which has one list of folders with full access. Here
each folder has its own rule. Built 2026-12-26 (rows P2P-NEXT-FS-01 and FS-04).

## 2. How it works

```mermaid
flowchart LR
  You -- choose folders --> Page[Files and history: Folders for AI apps]
  Page -- file_tool_save --> Set[(file-tool.json)]
  App[AI app] -- starts, MCP over stdio --> Tool[p2p-desktop files-mcp]
  Set -- read for every call --> Tool
  Tool -- rule of the real path --> Files[(Files)]
  Tool -- one line per call --> Log[(file-tool.log)]
  Log -- last 50 calls --> Page
```

| Rule | What the AI app can do |
|---|---|
| Read only | list, search, read |
| Read and change | also write, edit, make folders, move |
| Only add new files | make new files and folders; no reading, listing or replacing |
| No access | nothing, also inside an allowed folder |

The deepest folder in the list decides. **Subfolders** off means only the files directly in the folder.

| Tool | Arguments | Notes |
|---|---|---|
| `list_allowed_folders` | | the rules in words |
| `list_folder` | `path` | at most 1,000 entries, only those that the rules allow |
| `file_info` | `path` | kind, size, time of the last change |
| `read_file` | `path` | text up to 4 MB |
| `search` | `path`, `text`, `in_files` | names or contents; stops after 200 finds, 20,000 entries or 10 seconds |
| `write_file` | `path`, `content`, `replace` | an existing file is refused unless `replace` is true |
| `edit_file` | `path`, `old_text`, `new_text` | `old_text` must be in the file exactly once |
| `make_folder` | `path` | |
| `move` | `path`, `to` | never replaces anything |

Code: `P2P-AI-Desktop/core/src/files_mcp.rs` (tool), `rustyfiles.rs` (rules), `app/src/components/FileToolRules.tsx` (page).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| An AI app reads more than it should | Off and empty at first; no rule means no; a damaged settings file refuses everything | NIST AC-3, AC-6, CWE-636 |
| `..`, links, Windows device names, streams and network paths | Absolute paths only; every link is resolved first and the rule is looked up for the real place | CWE-22, CWE-59, CWE-67 |
| The AI app gives itself more folders | The app's own settings folder is always closed | CWE-269 |
| Keys are read | Names that start with a dot are closed unless you allow them; `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.netrc`, `.env`, key files, `wallet.dat`, `.git/config` and `.git/hooks` stay closed even then | CWE-522 |
| Files are lost | No tool deletes; replacing needs `replace: true` and happens in one step | |
| Endless work | Limits on message, file, list and search | CWE-400, CWE-770 |
| The record leaks contents | It holds time, tool, path and result only, is owner-only and starts anew at 1 MB | CWE-532, CWE-117 |

Not a formal compliance assessment.

## 4. How to use it

1. Open **Files and history** and press **Add folder…**. The new folder starts with **Read only**.
2. Choose the access, then tick **Let AI apps use these folders**.
3. Open **Connect an AI app**, press **Copy** and paste the text into the MCP settings of the app.
4. Remove the app's other file tool there. With both, the app can go around your rules.

Changes count at once; the AI app needs no restart. See also [the command](../commands/files-mcp.md) and
[the settings file](../configuration/file-tool.md).

## 5. Dependencies

No new one: `serde`, `serde_json` and `getrandom` were already in the crate.

## 6. Limitations and known risks

* Files are text (UTF-8) up to 4 MB.
* Outside Linux, another program that runs under your account could swap a folder for a link between the check and the opening.
  On Linux the opened file is compared once more when it is read.
* A hard link that somebody put into an allowed folder looks like a normal file.
* Network folders, also those with a drive letter, are refused on Windows.
* It runs no programs. That part of the plan (row FS-03) is open.
* The Windows code passed the compiler's checks but has not run on a Windows PC yet.

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| The file tool is off | tick **Let AI apps use these folders** |
| The rules of P2P-AI Desktop don't allow this here | no rule for this place, or it allows less; the message is the same for files that don't exist there |
| the file tool's settings are damaged | save the rules once more on the page |
| old_text is in the file more than once | the AI app has to send more of the text around it |

## 8. Test evidence

[Run](../../HistoryTest/runs/2026-12-26_194742Z_desktop_7b7dfcc/RUN.md): unit tests, browser test and a session with the built program on Linux.
