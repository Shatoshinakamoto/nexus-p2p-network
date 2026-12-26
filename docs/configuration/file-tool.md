# `file-tool.json`

The switch and the folder rules of the [file tool for AI apps](../features/desktop-file-tool.md). Change it on the page **Files and
history**, which checks every value. It lies in the app's settings folder (`~/.config/org.p2p-ai.desktop` on Linux,
`%APPDATA%\org.p2p-ai.desktop` on Windows), is readable by its owner only on Linux and macOS, and is read again for every call. It holds no secrets.
Beside it, `file-tool.log` records the calls; at 1 MB it moves to `file-tool.log.1`.

| Key | Type | Default | Allowed | Required | Meaning and security effect |
|---|---|---|---|---|---|
| `enabled` | boolean | off without a file | | yes | The whole tool. Keep it off when no AI app needs files |
| `rules` | list | empty | up to 64 | no | The folders. No rule means no access (NIST AC-3) |
| `rules[].path` | text | | an existing folder; not a whole drive, a network folder or the app's settings folder | yes | Choose the smallest folder that does the job |
| `rules[].mode` | text | | `read_only`, `read_write`, `write_only`, `denied` | yes | Use `read_only` unless the app has to change files (NIST AC-6) |
| `rules[].recursive` | boolean | `true` | | no | With subfolders |
| `rules[].allow_hidden` | boolean | `false` | | no | Names that start with a dot. Keep it off; they often hold keys |
| `rules[].max_file_bytes` | number | `4194304` | 1 to 4194304 | no | Largest file to read or write |

An unknown key at the top level makes the file invalid, and the tool then refuses everything.

```json
{
  "enabled": true,
  "rules": [
    { "path": "/home/me/project", "mode": "read_write" },
    { "path": "/home/me/project/private", "mode": "denied" }
  ]
}
```
