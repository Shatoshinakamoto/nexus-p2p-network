# `p2p-desktop files-mcp`

Starts the [file tool for AI apps](../features/desktop-file-tool.md). An AI app starts it; you don't have to. It opens no window
and no network port, and needs no administrator rights. Run it as the user whose files it should reach.

```
p2p-desktop files-mcp --settings FILE
```

| Option | Type | Default | What it does |
|---|---|---|---|
| `--settings` | full path, required | none | The settings file, always named [`file-tool.json`](../configuration/file-tool.md). SECURITY: whoever can change that file decides which folders are open, so use only the one of the app |

Input and output: MCP (JSON-RPC 2.0), one message a line, protocol versions 2025-06-18 and 2025-03-26. A line over 20 MB ends the
session. Environment variables: none. Exit codes: 0 when the input ends, 2 for a wrong start or a message that is too long.

Examples:

```bash
# The settings text for an AI app; the page Files and history shows it with the right paths.
# {"mcpServers": {"p2p-ai-files": {"command": "/usr/bin/p2p-desktop", "args": ["files-mcp", "--settings", "/home/me/.config/org.p2p-ai.desktop/file-tool.json"]}}}

# Claude Code
claude mcp add p2p-ai-files -- /usr/bin/p2p-desktop files-mcp --settings ~/.config/org.p2p-ai.desktop/file-tool.json

# See the tools by hand
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | p2p-desktop files-mcp --settings ~/.config/org.p2p-ai.desktop/file-tool.json
```
