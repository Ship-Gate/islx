# `@islx/mcp` — Standalone ISLX Model Context Protocol Server

Zero-dependency JSON-RPC 2.0 stdio MCP server for **ISLX** (`(Apache-2.0 AND Elastic-2.0)`).

## Quickstart

```bash
npm install -g @islx/mcp
```

Add to `.mcp.json` (Claude Code), `.cursor/mcp.json` (Cursor), or `mcp_config.json` (Antigravity):

```json
{
  "mcpServers": {
    "islx": {
      "command": "npx",
      "args": ["-y", "@islx/mcp"]
    }
  }
}
```

See [https://github.com/Ship-Gate/islx](https://github.com/Ship-Gate/islx) and [https://islx.dev](https://islx.dev) for full documentation.
