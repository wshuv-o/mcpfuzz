---
description: Security-audit the MCP servers in this project or user config with mcpfuzz
argument-hint: "[server-name | command | url] [--dynamic]"
allowed-tools: Read, Glob, Grep, Bash(npx -y mcpfuzz@latest:*), Bash(npx mcpfuzz:*)
---

Audit MCP servers for security problems with the `mcpfuzz` scanner. Follow the `mcp-security-audit` skill from this plugin.

Target: $ARGUMENTS

- If the target is empty, find every MCP server configured for this project and user (`.mcp.json`, `~/.claude.json`, `.cursor/mcp.json`, `~/.codex/config.toml`) and audit each one.
- If it names a configured server, audit only that one. If it is a command or an `http(s)://` URL, scan it directly.
- Always run the static scan first. Run with `--dynamic` only if `--dynamic` appears in the target or the user agrees after you warn them that it executes the server's tools. Never add `--allow-destructive` without explicit consent.
- Use `--json --quiet --fail-on none --out mcpfuzz-<server>.json`. Never put real secrets on the command line.
- Finish with a table of findings by severity (rule, target, what it means, fix). If the server's source is in this workspace, offer to apply the fixes and re-run the scan.
