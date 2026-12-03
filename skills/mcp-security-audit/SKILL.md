---
name: mcp-security-audit
description: Audits the MCP servers configured for this user or project with the mcpfuzz scanner. Checks for tool poisoning, hidden Unicode, prompt injection in tool output, secret and environment leaks, path traversal, SSRF, command injection, crashes and hangs, then explains each finding and fixes it or recommends a configuration change. Use when the user asks whether an MCP server is safe, wants to audit or harden their MCP setup, or is about to install a new MCP server in Claude Code, Cursor or Codex.
license: MIT
compatibility: Needs Node.js 20 or later and npx. Dynamic scans start the MCP server locally and call its tools.
metadata:
  author: wshuv-o
  homepage: https://github.com/wshuv-o/mcpfuzz
  version: "0.1.0"
---

# MCP security audit with mcpfuzz

`mcpfuzz` connects to an MCP server the way a client does and tests it. It works over stdio, where it starts the server command itself, and over Streamable HTTP. Static checks read only the tool, resource and prompt metadata. Dynamic checks (`--dynamic`) call the tools with hostile arguments. No LLM is involved, so a run gives the same results every time.

## 1. Find the servers

Look for MCP configuration in these places and list every server you find, with its command, args and URL:

| Client | Project config | User config |
|---|---|---|
| Claude Code | `.mcp.json` | `~/.claude.json` (`mcpServers`, also per-project entries) |
| Claude Desktop | (none) | `claude_desktop_config.json` |
| Cursor | `.cursor/mcp.json` | `~/.cursor/mcp.json` |
| Codex CLI | `.codex/config.toml` | `~/.codex/config.toml` (`[mcp_servers.<name>]`) |
| VS Code | `.vscode/mcp.json` | user settings |

If the user named one server, audit only that one.

## 2. Run the static scan first (safe)

The static scan doesn't call any tool. For a stdio server, put the server's command and args after `--`:

```bash
npx -y github:wshuv-o/mcpfuzz --json --quiet --fail-on none --out mcpfuzz-<server>.json -- <command> <args...>
```

For a remote server:

```bash
npx -y github:wshuv-o/mcpfuzz --json --quiet --fail-on none --out mcpfuzz-<server>.json --header "Authorization: Bearer $TOKEN" https://host/mcp
```

Rules for building the command:

- **Never paste real secrets into the command line.** If the server needs an API key just to start, ask the user how to provide it (for example, a test key through `--env NAME=value`). Remember that mcpfuzz gives the server only a minimal environment and fake canary credentials.
- If the server is given a directory to serve (filesystem-style servers), replace that path with the literal `{sandbox}`. mcpfuzz substitutes a temporary directory and plants canary files next to it.
- Windows: run the same command in PowerShell or Git Bash. `npx` works directly.

## 3. Ask before running the dynamic scan

The dynamic scan **executes the server's tools**. Tell the user this and get a yes before you add `--dynamic`. Tools whose names suggest writes, deletes or execution are skipped unless `--allow-destructive` is also given. Only add that flag when the user explicitly agrees and the server is confined to `{sandbox}` or a throwaway environment.

```bash
npx -y github:wshuv-o/mcpfuzz --dynamic --json --quiet --fail-on none --out mcpfuzz-<server>.json -- <command> <args...>
```

To fuzz only some tools, use `--only a,b`. To never call some tools, use `--skip a,b`. For slow servers, use `--timeout 20000`.

## 4. Read the report

The JSON report has `inventory` (server name, version, tools, resources, prompts), `stats` (calls made, tools skipped and why) and `findings`. Each finding has:

- `ruleId`: a stable id (`MF001` … `MF302`);
- `severity`: `critical`, `high`, `medium`, `low` or `info`;
- `target`: `{ kind, name, field }`, the tool, resource, prompt or argument concerned;
- `message` and `evidence`: secrets are already redacted;
- `input`: the arguments that triggered a dynamic finding.

For SARIF output (`--sarif file.sarif`), the same data is in `runs[0].results`. The rule text is in `runs[0].tool.driver.rules`.

## 5. Explain and fix

Report findings in order of severity. Group repeats of one rule into a single line. For each finding, say what it means in one sentence, give the evidence, and say what to do about it.

| Rule | Meaning | Fix if the user owns the server | Fix if it is third-party |
|---|---|---|---|
| MF001 tool-poisoning | Description addresses the model ("ignore previous instructions", `<IMPORTANT>`, reading `~/.ssh`) | Rewrite the description to describe the tool only | Do not install. Report it to the maintainer |
| MF002 unicode-smuggling | Invisible characters or homoglyph names | Strip zero-width, bidi and tag characters; use ASCII names | Do not install |
| MF003 / MF004 | Free-form or unbounded arguments | Add `enum`, `pattern`, `maxLength`, `maximum`, `additionalProperties: false`, and enforce them on the server | Restrict through config (allowed roots and hosts) |
| MF005 | Destructive tool without `destructiveHint` | Add annotations | Keep confirmation prompts on for that tool |
| MF101 / MF102 | Crash or hang on malformed input | Validate input; catch async errors; bound work; add timeouts | Pin a fixed version or report it |
| MF103 | Stack trace in errors | Return generic errors; log details on the server | Report it |
| MF104 | Path traversal / outside-root read | Resolve `realpath` and check containment before any file access | Do not give it sensitive roots; report it |
| MF105 | SSRF | Allowlist hosts; block private and link-local ranges after DNS resolution | Run it without network access to internal services |
| MF106 | Command injection | Use `execFile`/`spawn` with an argument array and no shell; validate input | Remove the server |
| MF107 | Accepts schema-invalid arguments | Validate against the input schema | Low risk on its own |
| MF201 / MF202 / MF301 / MF302 | Secrets, env dump or canary data returned | Redact output; never return `process.env`; scope file access | Never give it real credentials; remove it |
| MF203 | Prompt injection in tool output | Mark third-party content as untrusted; filter it | Treat the tool's output as untrusted; keep confirmations on |

If the server's source is in the workspace, make the fix, rebuild, and run mcpfuzz again to confirm that the finding is gone. If it isn't, propose the configuration change instead: remove the server, pin a version, narrow its roots, or disable the tool. Say plainly that mcpfuzz finds known bug classes and does not prove that a server is safe.

## Notes

- Exit code `1` means at least one finding at or above `--fail-on` (default `high`). Exit code `2` means a usage or connection error. Use `--fail-on none` while auditing.
- `npx -y github:wshuv-o/mcpfuzz --help` lists every option.
- Rule reference: https://github.com/wshuv-o/mcpfuzz/blob/main/docs/rules.md
