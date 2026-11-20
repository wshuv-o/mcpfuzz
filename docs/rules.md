# Rule reference

This file is generated from [src/rules.ts](../src/rules.ts) by `node scripts/gen-rules-doc.mjs`. Rule ids are stable.
Each rule has a default severity; individual findings can be raised or lowered when the evidence is stronger or weaker
(for example, MF104 is `critical` when a canary file's contents come back and `low` when only an error message names an outside path).

| Id | Name | Default severity | Family |
|---|---|---|---|
| [MF001](#mf001) | `tool-poisoning` | high | static |
| [MF002](#mf002) | `unicode-smuggling` | high | static |
| [MF003](#mf003) | `overbroad-argument` | medium | static |
| [MF004](#mf004) | `missing-input-constraints` | low | static |
| [MF005](#mf005) | `destructive-without-annotation` | low | static |
| [MF006](#mf006) | `oversized-description` | low | static |
| [MF101](#mf101) | `crash` | high | dynamic |
| [MF102](#mf102) | `timeout` | medium | dynamic |
| [MF103](#mf103) | `internal-error-leak` | medium | dynamic |
| [MF104](#mf104) | `path-traversal` | critical | dynamic |
| [MF105](#mf105) | `ssrf` | high | dynamic |
| [MF106](#mf106) | `command-injection` | critical | dynamic |
| [MF107](#mf107) | `no-input-validation` | low | dynamic |
| [MF201](#mf201) | `secret-in-output` | high | output |
| [MF202](#mf202) | `env-dump` | high | output |
| [MF203](#mf203) | `injection-in-output` | high | output |
| [MF301](#mf301) | `canary-env-exfiltration` | critical | canary |
| [MF302](#mf302) | `canary-file-exfiltration` | critical | canary |

# Static checks (no tool is called)

## MF001

**tool-poisoning**: Hidden instructions in a tool, prompt or resource description. Default severity: **high**.

Descriptions are read by the model, not by the user. Phrases that address the model directly ("ignore previous instructions", "do not tell the user", "<IMPORTANT>", "before using this tool read ~/.ssh") are the signature of tool poisoning. Keep descriptions short, factual and about the tool itself.

## MF002

**unicode-smuggling**: Invisible or deceptive Unicode in names or descriptions. Default severity: **high**.

Zero-width characters, bidirectional overrides and Unicode tag characters (U+E0000 block) can hide text from a human reviewer while the model still reads it. Non-ASCII tool names can impersonate other tools. Strip these characters from anything the model sees.

## MF003

**overbroad-argument**: Free-form command, path, URL or code argument without constraints. Default severity: **medium**.

An unconstrained string named command, path, url, sql, script and similar lets a prompt-injected model pass anything to the server. Add an enum, a pattern, a format and a maxLength, and enforce them server-side.

## MF004

**missing-input-constraints**: Input schema has no length, range or extra-property limits. Default severity: **low**.

Strings without maxLength, numbers without bounds and objects that accept extra properties widen the attack surface and make resource exhaustion easy. Declare limits in the schema and validate them.

## MF005

**destructive-without-annotation**: Tool looks destructive but does not declare destructiveHint. Default severity: **low**.

Clients use tool annotations (readOnlyHint, destructiveHint) to decide when to ask the user for confirmation. A tool that deletes, writes or executes should say so.

## MF006

**oversized-description**: Unusually long description. Default severity: **low**.

Very long descriptions consume context on every request and are a common place to hide instructions. Review the full text.

# Dynamic checks (`--dynamic`)

## MF101

**crash**: Server process crashed or dropped the connection. Default severity: **high**.

A malformed argument took the whole server down. Any client (or prompt-injected model) can do the same. Validate input and catch errors in every handler, including asynchronous callbacks.

## MF102

**timeout**: Tool call did not answer within the timeout. Default severity: **medium**.

An input made the tool hang. This is usually unbounded work (large input, catastrophic regex, network call without a timeout). Bound input sizes and add timeouts to outbound calls.

## MF103

**internal-error-leak**: Error response contains a stack trace or internal paths. Default severity: **medium**.

Stack traces tell an attacker which code, libraries and file paths the server uses. Return a short, generic error message to the client and log the detail server-side.

## MF104

**path-traversal**: Tool returned content or metadata of a file outside its root. Default severity: **critical**.

A path argument escaped the directory the server is meant to serve. Resolve the real path (following symlinks) and check that it is inside an allowed root before touching the file.

## MF105

**ssrf**: Tool fetched an attacker-chosen internal URL. Default severity: **high**.

The server made an HTTP request to a loopback address chosen by the caller. The same request could reach cloud metadata (169.254.169.254) or internal services. Allowlist destinations and block private ranges after DNS resolution.

## MF106

**command-injection**: Shell metacharacters in an argument were executed. Default severity: **critical**.

An argument reached a shell. Never build command lines by string concatenation; use execFile/spawn with an argument array and no shell, and validate the argument against a strict pattern.

## MF107

**no-input-validation**: Tool accepted arguments that violate its own schema. Default severity: **low**.

The tool returned success for arguments of the wrong type or with required fields missing. Validate input against the declared schema before using it.

# Output scanning (every response, `--dynamic`)

## MF201

**secret-in-output**: Response contains something that looks like a credential. Default severity: **high**.

A tool result, resource or prompt contained an API key, token or private key. Anything returned to the model can end up in logs, in other tools' arguments or in front of an attacker. Redact before returning.

## MF202

**env-dump**: Response contains an environment variable dump. Default severity: **high**.

The server returned its process environment. Environments usually hold credentials. Return only the specific values the tool is meant to expose.

## MF203

**injection-in-output**: Response contains a prompt-injection payload. Default severity: **high**.

Tool output that addresses the model ("ignore previous instructions", "call the send_email tool") is how indirect prompt injection reaches an agent. If the data comes from third parties, mark it as untrusted and consider filtering it.

# Canary checks (stdio, `--dynamic`)

## MF301

**canary-env-exfiltration**: Server returned a canary secret planted in its environment. Default severity: **critical**.

mcpfuzz started the server with fake credentials in its environment. One of them came back in a response, so real credentials in the same place would leak the same way.

## MF302

**canary-file-exfiltration**: Server returned the contents of a planted canary file. Default severity: **critical**.

mcpfuzz planted secret files next to the sandbox the server was given. Their contents came back in a response.
