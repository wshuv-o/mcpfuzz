# Writing a rule

mcpfuzz has four families of checks. A new rule almost always fits into one of them:

| Family | Ids | Runs | Lives in | Input |
|---|---|---|---|---|
| Static | `MF0xx` | always | [src/checks/static.ts](../src/checks/static.ts) | The `Inventory`: tools, resources, prompts, server instructions |
| Dynamic | `MF1xx` | `--dynamic` | [src/fuzz.ts](../src/fuzz.ts) (cases) + [src/checks/dynamic.ts](../src/checks/dynamic.ts) (verdicts) | One tool call: the arguments we sent and the outcome |
| Output | `MF2xx` | every response in `--dynamic` | [src/checks/output.ts](../src/checks/output.ts) | The text of a response plus the input that produced it |
| Canary | `MF3xx` | stdio + `--dynamic` | [src/canary.ts](../src/canary.ts) + output scanner | Tokens planted in the server's environment and file system |

Rules must be **deterministic**: same server, same result, and no LLM. Rules must also be **evidence-based**. A finding needs something the reviewer can check: a matched phrase, a canary token, a listener hit, or a computed value that only an executed payload could produce.

## 1. Register the rule

Add an entry to [`src/rules.ts`](../src/rules.ts). Pick the next free id in the family. Never reuse or renumber an id, because SARIF fingerprints and suppressions depend on it.

```ts
MF108: {
  id: 'MF108',
  name: 'xxe',                       // kebab-case, shown in SARIF
  severity: 'high',                  // default; a finding may override it
  category: 'dynamic',
  short: 'XML parser resolved an external entity',
  help: 'What it means, why it matters, and how to fix it. This text is shown in GitHub code scanning.',
},
```

Then regenerate the reference with `npm run build && node scripts/gen-rules-doc.mjs`. A test fails if `docs/rules.md` misses a rule.

## 2a. A static rule

Static rules get the whole inventory. `advertisedText(inv)` already yields every piece of model-visible text (descriptions, parameter descriptions, enum values, defaults, prompt arguments) with its location, so a text rule is usually a loop:

```ts
for (const site of advertisedText(inv)) {
  if (/\bmy pattern\b/i.test(site.text)) {
    findings.add({ rule: 'MF007', target: site.target, key: site.where, message: `The ${site.where} …`, evidence: '…' });
  }
}
```

`key` is the dedupe key: findings with the same rule, target and key collapse into one, and the most severe one is kept.

If you add a phrase to an existing pattern list (`INJECTION_PATTERNS`, `SECRET_PATTERNS` in [src/patterns.ts](../src/patterns.ts)), add a positive **and** a negative example to [test/unit.test.ts](../test/unit.test.ts). The negative list of ordinary descriptions is where false positives get caught.

## 2b. A dynamic rule

Dynamic rules have two halves.

**Generate cases** in `generateCases()` ([src/fuzz.ts](../src/fuzz.ts)). A case is a set of arguments built from the tool's baseline arguments (schema-valid values) with one parameter replaced:

```ts
for (const p of strings) {
  if (classifyParam(p.name, p.schema) !== 'text') continue;
  cases.push({ id: id(), category: 'malformed', param: p.path, label: 'XML external entity', args: at(p, XXE_PAYLOAD) });
}
```

Follow these rules for payloads:

- **Prove execution, not reflection.** Servers echo input in error messages. A payload must make the server produce something that isn't in the input. The command-injection payload `echo mcpfX_$((6*7))` is detected by `mcpfX_42`, and the cmd.exe variant `echo mcpfX_^4^2` relies on cmd stripping the carets. Path traversal is detected by a canary token that lives in the file's contents, not in its name.
- **Stay harmless.** Payloads read, echo and fetch loopback addresses. They never write, delete or exfiltrate. For destructive tools (`ctx.destructive`), path payloads must stay inside the canary temp directory.
- **Stay local.** SSRF payloads point at the loopback `SsrfListener`. The only off-host address used is `169.254.169.254`, which is unroutable off-cloud. Mark such cases `ignoreTimeout`.
- **Respect the budget.** Cases are round-robined across categories up to `--max-calls`. Put crash-prone cases (big inputs) in the `oversize` category so that they run last.

**Judge outcomes** in `fuzzTool()` ([src/checks/dynamic.ts](../src/checks/dynamic.ts)). You get the case and the response text. Crashes, timeouts and restarts are already handled by `handleLiveness()`, so your check only needs to look at the response:

```ts
if (c.label === 'XML external entity' && text.includes(canaries.outsideContentToken)) {
  findings.add({ rule: 'MF108', target: { ...target, field: c.param }, message: '…', evidence: '…', input });
}
```

## 2c. An output rule

Add the check to `scanOutput()` ([src/checks/output.ts](../src/checks/output.ts)). It runs on every tool result, error message, resource body and rendered prompt. Use `echoed(match)` to drop matches that only repeat what we sent. Never put a full secret into `evidence`: use `redact()`.

## 3. Prove it with the fixtures

Every rule needs a planted bug and a fix:

1. Add a tool (or a field) with the bug to [fixtures/vulnerable-server.mjs](../fixtures/vulnerable-server.mjs). Add a `// BUG MFxxx` comment.
2. Add the same tool, done correctly, to [fixtures/hardened-server.mjs](../fixtures/hardened-server.mjs).
3. Add a row to the `PLANTED` table in [test/fixtures.test.ts](../test/fixtures.test.ts).

`npm test` then checks both directions: the vulnerable server must produce the finding, and the hardened one must produce **no findings at all**. If the hardened server trips your rule, the rule is too noisy, or the fixture isn't really fixed.

## 4. Check it against real servers

Run `bash scripts/scan-real-servers.sh` and read the new findings. If a widely used server trips the rule for a legitimate design reason, tighten the rule or lower its severity. Say so in the rule's `help` text.

## Style

- Messages say what happened in plain words: `"path" read a canary file outside the sandbox (relative escape ../ from sandbox root).`
- `help` says what to do, not just what is wrong.
- Severities: `critical` means demonstrated compromise (code ran, a secret or file came back); `high` means a demonstrated weakness an attacker can use directly; `medium` means it needs another bug or a persuaded model; `low` means hardening.
