# Contributing to mcpfuzz

Thanks for helping make MCP servers safer. Bug reports, false-positive reports, new rules and new payloads are all welcome.

## Setup

```bash
git clone https://github.com/wshuv-o/mcpfuzz
cd mcpfuzz
npm ci
npm test            # builds, then runs unit, fixture, HTTP, CLI and packaging tests
```

You need Node 20 or later. The tests start the fixture servers locally over stdio and over HTTP. They need no network access and no Docker.

Useful commands:

```bash
npm run build && node dist/cli.js --dynamic -- node fixtures/vulnerable-server.mjs {sandbox}
npm run typecheck
bash scripts/scan-real-servers.sh       # scans real servers from npm (needs network)
node scripts/gen-rules-doc.mjs          # regenerates docs/rules.md after editing src/rules.ts
```

## Adding a check

Read [docs/writing-rules.md](docs/writing-rules.md). In short: register the rule in `src/rules.ts`, implement it in the right family, plant the bug in `fixtures/vulnerable-server.mjs`, fix it in `fixtures/hardened-server.mjs`, and add a row to the `PLANTED` table in `test/fixtures.test.ts`. A pull request that adds a rule without a planted bug and a hardened twin won't be merged.

## Reporting a false positive

Open an issue with:

- the server, its version and how you started it;
- the finding from `--json` output (`ruleId`, `target`, `message`, `evidence`, `input`);
- why you think the behaviour is safe.

False positives are bugs. Rules should only fire on evidence.

## Reporting a vulnerability in someone else's MCP server

Don't open a public issue here with exploit details. Report it privately to the server's maintainers (GitHub security advisories, or their `SECURITY.md`). See [docs/disclosures/](docs/disclosures/) for the format used in this repo.

## Reporting a vulnerability in mcpfuzz

Use GitHub's private vulnerability reporting on this repository.

## Pull requests

- Keep the code TypeScript, strict and ESM. Add no runtime dependencies other than the MCP SDK unless there is a strong reason.
- `npm test` must pass on Linux, macOS and Windows (CI runs all three).
- Payloads must stay harmless and local. See "Stay harmless" in the rule guide.
