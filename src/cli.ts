#!/usr/bin/env node
import { existsSync, writeFileSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { toJson } from './report/json.js';
import { toPretty } from './report/pretty.js';
import { toSarif } from './report/sarif.js';
import { scan, type ScanOptions } from './scan.js';
import { SEVERITY_ORDER, type Severity } from './types.js';
import { splitCommand } from './util/shellwords.js';
import { VERSION } from './version.js';

const HELP = `mcpfuzz ${VERSION}: security test runner for MCP servers

Usage
  mcpfuzz [options] <command> [args...]     spawn a stdio server
  mcpfuzz [options] -- <command> [args...]  same, explicit
  mcpfuzz [options] <http(s)://url>          Streamable HTTP (or legacy SSE if the path ends in /sse)

  The first word that is not an option starts the server command; everything
  after it is passed to the server untouched. In the command, {sandbox} is
  replaced with a temporary directory next to which canary files are planted.

Examples
  npx mcpfuzz npx -y @modelcontextprotocol/server-everything
  npx mcpfuzz --dynamic npx -y @modelcontextprotocol/server-filesystem {sandbox}
  npx mcpfuzz --dynamic --sarif mcp.sarif http://localhost:3000/mcp

Checks
  Static (always): tool poisoning, Unicode smuggling, over-broad and unbounded
  schemas, missing destructive annotations, secrets in metadata.
  Dynamic (--dynamic): schema-aware fuzzing for path traversal, SSRF, command
  injection, crashes, hangs, stack-trace leaks, missing validation; output
  scanning for secrets, env dumps and prompt injection; canary env vars and files.

Options
  --dynamic               call tools, read resources and render prompts (executes server code!)
  --allow-destructive     also fuzz tools whose names suggest writes, deletes or execution
  --json                  print the JSON report to stdout instead of the terminal report
  --out <file>            also write the JSON report to a file
  --sarif <file>          write a SARIF 2.1.0 report (use - for stdout)
  --sarif-uri <path>      file the SARIF results are attached to (default: server entry or mcp.json)
  --fail-on <severity>    exit 1 if any finding is at or above: critical|high|medium|low|info|none (default high)
  --min-severity <sev>    hide findings below this level in the terminal report (default medium)
  --timeout <ms>          per-call timeout (default 10000)
  --max-calls <n>         maximum fuzz calls per tool (default 150)
  --oversize <bytes>      size of the oversized-string payload (default 100000)
  --only <a,b>            fuzz only these tools
  --skip <a,b>            never call these tools
  --env KEY=VALUE         extra environment variable for a stdio server (repeatable)
  --header 'Name: value'  extra HTTP header, e.g. Authorization (repeatable)
  --cwd <dir>             working directory for a stdio server
  --no-canaries           do not plant canary env vars and files
  --no-color              disable colours (also honours NO_COLOR)
  --quiet                 no progress output on stderr
  -h, --help              show this help
  -v, --version           show the version

Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 usage or connection error.`;

interface Parsed {
  opts: ScanOptions;
  json: boolean;
  out?: string;
  sarif?: string;
  sarifUri?: string;
  failOn: Severity | 'none';
  minSeverity: Severity;
  color: boolean;
  quiet: boolean;
}

const WITH_VALUE = new Set(['--out', '--sarif', '--sarif-uri', '--fail-on', '--min-severity', '--timeout', '--max-calls', '--oversize', '--only', '--skip', '--env', '--header', '--cwd']);
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

class UsageError extends Error {}

export function parseCli(argv: string[]): Parsed | 'help' | 'version' {
  const p: Parsed = {
    opts: { env: {}, headers: {} },
    json: false,
    failOn: 'high',
    minSeverity: 'medium',
    color: !process.env.NO_COLOR && !!process.stdout.isTTY,
    quiet: false,
  };
  let target: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--') {
      target = argv.slice(i + 1);
      break;
    }
    if (!a.startsWith('-') || a === '-') {
      target = argv.slice(i);
      break;
    }
    const [flag, inline] = a.includes('=') && a.startsWith('--') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, undefined];
    let value: string | undefined;
    if (WITH_VALUE.has(flag)) {
      value = inline ?? argv[++i];
      if (value === undefined) throw new UsageError(`${flag} needs a value`);
    }
    switch (flag) {
      case '-h': case '--help': return 'help';
      case '-v': case '--version': return 'version';
      case '--dynamic': p.opts.dynamic = true; break;
      case '--allow-destructive': p.opts.allowDestructive = true; break;
      case '--json': p.json = true; break;
      case '--out': p.out = value; break;
      case '--sarif': p.sarif = value; break;
      case '--sarif-uri': p.sarifUri = value; break;
      case '--fail-on':
        if (value !== 'none' && !SEVERITIES.includes(value!)) throw new UsageError(`--fail-on must be one of ${SEVERITIES.join(', ')}, none`);
        p.failOn = value as Severity | 'none';
        break;
      case '--min-severity':
        if (!SEVERITIES.includes(value!)) throw new UsageError(`--min-severity must be one of ${SEVERITIES.join(', ')}`);
        p.minSeverity = value as Severity;
        break;
      case '--timeout': p.opts.timeoutMs = positiveInt(flag, value!); break;
      case '--max-calls': p.opts.maxCallsPerTool = positiveInt(flag, value!); break;
      case '--oversize': p.opts.oversizeBytes = positiveInt(flag, value!); break;
      case '--only': p.opts.only = value!.split(',').map((s) => s.trim()).filter(Boolean); break;
      case '--skip': p.opts.skip = value!.split(',').map((s) => s.trim()).filter(Boolean); break;
      case '--env': {
        const eq = value!.indexOf('=');
        if (eq <= 0) throw new UsageError('--env expects KEY=VALUE');
        p.opts.env![value!.slice(0, eq)] = value!.slice(eq + 1);
        break;
      }
      case '--header': {
        const colon = value!.indexOf(':');
        if (colon <= 0) throw new UsageError("--header expects 'Name: value'");
        p.opts.headers![value!.slice(0, colon).trim()] = value!.slice(colon + 1).trim();
        break;
      }
      case '--cwd': p.opts.cwd = value; break;
      case '--no-canaries': p.opts.canaries = false; break;
      case '--no-color': p.color = false; break;
      case '--quiet': p.quiet = true; break;
      default: throw new UsageError(`unknown option ${flag}`);
    }
  }
  if (target.length === 1 && !/^https?:\/\//i.test(target[0]!) && /\s/.test(target[0]!)) target = splitCommand(target[0]!);
  if (target.length === 0) throw new UsageError('missing target: a server command or an http(s) URL');
  if (/^https?:\/\//i.test(target[0]!)) {
    if (target.length > 1) throw new UsageError('a URL target takes no extra arguments');
    p.opts.url = target[0];
  } else {
    p.opts.command = target[0];
    p.opts.args = target.slice(1);
  }
  return p;
}

function positiveInt(flag: string, v: string): number {
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw new UsageError(`${flag} expects a positive integer`);
  return n;
}

/** Pick a file to attach SARIF results to: the server's entry script if it is in the repo. */
function defaultSarifUri(opts: ScanOptions): string {
  for (const a of opts.args ?? []) {
    if (/\.(m?[jt]s|cjs|py|go|rs)$/.test(a) && existsSync(a)) {
      const rel = isAbsolute(a) ? relative(process.cwd(), a) : a;
      if (!rel.startsWith('..')) return rel.replace(/\\/g, '/');
    }
  }
  for (const f of ['.mcp.json', 'mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', 'package.json']) if (existsSync(f)) return f;
  return 'mcp.json';
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  let parsed: ReturnType<typeof parseCli>;
  try {
    parsed = parseCli(argv);
  } catch (e) {
    if (e instanceof UsageError) {
      process.stderr.write(`mcpfuzz: ${e.message}\nRun mcpfuzz --help for usage.\n`);
      return 2;
    }
    throw e;
  }
  if (parsed === 'help') {
    process.stdout.write(`${HELP}\n`);
    return 0;
  }
  if (parsed === 'version') {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  const p = parsed;
  const err = (s: string) => {
    if (!p.quiet) process.stderr.write(`${s}\n`);
  };
  if (p.opts.dynamic) {
    err(
      'mcpfuzz: --dynamic CALLS THE SERVER\'S TOOLS with hostile arguments. Only scan servers you are allowed to test,\n' +
        '             ideally in a throwaway environment. ' +
        (p.opts.allowDestructive
          ? '--allow-destructive is on: tools that write, delete or execute WILL be called.'
          : 'Tools that look destructive (write, delete, exec, send…) are skipped; --allow-destructive includes them.'),
    );
  }
  p.opts.onProgress = (m) => err(`  · ${m}`);

  let result;
  try {
    result = await scan(p.opts);
  } catch (e) {
    process.stderr.write(`mcpfuzz: scan failed: ${(e as Error).message}\n`);
    return 2;
  }

  if (p.json) process.stdout.write(`${toJson(result)}\n`);
  else process.stdout.write(toPretty(result, { color: p.color, minSeverity: p.minSeverity }));
  if (p.out) writeFileSync(resolve(p.out), toJson(result));
  if (p.sarif) {
    const sarif = JSON.stringify(toSarif(result, { artifactUri: p.sarifUri ?? defaultSarifUri(p.opts) }), null, 2);
    if (p.sarif === '-') process.stdout.write(`${sarif}\n`);
    else writeFileSync(resolve(p.sarif), sarif);
  }

  if (p.failOn === 'none') return 0;
  const threshold = SEVERITY_ORDER[p.failOn];
  return result.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold) ? 1 : 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (e) => {
    process.stderr.write(`mcpfuzz: ${(e as Error).stack ?? e}\n`);
    process.exitCode = 2;
  },
);
