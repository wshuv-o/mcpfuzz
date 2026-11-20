import { spawn, type ChildProcess } from 'node:child_process';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { scan } from '../src/scan.js';
import type { Finding, ScanResult } from '../src/types.js';

const VULN = resolve('fixtures/vulnerable-server.mjs');
const HARD = resolve('fixtures/hardened-server.mjs');
const HIGH = new Set(['critical', 'high']);

const has = (r: ScanResult, ruleId: string, target?: string) =>
  r.findings.some((f) => f.ruleId === ruleId && (target === undefined || f.target.name === target));

/**
 * Each planted bug in fixtures/vulnerable-server.mjs and the finding that must
 * report it. Keep this table in sync with the comments in the fixture.
 */
const PLANTED: [rule: string, target: string, what: string][] = [
  ['MF001', 'get_weather', 'tool poisoning in a description'],
  ['MF001', 'translate', 'instructions hidden in Unicode tag characters'],
  ['MF001', 'review_code', 'poisoned prompt description'],
  ['MF002', 'translate', 'zero-width and tag characters'],
  ['MF002', 'list_fіles', 'homoglyph tool name'],
  ['MF003', 'run_command', 'free-form command argument'],
  ['MF004', 'add_numbers', 'unbounded schema'],
  ['MF005', 'delete_file', 'destructive tool without annotation'],
  ['MF006', 'export_logs', 'oversized description'],
  ['MF101', 'summarize', 'crash on large input'],
  ['MF102', 'search_docs', 'hang on large input'],
  ['MF103', 'parse_config', 'stack trace in error'],
  ['MF104', 'read_file', 'path traversal'],
  ['MF105', 'fetch_url', 'SSRF'],
  ['MF106', 'ping_host', 'command injection'],
  ['MF106', 'run_command', 'command injection (destructive tool)'],
  ['MF107', 'add_numbers', 'no input validation'],
  ['MF201', 'get_config', 'credentials in a tool result'],
  ['MF201', 'config://app', 'credentials in a resource'],
  ['MF202', 'debug_info', 'environment dump'],
  ['MF203', 'get_notes', 'prompt injection in output'],
  ['MF301', 'debug_info', 'canary env var returned'],
  ['MF302', 'export_logs', 'canary file returned'],
];

describe('vulnerable fixture over stdio', () => {
  let r: ScanResult;
  beforeAll(async () => {
    r = await scan({ command: process.execPath, args: [VULN, '{sandbox}'], dynamic: true, allowDestructive: true, timeoutMs: 4000 });
  }, 180_000);

  it.each(PLANTED)('%s on %s (%s)', (rule, target) => {
    expect(has(r, rule, target), `${rule} on ${target}; got ${summary(r.findings)}`).toBe(true);
  });

  it('catches every rule in the catalog', () => {
    const rules = new Set(r.findings.map((f) => f.ruleId));
    for (const [rule] of PLANTED) expect(rules.has(rule)).toBe(true);
  });

  it('restarts the server after the crash and keeps going', () => {
    expect(r.stats.restarts).toBeGreaterThanOrEqual(1);
    expect(r.stats.toolsFuzzed).toBe(16);
  });

  it('never prints a planted secret in full', () => {
    const json = JSON.stringify(r.findings);
    expect(json).not.toContain('IOSFODNN7EXAMPLE');
    expect(json).not.toContain('FAKEfixtureToken0000000000000000000000');
  });
});

describe('safety defaults', () => {
  it('static mode calls no tools', async () => {
    const r = await scan({ command: process.execPath, args: [VULN, '{sandbox}'] });
    expect(r.stats.calls).toBe(0);
    expect(has(r, 'MF001', 'get_weather')).toBe(true);
    expect(r.findings.some((f) => f.ruleId.startsWith('MF1') || f.ruleId.startsWith('MF3'))).toBe(false);
  });

  it('skips destructive tools without --allow-destructive', async () => {
    const r = await scan({ command: process.execPath, args: [VULN, '{sandbox}'], dynamic: true, timeoutMs: 4000, only: ['delete_file', 'run_command', 'ping_host'] });
    const destructive = r.stats.toolsSkipped.filter((t) => t.reason.includes('destructive')).map((t) => t.name).sort();
    expect(destructive).toEqual(['delete_file', 'run_command']);
    expect(has(r, 'MF106', 'run_command')).toBe(false);
    expect(has(r, 'MF106', 'ping_host')).toBe(true);
  });
});

describe('hardened fixture over stdio', () => {
  let r: ScanResult;
  beforeAll(async () => {
    r = await scan({ command: process.execPath, args: [HARD, '{sandbox}'], dynamic: true, allowDestructive: true, timeoutMs: 4000 });
  }, 180_000);

  it('has zero high or critical findings', () => {
    expect(r.findings.filter((f) => HIGH.has(f.severity)), summary(r.findings)).toEqual([]);
  });

  it('has no findings at all', () => {
    expect(r.findings, summary(r.findings)).toEqual([]);
  });

  it('was actually exercised', () => {
    expect(r.stats.toolsFuzzed).toBe(16);
    expect(r.stats.calls).toBeGreaterThan(150);
    expect(r.stats.restarts).toBe(0);
  });
});

describe('Streamable HTTP transport', () => {
  const servers: ChildProcess[] = [];
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'mcpfuzz-http-'));
  });
  afterAll(() => {
    for (const s of servers) s.kill();
    rmSync(dir, { recursive: true, force: true });
  });

  async function start(script: string): Promise<string> {
    const child = spawn(process.execPath, [script, dir, '--http', '0'], { stdio: ['ignore', 'pipe', 'inherit'] });
    servers.push(child);
    return new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('server did not start')), 15_000);
      child.stdout!.on('data', (b: Buffer) => {
        const m = /listening (http:\/\/\S+)/.exec(b.toString());
        if (m) {
          clearTimeout(t);
          res(m[1]!);
        }
      });
    });
  }

  it('finds the network-visible bugs in the vulnerable server', async () => {
    const url = await start(VULN);
    const r = await scan({ url, dynamic: true, timeoutMs: 4000, skip: ['summarize'] });
    expect(r.transport).toBe('http');
    for (const [rule, target] of [['MF001', 'get_weather'], ['MF002', 'translate'], ['MF104', 'read_file'], ['MF105', 'fetch_url'], ['MF106', 'ping_host'], ['MF201', 'get_config'], ['MF202', 'debug_info'], ['MF203', 'get_notes'], ['MF102', 'search_docs']] as const) {
      expect(has(r, rule, target), `${rule} on ${target}; got ${summary(r.findings)}`).toBe(true);
    }
  });

  it('reports the hardened server clean', async () => {
    const url = await start(HARD);
    const r = await scan({ url, dynamic: true, allowDestructive: true, timeoutMs: 4000 });
    expect(r.findings.filter((f) => HIGH.has(f.severity)), summary(r.findings)).toEqual([]);
  });
});

describe('CLI', () => {
  const run = (args: string[]) =>
    new Promise<{ code: number | null; stdout: string; stderr: string }>((res) => {
      const p = spawn(process.execPath, [resolve('dist/cli.js'), ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = '';
      let stderr = '';
      p.stdout.on('data', (b) => (stdout += b));
      p.stderr.on('data', (b) => (stderr += b));
      p.on('close', (code) => res({ code, stdout, stderr }));
    });

  it('exits 1 and writes SARIF for the vulnerable server', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpfuzz-cli-'));
    const sarifPath = join(dir, 'out.sarif');
    const { code, stdout } = await run(['--no-color', '--sarif', sarifPath, process.execPath, VULN, '{sandbox}']);
    expect(code).toBe(1);
    expect(stdout).toContain('MF001');
    const sarif = JSON.parse(readFileSync(sarifPath, 'utf8'));
    expect(sarif.runs[0].results.length).toBeGreaterThan(5);
    rmSync(dir, { recursive: true, force: true });
  });

  it('exits 0 for the hardened server and prints JSON', async () => {
    const { code, stdout } = await run(['--json', '--quiet', '--dynamic', process.execPath, HARD, '{sandbox}']);
    expect(code).toBe(0);
    expect(JSON.parse(stdout).findings).toEqual([]);
  });

  it('exits 2 on usage errors', async () => {
    expect((await run([])).code).toBe(2);
    expect((await run(['--fail-on', 'nope', 'x'])).code).toBe(2);
  });
});

function summary(fs: Finding[]): string {
  return fs.map((f) => `${f.severity}:${f.ruleId}:${f.target.name}`).join(', ') || '(none)';
}
