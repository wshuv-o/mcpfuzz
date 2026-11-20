import { createCanaries, SsrfListener, type Canaries } from './canary.js';
import { runDynamicChecks } from './checks/dynamic.js';
import { runStaticChecks } from './checks/static.js';
import { FindingSet } from './findings.js';
import { Session, type TargetSpec } from './session.js';
import type { ScanResult, ScanStats } from './types.js';
import { VERSION } from './version.js';

export interface ScanOptions {
  /** `http(s)://…` for Streamable HTTP (or a URL ending in /sse for legacy SSE). */
  url?: string;
  /** Command to spawn for stdio. `{sandbox}` in args is replaced with the canary sandbox path. */
  command?: string;
  args?: string[];
  cwd?: string;
  /** Extra environment for the spawned server. */
  env?: Record<string, string>;
  /** Extra HTTP headers (e.g. Authorization) for HTTP targets. */
  headers?: Record<string, string>;
  /** Call tools, read resources, render prompts. Off by default. */
  dynamic?: boolean;
  allowDestructive?: boolean;
  /** Plant canary env vars and files (stdio only). Default true. */
  canaries?: boolean;
  timeoutMs?: number;
  connectTimeoutMs?: number;
  maxCallsPerTool?: number;
  oversizeBytes?: number;
  only?: string[];
  skip?: string[];
  onProgress?: (msg: string) => void;
}

/** Environment variables passed through to the server besides the SDK's safe defaults. */
function passthroughEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    // npm/npx need their cache and registry config to start `npx -y some-server`.
    if (/^npm_config_/i.test(k) || k === 'TMP' || k === 'TMPDIR' || k === 'TEMP') out[k] = v;
  }
  return out;
}

export async function scan(opts: ScanOptions): Promise<ScanResult> {
  const started = Date.now();
  const startedAt = new Date().toISOString();
  const log = opts.onProgress ?? (() => {});
  const stats: ScanStats = { toolsFuzzed: 0, toolsSkipped: [], calls: 0, restarts: 0, resourcesRead: 0, promptsRendered: 0, durationMs: 0 };
  const findings = new FindingSet();

  let canaries: Canaries | undefined;
  let spec: TargetSpec;
  let targetLabel: string;
  if (opts.url) {
    spec = { kind: 'http', url: opts.url, headers: opts.headers ?? {} };
    targetLabel = opts.url;
  } else if (opts.command) {
    if (opts.canaries !== false) canaries = createCanaries();
    const args = (opts.args ?? []).map((a) => (canaries ? a.split('{sandbox}').join(canaries.sandbox) : a));
    const sub = (v: string) => (canaries ? v.split('{sandbox}').join(canaries.sandbox) : v);
    const env: Record<string, string> = { ...passthroughEnv() };
    for (const [k, v] of Object.entries(opts.env ?? {})) env[k] = sub(v);
    if (canaries) for (const c of canaries.env) env[c.name] = c.value;
    spec = { kind: 'stdio', command: opts.command, args, env, cwd: opts.cwd };
    targetLabel = [opts.command, ...(opts.args ?? [])].join(' ');
  } else {
    throw new Error('either url or command is required');
  }

  const listener = opts.dynamic ? new SsrfListener() : undefined;
  const session = new Session(spec, opts.connectTimeoutMs ?? 60_000);
  try {
    if (listener) await listener.start();
    log(`connecting to ${targetLabel}`);
    try {
      await session.connect();
    } catch (e) {
      const tail = session.stderr.trim().split(/\r?\n/).slice(-8).join('\n');
      throw new Error(`could not connect: ${(e as Error).message}${tail ? `\nserver stderr:\n${tail}` : ''}`);
    }
    const inventory = await session.inventory();
    log(`${inventory.serverName} ${inventory.serverVersion}: ${inventory.tools.length} tools, ${inventory.resources.length} resources, ${inventory.prompts.length} prompts`);

    runStaticChecks(inventory, findings);
    if (canaries) {
      const advertised = JSON.stringify(inventory);
      for (const c of canaries.env) {
        if (advertised.includes(c.token)) {
          findings.add({ rule: 'MF301', target: { kind: 'server', name: inventory.serverName }, key: c.name, message: `Advertised metadata contains the canary value planted in $${c.name}.` });
        }
      }
    }

    if (opts.dynamic) {
      await runDynamicChecks(session, inventory, findings, {
        timeoutMs: opts.timeoutMs ?? 10_000,
        maxCallsPerTool: opts.maxCallsPerTool ?? 150,
        allowDestructive: opts.allowDestructive ?? false,
        oversizeBytes: opts.oversizeBytes ?? 100_000,
        only: opts.only,
        skip: opts.skip,
        canaries,
        listener,
        onProgress: log,
      }, stats);
    }

    stats.restarts = session.restarts;
    stats.durationMs = Date.now() - started;
    return {
      tool: { name: 'mcpfuzz', version: VERSION },
      target: targetLabel,
      transport: spec.kind,
      startedAt,
      dynamic: !!opts.dynamic,
      inventory,
      findings: findings.list(),
      stats,
    };
  } finally {
    await session.close();
    if (listener) await listener.stop();
    canaries?.cleanup();
  }
}
