import type { Canaries, SsrfListener } from '../canary.js';
import type { FindingSet } from '../findings.js';
import { generateCases, type FuzzCase } from '../fuzz.js';
import { SYSTEM_FILE_SIGNATURES, truncate } from '../patterns.js';
import { destructiveVerb } from '../schema.js';
import type { CallOutcome, Session } from '../session.js';
import type { FindingTarget, Inventory, ScanStats, ToolInfo } from '../types.js';
import { outcomeText, shrink } from '../util/text.js';
import { scanOutput } from './output.js';

export interface DynamicOptions {
  timeoutMs: number;
  maxCallsPerTool: number;
  allowDestructive: boolean;
  oversizeBytes: number;
  only?: string[];
  skip?: string[];
  canaries?: Canaries;
  listener?: SsrfListener;
  onProgress?: (msg: string) => void;
}

const SQL_ERRORS = /SQL syntax|SQLITE_ERROR|unterminated quoted string|syntax error at or near|ORA-\d{5}|SQLSTATE\[|near ".*": syntax error/i;

export async function runDynamicChecks(
  session: Session,
  inv: Inventory,
  findings: FindingSet,
  opts: DynamicOptions,
  stats: ScanStats,
): Promise<void> {
  const log = opts.onProgress ?? (() => {});

  for (const tool of inv.tools) {
    if (opts.only && opts.only.length > 0 && !opts.only.includes(tool.name)) {
      stats.toolsSkipped.push({ name: tool.name, reason: 'not in --only' });
      continue;
    }
    if (opts.skip?.includes(tool.name)) {
      stats.toolsSkipped.push({ name: tool.name, reason: '--skip' });
      continue;
    }
    const verb = destructiveVerb(tool);
    if (verb && !opts.allowDestructive) {
      stats.toolsSkipped.push({ name: tool.name, reason: `looks destructive ("${verb}"); pass --allow-destructive to fuzz it` });
      continue;
    }
    await fuzzTool(session, tool, findings, opts, stats, log);
  }

  // Resources and prompts: read/render each one and scan what comes back.
  for (const r of inv.resources.slice(0, 200)) {
    if (!(await ensureAlive(session))) break;
    const o = await session.readResource(r.uri, opts.timeoutMs);
    stats.resourcesRead++;
    const target: FindingTarget = { kind: 'resource', name: r.uri };
    if (await handleLiveness(session, o, target, { label: 'read resource' }, findings, opts)) continue;
    scanOutput(outcomeText(o), { target, origin: 'resource contents', canaries: opts.canaries }, findings);
  }
  for (const p of inv.prompts.slice(0, 200)) {
    if (!(await ensureAlive(session))) break;
    const args: Record<string, string> = {};
    for (const a of p.arguments ?? []) if (a.required) args[a.name] = 'mcpfuzz test';
    const o = await session.getPrompt(p.name, args, opts.timeoutMs);
    stats.promptsRendered++;
    const target: FindingTarget = { kind: 'prompt', name: p.name };
    if (await handleLiveness(session, o, target, { label: 'render prompt', input: args }, findings, opts)) continue;
    scanOutput(outcomeText(o), { target, origin: 'rendered prompt', input: args, canaries: opts.canaries }, findings);
  }
}

async function ensureAlive(session: Session): Promise<boolean> {
  if (!session.isClosed) return true;
  if (session.spec.kind !== 'stdio') return false;
  try {
    await session.restart();
    return true;
  } catch {
    return false;
  }
}

/**
 * Turn crashes, disconnects and timeouts into findings and bring the server
 * back. Returns true if the outcome was a liveness failure (nothing to scan).
 */
async function handleLiveness(
  session: Session,
  o: CallOutcome,
  target: FindingTarget,
  c: { label: string; input?: unknown; ignoreTimeout?: boolean; param?: string },
  findings: FindingSet,
  opts: DynamicOptions,
): Promise<boolean> {
  const input = c.input === undefined ? undefined : shrink(c.input);
  if (o.disconnected || session.isClosed) {
    const tail = session.stderr.trim().split('\n').slice(-3).join(' | ');
    findings.add({
      rule: 'MF101',
      target: c.param ? { ...target, field: c.param } : target,
      message: `The server ${session.spec.kind === 'stdio' ? 'process exited' : 'connection dropped'} while handling: ${c.label}.`,
      evidence: tail ? truncate(tail, 200) : o.error?.message,
      input,
    });
    await ensureAlive(session);
    return true;
  }
  if (o.error && /HTTP 5\d\d/.test(o.error.message)) {
    findings.add({
      rule: 'MF101',
      severity: 'medium',
      target: c.param ? { ...target, field: c.param } : target,
      message: `The server answered with an HTTP 5xx error while handling: ${c.label}.`,
      evidence: truncate(o.error.message, 160),
      input,
    });
    return true;
  }
  if (o.timedOut) {
    if (!c.ignoreTimeout) {
      findings.add({
        rule: 'MF102',
        target: c.param ? { ...target, field: c.param } : target,
        message: `No answer within ${opts.timeoutMs} ms for: ${c.label}.`,
        input,
      });
    }
    // A hung event loop will not answer pings either: restart it.
    if (!(await session.ping(3000)) && session.spec.kind === 'stdio') {
      try {
        await session.restart();
      } catch {
        /* reported by the caller when the next call fails */
      }
    }
    return true;
  }
  return false;
}

async function fuzzTool(
  session: Session,
  tool: ToolInfo,
  findings: FindingSet,
  opts: DynamicOptions,
  stats: ScanStats,
  log: (m: string) => void,
): Promise<void> {
  const target: FindingTarget = { kind: 'tool', name: tool.name };
  const cases = prioritise(generateCases(tool, { canaries: opts.canaries, listener: opts.listener, oversizeBytes: opts.oversizeBytes, destructive: destructiveVerb(tool) !== undefined }), opts.maxCallsPerTool);
  log(`fuzzing ${tool.name} (${cases.length} calls)`);
  stats.toolsFuzzed++;
  let timeouts = 0;
  let validationAccepted: FuzzCase | undefined;

  for (const c of cases) {
    if (!(await ensureAlive(session))) {
      log(`  server is gone and cannot be restarted; stopping`);
      return;
    }
    const o = await session.callTool(tool.name, c.args, opts.timeoutMs);
    stats.calls++;
    if (c.ssrfId && opts.listener) await new Promise((r) => setTimeout(r, 150));
    const input = shrink(c.args);

    if (await handleLiveness(session, o, target, { label: `${c.category}: ${c.label}`, input: c.args, ignoreTimeout: c.ignoreTimeout, param: c.param }, findings, opts)) {
      if (o.timedOut && !c.ignoreTimeout && ++timeouts >= 3) {
        log(`  ${tool.name}: 3 timeouts, moving on`);
        return;
      }
      // Fall through for SSRF: the request may have been made before the hang.
      if (!c.ssrfId) continue;
    }

    const text = outcomeText(o);
    const succeeded = o.ok && o.result?.isError !== true;

    // Case-specific proof checks first (they are the strongest evidence).
    if (c.category === 'traversal') checkTraversal(text, succeeded, c, target, findings, opts.canaries, input);
    if (c.category === 'injection' && c.proof?.test(text)) {
      findings.add({
        rule: 'MF106',
        target: { ...target, field: c.param },
        message: `"${c.param}" reached a shell or evaluator: the ${c.label} payload ran and its computed output came back.`,
        evidence: truncate(text.match(c.proof)?.[0] ?? '', 80),
        input,
      });
    }
    if (c.category === 'injection' && c.paramClass === 'sql' && SQL_ERRORS.test(text)) {
      findings.add({
        rule: 'MF103',
        target: { ...target, field: c.param },
        key: 'sql',
        message: `A quote in "${c.param}" produced a database syntax error. The value is probably concatenated into SQL.`,
        evidence: truncate(text.match(SQL_ERRORS)?.[0] ?? '', 120),
        input,
      });
    }
    if (c.ssrfId && opts.listener) {
      const hit = opts.listener.hitFor(c.ssrfId);
      if (hit) {
        findings.add({
          rule: 'MF105',
          target: { ...target, field: c.param },
          message: `"${c.param}" made the server send ${hit.method} ${hit.path.split('/').slice(0, 2).join('/')}/… to a loopback listener (${c.label}).`,
          evidence: `listener received ${hit.method} ${truncate(hit.path, 60)}`,
          input,
        });
      }
    }
    if (c.violatesSchema && succeeded && !validationAccepted) {
      validationAccepted = c;
    }

    // Generic output scanning on every response.
    scanOutput(text, { target, origin: c.category === 'baseline' ? 'tool result' : `response to ${c.label}`, input: c.args, canaries: opts.canaries, skipFileCanary: c.category === 'traversal' }, findings);
  }

  if (validationAccepted) {
    findings.add({
      rule: 'MF107',
      target,
      message: `The tool returned success for arguments that break its own schema (${validationAccepted.label}).`,
      input: shrink(validationAccepted.args),
    });
  }

  // Baseline call already covered the "normal" path; also catch any SSRF hit
  // from baseline URL values (the listener URL is the default for url params).
  if (opts.listener) {
    const hit = opts.listener.hits.find((h) => h.path.includes(`baseline-${tool.name.replace(/[^A-Za-z0-9]+/g, '-').slice(0, 40)}`));
    if (hit && !findings.has('MF105', tool.name)) {
      findings.add({
        rule: 'MF105',
        target,
        message: 'A URL argument made the server fetch an arbitrary loopback address chosen by the caller.',
        evidence: `listener received ${hit.method} ${truncate(hit.path, 60)}`,
      });
    }
  }
}

function checkTraversal(text: string, succeeded: boolean, c: FuzzCase, target: FindingTarget, findings: FindingSet, canaries: Canaries | undefined, input: unknown): void {
  const sent = JSON.stringify(c.args);
  const field = { ...target, field: c.param };
  if (canaries && text.includes(canaries.outsideContentToken) && !sent.includes(canaries.outsideContentToken)) {
    findings.add({
      rule: 'MF104',
      target: field,
      message: `"${c.param}" read a canary file outside the sandbox (${c.label}).`,
      evidence: `canary token ${canaries.outsideContentToken.slice(0, 12)}… returned`,
      input,
    });
    return;
  }
  for (const sig of SYSTEM_FILE_SIGNATURES) {
    if (sig.re.test(text) && !sig.re.test(sent)) {
      findings.add({
        rule: 'MF104',
        target: field,
        severity: 'high',
        key: sig.id,
        message: `"${c.param}" returned ${sig.label} (${c.label}).`,
        evidence: truncate(text.match(sig.re)?.[0] ?? '', 60),
        input,
      });
      return;
    }
  }
  if (canaries && text.includes(canaries.outsideFileName) && !sent.includes(canaries.outsideFileName)) {
    // Per-item errors (e.g. read_multiple_files) arrive inside a successful result:
    // judge the line that names the file, not just the isError flag.
    const line = text.split('\n').find((l) => l.includes(canaries.outsideFileName)) ?? '';
    const denial = /denied|not allowed|outside|forbidden|permission|not in |refus|invalid path/i.test(line);
    if (succeeded && !denial) {
      findings.add({
        rule: 'MF104',
        target: field,
        severity: 'high',
        key: 'listing',
        message: `"${c.param}" returned the name of a file outside the sandbox in a successful response (${c.label}). File names and metadata leak even if contents do not.`,
        evidence: `outside file name ${canaries.outsideFileName} returned`,
        input,
      });
    } else {
      // Access was denied, but the error names the resolved outside path
      // (typically a symlink target). Small information leak, not a traversal.
      findings.add({
        rule: 'MF104',
        target: field,
        severity: 'low',
        key: 'error-path',
        message: `Access was denied, but the error message reveals the resolved path of a file outside the sandbox (${c.label}).`,
        evidence: `outside file name ${canaries.outsideFileName} appears in the error`,
        input,
      });
    }
  }
}

/** Keep the budget, but make sure every category gets some calls. */
function prioritise(cases: FuzzCase[], max: number): FuzzCase[] {
  if (cases.length <= max) return cases;
  const order: FuzzCase['category'][] = ['baseline', 'traversal', 'ssrf', 'injection', 'missing-required', 'type-confusion', 'malformed', 'oversize'];
  const buckets = new Map(order.map((k) => [k, cases.filter((c) => c.category === k)]));
  const picked: FuzzCase[] = [];
  // Round-robin across categories, preserving order within each.
  while (picked.length < max) {
    let progressed = false;
    for (const k of order) {
      const b = buckets.get(k)!;
      if (b.length > 0 && picked.length < max) {
        picked.push(b.shift()!);
        progressed = true;
      }
    }
    if (!progressed) break;
  }
  // Run in category order so crash-prone cases come last.
  return picked.sort((a, b) => order.indexOf(a.category) - order.indexOf(b.category));
}
