import type { Finding, ScanResult, Severity } from '../types.js';

export interface PrettyOptions {
  color: boolean;
  /** Hide findings below this severity in the list (they still count in the summary). */
  minSeverity?: Severity;
}

const ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export function toPretty(r: ScanResult, opts: PrettyOptions): string {
  const c = palette(opts.color);
  const sev: Record<Severity, (s: string) => string> = {
    critical: (s) => c.bold(c.bgRed(c.white(s))),
    high: (s) => c.bold(c.red(s)),
    medium: (s) => c.yellow(s),
    low: (s) => c.cyan(s),
    info: (s) => c.dim(s),
  };
  const lines: string[] = [];
  const inv = r.inventory;
  lines.push('');
  lines.push(`${c.bold('mcpfuzz')} ${c.dim(r.tool.version)}  ${c.dim('target')} ${r.target}`);
  lines.push(`${c.dim('server')}  ${inv.serverName} ${inv.serverVersion} over ${r.transport}  ${c.dim('|')}  ${inv.tools.length} tools, ${inv.resources.length} resources, ${inv.prompts.length} prompts`);
  const s = r.stats;
  lines.push(
    r.dynamic
      ? `${c.dim('mode')}    static + dynamic  ${c.dim('|')}  ${s.toolsFuzzed} tools fuzzed with ${s.calls} calls, ${s.resourcesRead} resources read, ${s.promptsRendered} prompts rendered, ${s.restarts} restarts, ${(s.durationMs / 1000).toFixed(1)} s`
      : `${c.dim('mode')}    static only (add ${c.bold('--dynamic')} to call tools)  ${c.dim('|')}  ${(s.durationMs / 1000).toFixed(1)} s`,
  );
  lines.push('');

  const min = ORDER.indexOf(opts.minSeverity ?? 'info');
  const shown = r.findings.filter((f) => ORDER.indexOf(f.severity) <= min);
  if (r.findings.length === 0) {
    lines.push(c.green('  No findings.'));
  }
  for (const f of shown) {
    lines.push(`  ${sev[f.severity](pad(f.severity.toUpperCase(), 8))} ${c.bold(f.ruleId)} ${f.title}`);
    lines.push(`           ${c.dim(where(f))}`);
    lines.push(`           ${f.message}`);
    if (f.evidence) lines.push(`           ${c.dim('evidence')} ${f.evidence}`);
    if (f.input !== undefined) lines.push(`           ${c.dim('input')}    ${oneLine(f.input)}`);
    lines.push('');
  }
  const hidden = r.findings.length - shown.length;
  if (hidden > 0) lines.push(c.dim(`  … ${hidden} lower-severity finding(s) hidden; use --min-severity info to show all.`), '');

  if (s.toolsSkipped.length > 0) {
    lines.push(c.dim(`  skipped: ${s.toolsSkipped.map((t) => `${t.name} (${t.reason})`).join(', ')}`), '');
  }
  const counts = ORDER.map((k) => [k, r.findings.filter((f) => f.severity === k).length] as const);
  lines.push(`  ${c.bold('Summary')}  ${counts.map(([k, n]) => (n > 0 ? sev[k](`${n} ${k}`) : c.dim(`0 ${k}`))).join('  ')}`);
  lines.push('');
  return lines.join('\n');
}

function where(f: Finding): string {
  return `${f.target.kind} ${f.target.name}${f.target.field ? ` › ${f.target.field}` : ''}`;
}

function oneLine(v: unknown): string {
  const s = JSON.stringify(v) ?? String(v);
  return s.length > 160 ? `${s.slice(0, 159)}…` : s;
}

const pad = (s: string, n: number) => s.padEnd(n, ' ');

function palette(on: boolean) {
  const wrap = (open: number, close: number) => (s: string) => (on ? `\u001b[${open}m${s}\u001b[${close}m` : s);
  return {
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    red: wrap(31, 39),
    green: wrap(32, 39),
    yellow: wrap(33, 39),
    cyan: wrap(36, 39),
    white: wrap(97, 39),
    bgRed: wrap(41, 49),
  };
}
