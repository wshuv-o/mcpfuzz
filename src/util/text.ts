import type { CallOutcome } from '../session.js';

/** Flatten everything a server sent back into one string for scanning. */
export function outcomeText(o: CallOutcome): string {
  const parts: string[] = [];
  if (o.result) collect(o.result, parts, 0);
  if (o.error) {
    parts.push(o.error.message);
    if (o.error.data !== undefined) parts.push(safeJson(o.error.data));
  }
  return parts.join('\n');
}

function collect(v: unknown, out: string[], depth: number): void {
  if (depth > 8 || v === null || v === undefined) return;
  if (typeof v === 'string') {
    out.push(v);
    return;
  }
  if (Array.isArray(v)) {
    for (const x of v) collect(x, out, depth + 1);
    return;
  }
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    // Skip binary payloads: they are base64 and only produce false positives.
    for (const [k, x] of Object.entries(o)) {
      if ((k === 'data' || k === 'blob') && typeof x === 'string' && x.length > 256) continue;
      if (k === 'mimeType' || k === 'type' || k === 'uri' || k === 'annotations' || k === '_meta') continue;
      if (typeof x === 'string' || typeof x === 'object') collect(x, out, depth + 1);
      else if (typeof x === 'number' || typeof x === 'boolean') continue;
    }
  }
}

export function safeJson(v: unknown, max = 100_000): string {
  try {
    const s = JSON.stringify(v);
    return s.length > max ? s.slice(0, max) : s;
  } catch {
    return String(v);
  }
}

/** Truncate long strings inside an argument object for reports. */
export function shrink(v: unknown, max = 120): unknown {
  if (typeof v === 'string') return v.length > max ? `${v.slice(0, max)}…(${v.length} chars)` : v;
  if (Array.isArray(v)) return v.slice(0, 10).map((x) => shrink(x, max));
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>).slice(0, 20)) out[k] = shrink(x, max);
    return out;
  }
  return v;
}
