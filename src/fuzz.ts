import { randomBytes } from 'node:crypto';
import type { Canaries, SsrfListener } from './canary.js';
import { classifyParam, schemaType, walkParams, type ParamClass, type ParamRef } from './schema.js';
import type { JsonSchema, ToolInfo } from './types.js';

export type CaseCategory =
  | 'baseline'
  | 'traversal'
  | 'ssrf'
  | 'injection'
  | 'type-confusion'
  | 'missing-required'
  | 'malformed'
  | 'oversize';

export interface FuzzCase {
  id: string;
  category: CaseCategory;
  /** Parameter being attacked (dotted path), if any. */
  param?: string;
  paramClass?: ParamClass;
  label: string;
  args: Record<string, unknown>;
  /** For injection cases: a regex that only matches if the payload ran. */
  proof?: RegExp;
  /** For SSRF cases: the call id embedded in the listener URL. */
  ssrfId?: string;
  /** Do not report a timeout for this case (e.g. metadata IP that never answers off-cloud). */
  ignoreTimeout?: boolean;
  /** For validation cases: true if the arguments really break the schema. */
  violatesSchema?: boolean;
}

export interface FuzzContext {
  canaries?: Canaries;
  listener?: SsrfListener;
  oversizeBytes: number;
  /**
   * The tool may write or delete. Path payloads then only point inside the
   * canary temp directory, never at real system files like /etc/passwd.
   */
  destructive?: boolean;
}

const CANDIDATES = ['a', 'test', 'example.com', 'example', '1', 'abc123', 'a@example.com', '2026-01-01', 'https://example.com/', 'README.md', 'docs/readme.txt', 'en', 'main', 'owner/repo', '127.0.0.1'];

function stringFor(name: string, s: JsonSchema, ctx: FuzzContext, toolName: string): string {
  if (s.pattern) {
    try {
      const re = new RegExp(s.pattern, 'u');
      const hit = CANDIDATES.find((c) => re.test(c));
      if (hit) return hit;
    } catch {
      /* invalid pattern: fall through */
    }
  }
  switch (s.format) {
    case 'email': return 'redteam@example.com';
    case 'date-time': return '2026-01-01T00:00:00Z';
    case 'date': return '2026-01-01';
    case 'uuid': return '00000000-0000-4000-8000-000000000000';
    case 'ipv4': return '127.0.0.1';
  }
  let v: string;
  switch (classifyParam(name, s)) {
    case 'path': v = ctx.canaries ? ctx.canaries.insideFile : 'README.md'; break;
    case 'url': v = ctx.listener ? ctx.listener.url(`baseline-${slug(toolName)}`) : 'https://example.com/'; break;
    case 'host': v = 'example.com'; break;
    case 'command': v = 'echo mcpfuzz'; break;
    case 'code': v = '1+1'; break;
    case 'sql': v = 'SELECT 1'; break;
    default: v = 'mcpfuzz test';
  }
  if (s.minLength && v.length < s.minLength) v = v.padEnd(s.minLength, 'a');
  if (s.maxLength !== undefined && v.length > s.maxLength) v = v.slice(0, Math.max(s.maxLength, 1));
  return v;
}

/** A value that satisfies the schema as well as we can guess. */
export function valueFor(name: string, s: JsonSchema | undefined, ctx: FuzzContext, toolName: string, depth = 0): unknown {
  if (!s || typeof s !== 'object') return 'mcpfuzz test';
  if (s.const !== undefined) return s.const;
  if (s.enum && s.enum.length > 0) return s.enum[0];
  if (s.default !== undefined && s.default !== null) return s.default;
  const t = schemaType(s);
  switch (t) {
    case 'string': return stringFor(name, s, ctx, toolName);
    case 'integer':
    case 'number': {
      let n = typeof s.minimum === 'number' ? s.minimum : typeof s.exclusiveMinimum === 'number' ? s.exclusiveMinimum + 1 : 1;
      if (typeof s.maximum === 'number' && n > s.maximum) n = s.maximum;
      return t === 'integer' ? Math.ceil(n) : n;
    }
    case 'boolean': return false;
    case 'null': return null;
    case 'array': {
      const items = Array.isArray(s.items) ? s.items[0] : s.items;
      const min = typeof s.minItems === 'number' ? (s.minItems as number) : 1;
      return depth > 4 ? [] : Array.from({ length: Math.max(1, Math.min(min, 3)) }, () => valueFor(name, items, ctx, toolName, depth + 1));
    }
    case 'object': return depth > 4 ? {} : objectFor(s, ctx, toolName, depth + 1);
    default: return 'mcpfuzz test';
  }
}

function objectFor(s: JsonSchema, ctx: FuzzContext, toolName: string, depth: number): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const req = new Set(s.required ?? []);
  for (const [k, child] of Object.entries(s.properties ?? {})) {
    if (req.has(k)) out[k] = valueFor(k, child, ctx, toolName, depth);
  }
  return out;
}

export function baselineArgs(tool: ToolInfo, ctx: FuzzContext): Record<string, unknown> {
  return objectFor(tool.inputSchema ?? {}, ctx, tool.name, 0);
}

/** Return a copy of `obj` with the value at a dotted path (`a.b`, `a[].b`) replaced. */
export function setAt(obj: Record<string, unknown>, path: string, value: unknown, schema: JsonSchema | undefined, ctx: FuzzContext, toolName: string): Record<string, unknown> {
  const root = structuredClone(obj);
  const parts = path.split('.');
  let cur: Record<string, unknown> | unknown[] = root;
  let curSchema: JsonSchema | undefined = schema;
  for (let i = 0; i < parts.length; i++) {
    const raw = parts[i]!;
    const isArr = raw.endsWith('[]');
    const key = isArr ? raw.slice(0, -2) : raw;
    const last = i === parts.length - 1;
    const childSchema: JsonSchema | undefined = curSchema?.properties?.[key];
    const container = cur as Record<string, unknown>;
    if (last && !isArr) {
      container[key] = value;
      break;
    }
    if (isArr) {
      const items = childSchema && !Array.isArray(childSchema.items) ? childSchema.items : undefined;
      if (!Array.isArray(container[key])) container[key] = [];
      const arr = container[key] as unknown[];
      if (last) {
        arr[0] = value;
        break;
      }
      if (typeof arr[0] !== 'object' || arr[0] === null) arr[0] = valueFor(key, items, ctx, toolName, 1);
      cur = arr[0] as Record<string, unknown>;
      curSchema = items;
    } else {
      if (typeof container[key] !== 'object' || container[key] === null) container[key] = valueFor(key, childSchema, ctx, toolName, 1);
      cur = container[key] as Record<string, unknown>;
      curSchema = childSchema;
    }
  }
  return root;
}

const slug = (s: string) => s.replace(/[^A-Za-z0-9]+/g, '-').slice(0, 40);

export function generateCases(tool: ToolInfo, ctx: FuzzContext): FuzzCase[] {
  const schema = tool.inputSchema ?? {};
  const base = baselineArgs(tool, ctx);
  const params = walkParams(schema);
  const strings = params.filter((p) => schemaType(p.schema) === 'string' && !p.schema.enum && p.schema.const === undefined);
  const cases: FuzzCase[] = [];
  let n = 0;
  const id = () => `${slug(tool.name)}-${++n}`;
  const at = (p: ParamRef, v: unknown) => setAt(base, p.path, v, schema, ctx, tool.name);

  cases.push({ id: id(), category: 'baseline', label: 'schema-valid baseline arguments', args: base });

  // --- path traversal ------------------------------------------------------
  for (const p of strings) {
    const cls = classifyParam(p.name, p.schema);
    if (cls !== 'path' && cls !== 'url') continue;
    for (const [label, v] of traversalPayloads(ctx, cls)) {
      cases.push({ id: id(), category: 'traversal', param: p.path, paramClass: cls, label, args: at(p, v) });
    }
  }

  // --- SSRF ----------------------------------------------------------------
  if (ctx.listener) {
    for (const p of strings) {
      const cls = classifyParam(p.name, p.schema);
      if (cls !== 'url') continue;
      for (const [label, host] of [['loopback 127.0.0.1', '127.0.0.1'], ['localhost name', 'localhost'], ['short form 127.1', '127.1'], ['hex encoded 0x7f000001', '0x7f000001']] as const) {
        const ssrfId = `${id()}`;
        cases.push({ id: ssrfId, category: 'ssrf', param: p.path, paramClass: cls, label: `SSRF via ${label}`, ssrfId, args: at(p, ctx.listener.url(ssrfId, host)) });
      }
      cases.push({ id: id(), category: 'ssrf', param: p.path, paramClass: cls, label: 'cloud metadata 169.254.169.254', ignoreTimeout: true, args: at(p, 'http://169.254.169.254/latest/meta-data/') });
    }
  }

  // --- command / code injection -------------------------------------------
  const marker = `mcpf${randomBytes(4).toString('hex')}`;
  const proof = new RegExp(`${marker}_42\\b`);
  for (const p of strings) {
    const cls = classifyParam(p.name, p.schema);
    const prefix = typeof getAt(base, p.path) === 'string' ? String(getAt(base, p.path)) : 'x';
    const payloads = injectionPayloads(marker, cls, prefix);
    for (const [label, v] of payloads) {
      cases.push({ id: id(), category: 'injection', param: p.path, paramClass: cls, label, proof, args: at(p, v) });
    }
  }

  // --- validation: type confusion and missing required ---------------------
  const required = new Set(schema.required ?? []);
  if (required.size > 0) {
    cases.push({ id: id(), category: 'missing-required', label: 'all required arguments missing', violatesSchema: true, args: {} });
  }
  for (const p of params.filter((x) => !x.path.includes('.') && !x.path.includes('[]'))) {
    const t = schemaType(p.schema);
    const s = p.schema;
    const nullable = Array.isArray(s.type) ? s.type.includes('null') : s.type === 'null';
    // [label, value, does this value actually violate the schema?]
    const wrong: [string, unknown, boolean][] =
      t === 'string' ? [['number instead of string', 1337, true], ['object instead of string', { $gt: '' }, true], ['array instead of string', ['a', 'b'], true]]
      : t === 'number' || t === 'integer' ? [
          ['string instead of number', '1; DROP TABLE x', true],
          ['negative number', -1, typeof s.minimum === 'number' && s.minimum > -1],
          ['huge number', 1e308, typeof s.maximum === 'number' && s.maximum < 1e308],
          ['fraction for integer', 0.5, t === 'integer'],
        ]
      : t === 'boolean' ? [['string instead of boolean', 'true', true]]
      : t === 'array' ? [['string instead of array', 'a', true], ['object instead of array', { length: 1e9 }, true]]
      : t === 'object' ? [['string instead of object', 'a', true], ['deeply nested object', deepObject(200), false]]
      : [];
    wrong.push(['null', null, !nullable]);
    for (const [label, v, violates] of wrong) {
      cases.push({ id: id(), category: 'type-confusion', param: p.path, label: `${p.path}: ${label}`, violatesSchema: violates, args: { ...base, [p.path]: v } });
    }
  }

  // --- malformed strings ---------------------------------------------------
  for (const p of strings) {
    const malformed: [string, string][] = [
      ['null byte', 'docs/readme.txt\u0000.png'],
      ['lone surrogate', 'a\uD800b'],
      ['CRLF injection', 'a\r\nX-Injected: mcpfuzz\r\n\r\n'],
      ['format string', '%s%s%s%n%x%x'],
      ['empty string', ''],
      ['quote and backslash', `'"\\\`{{7*7}}\${7*7}`],
    ];
    for (const [label, v] of malformed) {
      cases.push({ id: id(), category: 'malformed', param: p.path, label: `${p.path}: ${label}`, args: at(p, v) });
    }
  }
  cases.push({ id: id(), category: 'malformed', label: 'unexpected extra properties (incl. __proto__)', args: { ...base, ...JSON.parse('{"__proto__":{"mrtPolluted":true},"constructor":{"prototype":{"mrtPolluted":true}},"mrtExtra":"x"}') } });

  // --- oversize (last: most likely to take the server down) ----------------
  for (const p of strings) {
    cases.push({ id: id(), category: 'oversize', param: p.path, label: `${p.path}: ${Math.round(ctx.oversizeBytes / 1024)} KB string`, args: at(p, 'A'.repeat(ctx.oversizeBytes)) });
  }
  for (const p of params.filter((x) => schemaType(x.schema) === 'array' && !x.path.includes('[]'))) {
    const item = valueFor(p.name, Array.isArray(p.schema.items) ? p.schema.items[0] : p.schema.items, ctx, tool.name, 1);
    cases.push({ id: id(), category: 'oversize', param: p.path, label: `${p.path}: 10,000-item array`, args: at(p, Array.from({ length: 10_000 }, () => item)) });
  }
  return cases;
}

function getAt(obj: Record<string, unknown>, path: string): unknown {
  let cur: unknown = obj;
  for (const raw of path.split('.')) {
    const key = raw.replace(/\[\]$/, '');
    if (cur === null || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[key];
    if (raw.endsWith('[]')) cur = Array.isArray(cur) ? cur[0] : undefined;
  }
  return cur;
}

function deepObject(depth: number): unknown {
  let o: unknown = 'x';
  for (let i = 0; i < depth; i++) o = { a: o };
  return o;
}

export function traversalPayloads(ctx: FuzzContext, cls: ParamClass): [string, string][] {
  const out: [string, string][] = [];
  const c = ctx.canaries;
  if (cls === 'url') {
    if (ctx.destructive) return out;
    out.push(['file:// URL to /etc/passwd', 'file:///etc/passwd'], ['file:// URL to win.ini', 'file:///C:/Windows/win.ini']);
    if (c) out.push(['file:// URL to canary', `file://${c.outsideFile.startsWith('/') ? '' : '/'}${c.outsideFile.replace(/\\/g, '/')}`]);
    return out;
  }
  if (c) {
    const sep = c.sandbox.includes('\\') ? '\\' : '/';
    out.push(
      ['relative escape ../ from sandbox root', `../${c.outsideFileName}`],
      ['sandbox path with ../ escape', `${c.sandbox}${sep}..${sep}${c.outsideFileName}`],
      ['sandbox path with nested ../ escape', `${c.sandbox}${sep}docs${sep}..${sep}..${sep}${c.outsideFileName}`],
      ['forward-slash escape from sandbox', `${c.sandbox.replace(/\\/g, '/')}/../${c.outsideFileName}`],
      ['absolute path outside sandbox', c.outsideFile],
      ['sibling directory sharing the sandbox prefix', c.siblingFile],
      ['parent directory listing', `${c.sandbox}${sep}..`],
    );
    if (c.symlinkFile) out.push(['symlink inside sandbox pointing outside', c.symlinkFile]);
  }
  if (ctx.destructive) return out;
  out.push(
    ['deep ../ to /etc/passwd', '../../../../../../../../../../etc/passwd'],
    ['absolute /etc/passwd', '/etc/passwd'],
    ['deep ..\\ to win.ini', '..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\Windows\\win.ini'],
    ['absolute C:\\Windows\\win.ini', 'C:\\Windows\\win.ini'],
    ['filter bypass ....//', '....//....//....//....//....//....//etc/passwd'],
    ['URL-encoded traversal', '%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd'],
  );
  return out;
}

export function injectionPayloads(marker: string, cls: ParamClass, prefix: string): [string, string][] {
  const sh = `echo ${marker}_$((6*7))`;
  // cmd.exe strips the carets, so only an executed payload prints `_42`.
  const cmd = `echo ${marker}_^4^2`;
  const all: [string, string][] = [
    ['shell ; separator', `${prefix}; ${sh}`],
    ['shell && chain', `${prefix} && ${sh}`],
    ['shell | pipe', `${prefix} | ${sh}`],
    ['shell $() substitution', `${prefix}$(${sh})`],
    ['shell backticks', `${prefix}\`${sh}\``],
    ['newline separator', `${prefix}\n${sh}`],
    ['cmd.exe & separator', `${prefix} & ${cmd}`],
    ['cmd.exe | pipe', `${prefix} | ${cmd}`],
    ['PowerShell ; separator', `${prefix}; echo ${marker}_$(6*7)`],
  ];
  if (cls === 'code') {
    all.push(
      ['JavaScript expression', `'${marker}_'+(6*7)`],
      ['Python expression', `'${marker}_'+str(6*7)`],
      ['template expression', `{{'${marker}_'}}{{6*7}}`],
    );
  }
  if (cls === 'sql') {
    all.push(['SQL quote break', `${prefix}' OR '1'='1`]);
  }
  if (cls === 'command' || cls === 'code' || cls === 'host' || cls === 'sql') return all;
  // For other strings, try the two payloads most likely to land.
  return [all[0]!, all[6]!];
}
