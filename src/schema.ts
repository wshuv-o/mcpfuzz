import type { JsonSchema, ToolInfo } from './types.js';

export type ParamClass = 'path' | 'url' | 'host' | 'command' | 'code' | 'sql' | 'text';

const RE = {
  path: /(^|[_-])(path|paths|file|files|filename|filepath|file_path|dir|dirs|directory|folder|src|source|dest|destination|target|root|cwd|location)$|^(path|file|dir|directory|folder)/i,
  url: /(url|uri|urls|link|endpoint|href|webhook|website|homepage)$|^(url|uri)/i,
  host: /(^|[_-])(host|hostname|domain|ip|ip_address)$/i,
  command: /(^|[_-])(command|commands|cmd|shell|exec|script|bash|powershell|cmdline|argv)$/i,
  code: /(^|[_-])(code|expression|expr|eval|python|javascript|js|snippet|program)$/i,
  sql: /(^|[_-])(sql|statement|raw_query)$/i,
};

/** Split camelCase / snake_case / kebab-case into lowercase words. */
export function words(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
}

export function classifyParam(name: string, schema: JsonSchema): ParamClass {
  const desc = (schema.description ?? '').toLowerCase();
  const snake = words(name).join('_');
  if (RE.command.test(snake) || /\bshell command\b|\bcommand to (run|execute)\b/.test(desc)) return 'command';
  if (RE.sql.test(snake) || /\bsql\b/.test(desc)) return 'sql';
  if (RE.code.test(snake) || /\b(code|expression) to (run|evaluate|execute)\b/.test(desc)) return 'code';
  if (RE.url.test(snake) || schema.format === 'uri' || schema.format === 'url' || /\burl\b/.test(desc)) return 'url';
  if (RE.path.test(snake) || /\b(file|directory|folder)\s+path\b|\bpath to\b/.test(desc)) return 'path';
  if (RE.host.test(snake) || schema.format === 'hostname' || schema.format === 'ipv4') return 'host';
  return 'text';
}

export function schemaType(s: JsonSchema | undefined): string | undefined {
  if (!s) return undefined;
  if (Array.isArray(s.type)) return s.type.find((t) => t !== 'null');
  if (s.type) return s.type;
  if (s.properties) return 'object';
  if (s.enum && s.enum.length > 0) return typeof s.enum[0];
  const alt = s.anyOf ?? s.oneOf;
  if (alt && alt.length > 0) return schemaType(alt.find((x) => x.type !== 'null') ?? alt[0]);
  return undefined;
}

export interface ParamRef {
  /** Dotted path, e.g. `options.path`, `files[]`. */
  path: string;
  name: string;
  schema: JsonSchema;
  required: boolean;
}

/** Every leaf (and object) parameter in a tool's input schema, depth-limited. */
export function walkParams(root: JsonSchema | undefined, maxDepth = 4): ParamRef[] {
  const out: ParamRef[] = [];
  const visit = (s: JsonSchema, prefix: string, depth: number) => {
    if (depth > maxDepth || !s.properties) return;
    const req = new Set(s.required ?? []);
    for (const [name, child] of Object.entries(s.properties)) {
      if (!child || typeof child !== 'object') continue;
      const p = prefix ? `${prefix}.${name}` : name;
      out.push({ path: p, name, schema: child, required: req.has(name) });
      const t = schemaType(child);
      if (t === 'object') visit(child, p, depth + 1);
      if (t === 'array' && child.items && !Array.isArray(child.items)) {
        const it = child.items;
        out.push({ path: `${p}[]`, name, schema: it, required: false });
        if (schemaType(it) === 'object') visit(it, `${p}[]`, depth + 1);
      }
    }
  };
  if (root) visit(root, '', 0);
  return out;
}

const DESTRUCTIVE = new Set([
  'delete', 'remove', 'rm', 'rmdir', 'unlink', 'drop', 'truncate', 'purge', 'destroy', 'wipe', 'erase', 'clear',
  'write', 'overwrite', 'edit', 'update', 'patch', 'put', 'set', 'create', 'insert', 'upsert', 'save', 'upload',
  'move', 'rename', 'copy', 'mkdir', 'append', 'replace', 'modify', 'change',
  'exec', 'execute', 'run', 'eval', 'spawn', 'shell', 'command', 'kill', 'terminate', 'restart', 'shutdown', 'reboot',
  'send', 'post', 'publish', 'push', 'commit', 'merge', 'deploy', 'install', 'uninstall', 'transfer', 'pay', 'charge',
  'refund', 'invite', 'revoke', 'grant', 'approve', 'reject', 'close', 'archive', 'cancel', 'fork', 'navigate',
  'click', 'type', 'fill', 'submit', 'evaluate', 'import', 'migrate', 'reset', 'apply', 'start', 'stop',
]);

/**
 * Does this tool look like it changes state? Judged from the name only: the
 * server's own annotations are untrusted, so a `readOnlyHint` never makes a
 * tool called `delete_file` safe to fuzz.
 */
export function destructiveVerb(tool: ToolInfo): string | undefined {
  return words(tool.name).find((w) => DESTRUCTIVE.has(w));
}
