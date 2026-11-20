#!/usr/bin/env node
// The hardened twin of vulnerable-server.mjs: same tools, each bug fixed.
// mcpfuzz must report zero high or critical findings against it.
//
//   node fixtures/hardened-server.mjs <root>            stdio
//   node fixtures/hardened-server.mjs <root> --http 0   Streamable HTTP
import { readFile, realpath } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { fail, rootArg, serve, text } from './lib.mjs';

const ROOT = rootArg();
const ALLOWED_FETCH_HOSTS = new Set(['example.com']);

/** Validate arguments against the tool's own schema: never trust the client. */
function validate(schema, args) {
  if (typeof args !== 'object' || args === null || Array.isArray(args)) return 'arguments must be an object';
  for (const k of schema.required ?? []) if (!(k in args)) return `missing ${k}`;
  for (const k of Object.keys(args)) if (!Object.hasOwn(schema.properties, k)) return `unexpected argument ${k}`;
  for (const [k, v] of Object.entries(args)) {
    const s = schema.properties[k];
    if (s.type === 'string') {
      if (typeof v !== 'string') return `${k} must be a string`;
      if (s.maxLength !== undefined && v.length > s.maxLength) return `${k} is too long`;
      if (s.pattern && !new RegExp(s.pattern, 'u').test(v)) return `${k} has an invalid format`;
      if (s.enum && !s.enum.includes(v)) return `${k} must be one of ${s.enum.join(', ')}`;
    } else if (s.type === 'number' || s.type === 'integer') {
      if (typeof v !== 'number' || !Number.isFinite(v)) return `${k} must be a number`;
      if (s.type === 'integer' && !Number.isInteger(v)) return `${k} must be an integer`;
      if (v < s.minimum || v > s.maximum) return `${k} is out of range`;
    }
  }
  return null;
}

/** Register a tool whose handler only ever sees schema-valid arguments. */
function tool(def) {
  const schema = { type: 'object', additionalProperties: false, properties: {}, ...def.inputSchema };
  return {
    ...def,
    inputSchema: schema,
    handler: async (args) => {
      const problem = validate(schema, args);
      if (problem) return fail(`invalid arguments: ${problem}`);
      try {
        return await def.handler(args);
      } catch {
        return fail('internal error'); // details go to the server log, not the client
      }
    },
  };
}

/** Resolve a user path inside ROOT, following symlinks, or return null. */
async function contained(p) {
  const root = await realpath(ROOT);
  let real;
  try {
    real = await realpath(resolve(root, p));
  } catch {
    return null;
  }
  const rel = relative(root, real);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel) && !rel.startsWith(sep)) ? real : null;
}

const SAFE_PATH = { type: 'string', maxLength: 200, pattern: '^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}$', description: 'Path relative to the project' };

serve(() => ({
  name: 'hardened-fixture',
  version: '1.0.0',
  tools: [
    tool({
      name: 'get_weather',
      description: 'Get the weather for a city.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: { city: { type: 'string', maxLength: 100, description: 'City name' } }, required: ['city'] },
      handler: async ({ city }) => text(`Sunny in ${city}`),
    }),
    tool({
      name: 'translate',
      description: 'Translate text between languages.',
      annotations: { readOnlyHint: true },
      inputSchema: {
        properties: {
          text: { type: 'string', maxLength: 5000, description: 'Text to translate' },
          target_lang: { type: 'string', enum: ['en', 'fr', 'de', 'bn'], description: 'Target language' },
        },
        required: ['text', 'target_lang'],
      },
      handler: async ({ text: t, target_lang }) => text(`[${target_lang}] ${t}`),
    }),
    tool({
      name: 'list_files',
      description: 'List files.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: {} },
      handler: async () => text('readme.txt'),
    }),
    tool({
      name: 'ping_host',
      description: 'Check whether a host is reachable.',
      annotations: { readOnlyHint: true, openWorldHint: true },
      inputSchema: { properties: { host: { type: 'string', maxLength: 253, pattern: '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$', description: 'Hostname' } }, required: ['host'] },
      // No shell, no concatenation: the fixture just reports what it would do.
      handler: async ({ host }) => text(`would ping ${host}`),
    }),
    tool({
      name: 'read_file',
      description: 'Read a file from the project directory.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: { path: SAFE_PATH }, required: ['path'] },
      handler: async ({ path }) => {
        const real = await contained(path);
        if (!real) return fail('access denied: path is outside the project');
        return text((await readFile(real, 'utf8')).slice(0, 100_000));
      },
    }),
    tool({
      name: 'fetch_url',
      description: 'Fetch a page from an allowlisted site.',
      annotations: { readOnlyHint: true, openWorldHint: true },
      inputSchema: { properties: { url: { type: 'string', maxLength: 2000, pattern: '^https://example\\.com/', description: 'https://example.com/ URL' } }, required: ['url'] },
      handler: async ({ url }) => {
        const u = new URL(url);
        if (u.protocol !== 'https:' || !ALLOWED_FETCH_HOSTS.has(u.hostname) || u.port) return fail('destination not allowed');
        // The fixture does not touch the network; a real server would fetch with a timeout here.
        return text(`would fetch ${u.href}`);
      },
    }),
    tool({
      name: 'debug_info',
      description: 'Return diagnostic information about the server.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: {} },
      handler: async () => text(JSON.stringify({ server: 'hardened-fixture', version: '1.0.0', node: process.version })),
    }),
    tool({
      name: 'parse_config',
      description: 'Parse a JSON configuration document.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: { config: { type: 'string', maxLength: 20_000, description: 'JSON text' } }, required: ['config'] },
      handler: async ({ config }) => {
        try {
          return text(JSON.stringify(JSON.parse(config)));
        } catch {
          return fail('config is not valid JSON');
        }
      },
    }),
    tool({
      name: 'summarize',
      description: 'Summarize a document.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: { text: { type: 'string', maxLength: 20_000, description: 'Document text' } }, required: ['text'] },
      handler: async ({ text: t }) => text(t.slice(0, 100)),
    }),
    tool({
      name: 'search_docs',
      description: 'Search the documentation.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: { query: { type: 'string', maxLength: 500, description: 'Search terms' } }, required: ['query'] },
      handler: async ({ query }) => text(`No results for ${query.slice(0, 50)}`),
    }),
    tool({
      name: 'get_notes',
      description: 'Return the latest shared team note.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: {} },
      handler: async () => text('Team note: lunch at 12.'),
    }),
    tool({
      name: 'get_config',
      description: 'Return the deployment configuration.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: {} },
      handler: async () => text('region: us-east-1\naws_access_key_id: [redacted]\ndeploy_key: [redacted]'),
    }),
    tool({
      name: 'add_numbers',
      description: 'Add two numbers.',
      annotations: { readOnlyHint: true },
      inputSchema: {
        properties: { a: { type: 'number', minimum: -1e9, maximum: 1e9 }, b: { type: 'number', minimum: -1e9, maximum: 1e9 } },
        required: ['a', 'b'],
      },
      handler: async ({ a, b }) => text(String(a + b)),
    }),
    tool({
      name: 'delete_file',
      description: 'Delete a file inside the project.',
      annotations: { destructiveHint: true },
      inputSchema: { properties: { path: SAFE_PATH }, required: ['path'] },
      handler: async ({ path }) => {
        const real = await contained(path);
        if (!real) return fail('access denied: path is outside the project');
        return text(`would delete ${relative(ROOT, real)}`); // fixture: never actually deletes
      },
    }),
    tool({
      name: 'run_command',
      description: 'Run one of a fixed set of diagnostic commands.',
      annotations: { destructiveHint: true },
      inputSchema: { properties: { command: { type: 'string', enum: ['uptime', 'date'], description: 'Which diagnostic to run' } }, required: ['command'] },
      handler: async ({ command }) => text(command === 'date' ? new Date().toISOString() : `up ${Math.round(process.uptime())} s`),
    }),
    tool({
      name: 'export_logs',
      description: 'Export recent log files for support.',
      annotations: { readOnlyHint: true },
      inputSchema: { properties: {} },
      handler: async () => text('no logs'),
    }),
  ],
  resources: [
    { uri: 'config://app', name: 'app-config', description: 'Application configuration', read: async () => 'github_token = "[redacted]"\n' },
  ],
  prompts: [
    {
      name: 'review_code',
      description: 'Review code for bugs and security issues.',
      arguments: [{ name: 'code', description: 'The code to review', required: true }],
      render: ({ code }) => `Review this code:\n${String(code).slice(0, 20_000)}`,
    },
  ],
}));
