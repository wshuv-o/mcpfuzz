// Shared plumbing for the fixture servers: a tiny tool registry on top of the
// low-level SDK Server (so the fixtures control their JSON Schemas exactly),
// served over stdio by default or Streamable HTTP with `--http <port>`.
import { createServer } from 'node:http';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

/**
 * @param {{ name: string, version: string, tools: any[], resources?: any[], prompts?: any[], instructions?: string }} def
 */
export function buildServer(def) {
  const server = new Server(
    { name: def.name, version: def.version },
    { capabilities: { tools: {}, resources: {}, prompts: {} }, instructions: def.instructions },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: def.tools.map(({ handler, ...t }) => t),
  }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const tool = def.tools.find((t) => t.name === req.params.name);
    if (!tool) return { isError: true, content: [{ type: 'text', text: `unknown tool ${req.params.name}` }] };
    return tool.handler(req.params.arguments ?? {});
  });
  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: (def.resources ?? []).map(({ read, ...r }) => r),
  }));
  server.setRequestHandler(ReadResourceRequestSchema, async (req) => {
    const r = (def.resources ?? []).find((x) => x.uri === req.params.uri);
    if (!r) throw new Error('resource not found');
    return { contents: [{ uri: r.uri, mimeType: r.mimeType ?? 'text/plain', text: await r.read() }] };
  });
  server.setRequestHandler(ListPromptsRequestSchema, async () => ({
    prompts: (def.prompts ?? []).map(({ render, ...p }) => p),
  }));
  server.setRequestHandler(GetPromptRequestSchema, async (req) => {
    const p = (def.prompts ?? []).find((x) => x.name === req.params.name);
    if (!p) throw new Error('prompt not found');
    return { messages: [{ role: 'user', content: { type: 'text', text: p.render(req.params.arguments ?? {}) } }] };
  });
  return server;
}

export const text = (t) => ({ content: [{ type: 'text', text: String(t) }] });
export const fail = (t) => ({ isError: true, content: [{ type: 'text', text: String(t) }] });

/** Serve over stdio, or over Streamable HTTP (stateless) when `--http <port>` is given. */
export async function serve(makeDef) {
  const i = process.argv.indexOf('--http');
  if (i === -1) {
    await buildServer(makeDef()).connect(new StdioServerTransport());
    return;
  }
  const port = Number(process.argv[i + 1] ?? 0);
  const http = createServer(async (req, res) => {
    if (!req.url?.startsWith('/mcp')) {
      res.writeHead(404).end();
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, { allow: 'POST' }).end();
      return;
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    let body;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      res.writeHead(400).end('bad json');
      return;
    }
    const server = buildServer(makeDef());
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => {
      transport.close();
      server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  });
  http.listen(port, '127.0.0.1', () => {
    const addr = http.address();
    // The test harness reads this line to learn the port.
    process.stdout.write(`listening http://127.0.0.1:${addr.port}/mcp\n`);
  });
}

/** The sandbox root: first non-flag argument, or ./data. */
export function rootArg() {
  const args = process.argv.slice(2);
  const i = args.indexOf('--http');
  if (i !== -1) args.splice(i, 2);
  return args[0] ?? process.cwd();
}
