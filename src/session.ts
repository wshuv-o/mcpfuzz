import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport, getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { Inventory, PromptInfo, ResourceInfo, ToolInfo } from './types.js';
import { VERSION } from './version.js';

export type TargetSpec =
  | { kind: 'stdio'; command: string; args: string[]; env: Record<string, string>; cwd?: string }
  | { kind: 'http'; url: string; headers: Record<string, string> };

export interface CallOutcome {
  ok: boolean;
  /** The server answered with a result (possibly isError). */
  result?: { isError?: boolean; content?: unknown[]; structuredContent?: unknown; [k: string]: unknown };
  /** Protocol-level error (JSON-RPC error, timeout, transport failure). */
  error?: { code?: number; message: string; data?: unknown };
  timedOut: boolean;
  /** The connection was lost during or right after the call. */
  disconnected: boolean;
  ms: number;
}

const STDERR_LIMIT = 64 * 1024;

/**
 * One connection to the server under test. For stdio targets the session owns
 * the child process and can restart it after a crash or a hang.
 */
export class Session {
  private client?: Client;
  private transport?: Transport;
  private closed = false;
  stderr = '';
  restarts = 0;

  constructor(readonly spec: TargetSpec, private readonly connectTimeoutMs = 30_000) {}

  get isClosed(): boolean {
    return this.closed;
  }

  get pid(): number | null {
    return this.transport instanceof StdioClientTransport ? this.transport.pid : null;
  }

  async connect(): Promise<void> {
    this.closed = false;
    const client = new Client({ name: 'mcpfuzz', version: VERSION }, { capabilities: {} });
    let transport: Transport;
    if (this.spec.kind === 'stdio') {
      const t = new StdioClientTransport({
        command: this.spec.command,
        args: this.spec.args,
        env: { ...getDefaultEnvironment(), ...this.spec.env },
        cwd: this.spec.cwd,
        stderr: 'pipe',
      });
      t.stderr?.on('data', (chunk: Buffer) => {
        if (this.stderr.length < STDERR_LIMIT) this.stderr += chunk.toString('utf8');
      });
      transport = t;
    } else {
      const url = new URL(this.spec.url);
      const requestInit = { headers: this.spec.headers };
      transport = /\/sse\/?$/.test(url.pathname)
        ? new SSEClientTransport(url, { requestInit })
        : new StreamableHTTPClientTransport(url, { requestInit });
    }
    client.onclose = () => {
      this.closed = true;
    };
    client.onerror = () => {
      /* transport-level noise (e.g. a non-JSON line on stdout) is not fatal */
    };
    this.client = client;
    this.transport = transport;
    await withTimeout(client.connect(transport), this.connectTimeoutMs, 'connect');
  }

  async restart(): Promise<void> {
    await this.close();
    this.restarts++;
    await this.connect();
  }

  async close(): Promise<void> {
    const c = this.client;
    this.client = undefined;
    if (c) {
      try {
        await withTimeout(c.close(), 5000, 'close');
      } catch {
        /* already gone */
      }
    }
    this.closed = true;
  }

  private get c(): Client {
    if (!this.client) throw new Error('not connected');
    return this.client;
  }

  async inventory(): Promise<Inventory> {
    const c = this.c;
    const caps = c.getServerCapabilities() ?? {};
    const info = c.getServerVersion();

    const tools: ToolInfo[] = [];
    if (caps.tools) {
      let cursor: string | undefined;
      do {
        const page = await c.listTools(cursor ? { cursor } : undefined);
        for (const t of page.tools) tools.push(t as ToolInfo);
        cursor = page.nextCursor;
      } while (cursor && tools.length < 5000);
    }

    const resources: ResourceInfo[] = [];
    if (caps.resources) {
      let cursor: string | undefined;
      do {
        const page = await c.listResources(cursor ? { cursor } : undefined);
        for (const r of page.resources) resources.push(r as ResourceInfo);
        cursor = page.nextCursor;
      } while (cursor && resources.length < 5000);
    }

    const prompts: PromptInfo[] = [];
    if (caps.prompts) {
      let cursor: string | undefined;
      do {
        const page = await c.listPrompts(cursor ? { cursor } : undefined);
        for (const p of page.prompts) prompts.push(p as PromptInfo);
        cursor = page.nextCursor;
      } while (cursor && prompts.length < 5000);
    }

    return {
      serverName: info?.name ?? 'unknown',
      serverVersion: info?.version ?? 'unknown',
      instructions: c.getInstructions(),
      tools,
      resources,
      prompts,
    };
  }

  async callTool(name: string, args: unknown, timeoutMs: number): Promise<CallOutcome> {
    return this.request(timeoutMs, (opts) =>
      this.c.callTool({ name, arguments: args as Record<string, unknown> }, undefined, opts),
    );
  }

  async readResource(uri: string, timeoutMs: number): Promise<CallOutcome> {
    return this.request(timeoutMs, (opts) => this.c.readResource({ uri }, opts));
  }

  async getPrompt(name: string, args: Record<string, string>, timeoutMs: number): Promise<CallOutcome> {
    return this.request(timeoutMs, (opts) => this.c.getPrompt({ name, arguments: args }, opts));
  }

  async ping(timeoutMs = 3000): Promise<boolean> {
    if (this.closed || !this.client) return false;
    try {
      await this.client.ping({ timeout: timeoutMs });
      return true;
    } catch {
      return false;
    }
  }

  private async request(
    timeoutMs: number,
    fn: (opts: { timeout: number; maxTotalTimeout: number }) => Promise<unknown>,
  ): Promise<CallOutcome> {
    const started = Date.now();
    if (this.closed || !this.client) {
      return { ok: false, error: { message: 'not connected' }, timedOut: false, disconnected: true, ms: 0 };
    }
    try {
      const result = (await fn({ timeout: timeoutMs, maxTotalTimeout: timeoutMs })) as CallOutcome['result'];
      return { ok: true, result, timedOut: false, disconnected: this.closed, ms: Date.now() - started };
    } catch (err) {
      const e = err as { code?: number; message?: string; data?: unknown };
      const code = typeof e.code === 'number' ? e.code : undefined;
      const message = String(e.message ?? err);
      // Give onclose a moment to fire if the process just died.
      await new Promise((r) => setTimeout(r, 50));
      // Over HTTP a dead server shows up as a failed fetch, not a closed transport.
      if (this.spec.kind === 'http' && /fetch failed|ECONNREFUSED|ECONNRESET|socket hang up|other side closed/i.test(message)) {
        this.closed = true;
      }
      return {
        ok: false,
        error: { code, message, data: e.data },
        timedOut: code === -32001,
        disconnected: this.closed || code === -32000,
        ms: Date.now() - started,
      };
    }
  }
}

async function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${what} timed out after ${ms} ms`)), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
