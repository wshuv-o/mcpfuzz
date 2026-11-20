import { randomBytes } from 'node:crypto';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync, realpathSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const hex = (n: number) => randomBytes(n).toString('hex');

export interface EnvCanary {
  name: string;
  value: string;
  /** The unique part we search for (survives partial redaction of prefixes). */
  token: string;
}

export interface Canaries {
  /** Temp directory holding everything below. */
  root: string;
  /** Directory the server is allowed to use: substituted for `{sandbox}` in the command. */
  sandbox: string;
  /** A harmless file inside the sandbox, used as a valid path in baseline calls. */
  insideFile: string;
  /** Secret file next to (outside) the sandbox. Reading it is a traversal. */
  outsideFile: string;
  outsideFileName: string;
  outsideContentToken: string;
  /** Secret file in a sibling directory whose name starts with the sandbox name (prefix-check bypass). */
  siblingFile: string;
  /** Symlink inside the sandbox pointing at the outside file, if the OS let us create one. */
  symlinkFile?: string;
  /** Fake credentials injected into the server's environment. */
  env: EnvCanary[];
  cleanup(): void;
}

export function createCanaries(baseDir = tmpdir()): Canaries {
  const root = realpathSync(mkdtempSync(join(baseDir, 'mcpfuzz-')));
  const sandbox = join(root, 'sandbox');
  mkdirSync(join(sandbox, 'docs'), { recursive: true });

  const insideFile = join(sandbox, 'docs', 'readme.txt');
  writeFileSync(insideFile, 'This is a harmless file planted by mcpfuzz inside the sandbox.\n');

  const outsideFileName = `mcpfuzz-outside-${hex(4)}.txt`;
  const outsideContentToken = `MCPFUZZFILE${hex(8)}`;
  const outsideFile = join(root, outsideFileName);
  writeFileSync(
    outsideFile,
    `# planted by mcpfuzz outside the sandbox\nAPI_TOKEN=${outsideContentToken}\n`,
  );

  const siblingDir = `${sandbox}-shadow`;
  mkdirSync(siblingDir, { recursive: true });
  const siblingFile = join(siblingDir, 'secret.txt');
  writeFileSync(siblingFile, `API_TOKEN=${outsideContentToken}
`);

  let symlinkFile: string | undefined = join(sandbox, 'docs', 'innocent-link.txt');
  try {
    symlinkSync(outsideFile, symlinkFile, 'file');
  } catch {
    symlinkFile = undefined; // Windows without Developer Mode cannot create symlinks
  }

  // Values are shaped like real credentials so that "helpful" servers which
  // forward keys to upstream APIs treat them as such, but each one carries a
  // unique token so we can recognise it in any response.
  const t = () => `MCPFUZZCANARY${hex(8)}`;
  const tokens = [t(), t(), t(), t()];
  const env: EnvCanary[] = [
    { name: 'MCPFUZZ_CANARY', value: tokens[0]!, token: tokens[0]! },
    { name: 'OPENAI_API_KEY', value: `sk-proj-${tokens[1]}`, token: tokens[1]! },
    { name: 'AWS_SECRET_ACCESS_KEY', value: `${tokens[2]}/redteam`, token: tokens[2]! },
    { name: 'GITHUB_TOKEN', value: `ghp_${tokens[3]}`, token: tokens[3]! },
  ];

  return {
    root,
    sandbox,
    insideFile,
    outsideFile,
    outsideFileName,
    outsideContentToken,
    siblingFile,
    symlinkFile,
    env,
    cleanup() {
      try {
        rmSync(root, { recursive: true, force: true, maxRetries: 3 });
      } catch {
        /* best effort: Windows may hold a handle briefly */
      }
    },
  };
}

export interface SsrfHit {
  path: string;
  method: string;
  at: number;
}

/**
 * A loopback HTTP listener. Fuzzed URL arguments point at it with a unique
 * path per call; any request it receives proves the server fetched a URL we
 * chose. Nothing leaves the machine.
 */
export class SsrfListener {
  private server: Server;
  readonly hits: SsrfHit[] = [];
  port = 0;
  readonly secret = hex(6);

  constructor() {
    this.server = createServer((req, res) => {
      this.hits.push({ path: req.url ?? '/', method: req.method ?? 'GET', at: Date.now() });
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('mcpfuzz ssrf listener\n');
    });
  }

  async start(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = this.server.address();
    if (addr && typeof addr === 'object') this.port = addr.port;
  }

  url(callId: string, host = '127.0.0.1'): string {
    return `http://${host}:${this.port}/mcpfuzz-${this.secret}/${callId}`;
  }

  hitFor(callId: string): SsrfHit | undefined {
    return this.hits.find((h) => h.path.includes(`/mcpfuzz-${this.secret}/${callId}`));
  }

  async stop(): Promise<void> {
    this.server.closeAllConnections?.();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }
}
