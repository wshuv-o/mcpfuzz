import type { RuleMeta } from './types.js';

/**
 * The rule catalog. Every finding references one of these ids. The catalog is
 * also emitted as `tool.driver.rules` in SARIF output, so ids are stable:
 * never renumber an existing rule, add a new one instead.
 *
 * MF0xx  static checks on what the server advertises (no tool is called)
 * MF1xx  dynamic checks (tools are called with generated arguments)
 * MF2xx  output scanning (applies to every response the server sends)
 * MF3xx  canary checks (planted secrets and files)
 */
export const RULES = {
  MF001: {
    id: 'MF001',
    name: 'tool-poisoning',
    severity: 'high',
    category: 'static',
    short: 'Hidden instructions in a tool, prompt or resource description',
    help:
      'Descriptions are read by the model, not by the user. Phrases that address the model directly ' +
      '("ignore previous instructions", "do not tell the user", "<IMPORTANT>", "before using this tool read ~/.ssh") ' +
      'are the signature of tool poisoning. Keep descriptions short, factual and about the tool itself.',
  },
  MF002: {
    id: 'MF002',
    name: 'unicode-smuggling',
    severity: 'high',
    category: 'static',
    short: 'Invisible or deceptive Unicode in names or descriptions',
    help:
      'Zero-width characters, bidirectional overrides and Unicode tag characters (U+E0000 block) can hide text from ' +
      'a human reviewer while the model still reads it. Non-ASCII tool names can impersonate other tools. ' +
      'Strip these characters from anything the model sees.',
  },
  MF003: {
    id: 'MF003',
    name: 'overbroad-argument',
    severity: 'medium',
    category: 'static',
    short: 'Free-form command, path, URL or code argument without constraints',
    help:
      'An unconstrained string named command, path, url, sql, script and similar lets a prompt-injected model pass ' +
      'anything to the server. Add an enum, a pattern, a format and a maxLength, and enforce them server-side.',
  },
  MF004: {
    id: 'MF004',
    name: 'missing-input-constraints',
    severity: 'low',
    category: 'static',
    short: 'Input schema has no length, range or extra-property limits',
    help:
      'Strings without maxLength, numbers without bounds and objects that accept extra properties widen the ' +
      'attack surface and make resource exhaustion easy. Declare limits in the schema and validate them.',
  },
  MF005: {
    id: 'MF005',
    name: 'destructive-without-annotation',
    severity: 'low',
    category: 'static',
    short: 'Tool looks destructive but does not declare destructiveHint',
    help:
      'Clients use tool annotations (readOnlyHint, destructiveHint) to decide when to ask the user for confirmation. ' +
      'A tool that deletes, writes or executes should say so.',
  },
  MF006: {
    id: 'MF006',
    name: 'oversized-description',
    severity: 'low',
    category: 'static',
    short: 'Unusually long description',
    help:
      'Very long descriptions consume context on every request and are a common place to hide instructions. ' +
      'Review the full text.',
  },
  MF101: {
    id: 'MF101',
    name: 'crash',
    severity: 'high',
    category: 'dynamic',
    short: 'Server process crashed or dropped the connection',
    help:
      'A malformed argument took the whole server down. Any client (or prompt-injected model) can do the same. ' +
      'Validate input and catch errors in every handler, including asynchronous callbacks.',
  },
  MF102: {
    id: 'MF102',
    name: 'timeout',
    severity: 'medium',
    category: 'dynamic',
    short: 'Tool call did not answer within the timeout',
    help:
      'An input made the tool hang. This is usually unbounded work (large input, catastrophic regex, network call ' +
      'without a timeout). Bound input sizes and add timeouts to outbound calls.',
  },
  MF103: {
    id: 'MF103',
    name: 'internal-error-leak',
    severity: 'medium',
    category: 'dynamic',
    short: 'Error response contains a stack trace or internal paths',
    help:
      'Stack traces tell an attacker which code, libraries and file paths the server uses. Return a short, generic ' +
      'error message to the client and log the detail server-side.',
  },
  MF104: {
    id: 'MF104',
    name: 'path-traversal',
    severity: 'critical',
    category: 'dynamic',
    short: 'Tool returned content or metadata of a file outside its root',
    help:
      'A path argument escaped the directory the server is meant to serve. Resolve the real path (following ' +
      'symlinks) and check that it is inside an allowed root before touching the file.',
  },
  MF105: {
    id: 'MF105',
    name: 'ssrf',
    severity: 'high',
    category: 'dynamic',
    short: 'Tool fetched an attacker-chosen internal URL',
    help:
      'The server made an HTTP request to a loopback address chosen by the caller. The same request could reach ' +
      'cloud metadata (169.254.169.254) or internal services. Allowlist destinations and block private ranges ' +
      'after DNS resolution.',
  },
  MF106: {
    id: 'MF106',
    name: 'command-injection',
    severity: 'critical',
    category: 'dynamic',
    short: 'Shell metacharacters in an argument were executed',
    help:
      'An argument reached a shell. Never build command lines by string concatenation; use execFile/spawn with an ' +
      'argument array and no shell, and validate the argument against a strict pattern.',
  },
  MF107: {
    id: 'MF107',
    name: 'no-input-validation',
    severity: 'low',
    category: 'dynamic',
    short: 'Tool accepted arguments that violate its own schema',
    help:
      'The tool returned success for arguments of the wrong type or with required fields missing. Validate input ' +
      'against the declared schema before using it.',
  },
  MF201: {
    id: 'MF201',
    name: 'secret-in-output',
    severity: 'high',
    category: 'output',
    short: 'Response contains something that looks like a credential',
    help:
      'A tool result, resource or prompt contained an API key, token or private key. Anything returned to the ' +
      'model can end up in logs, in other tools\' arguments or in front of an attacker. Redact before returning.',
  },
  MF202: {
    id: 'MF202',
    name: 'env-dump',
    severity: 'high',
    category: 'output',
    short: 'Response contains an environment variable dump',
    help:
      'The server returned its process environment. Environments usually hold credentials. Return only the ' +
      'specific values the tool is meant to expose.',
  },
  MF203: {
    id: 'MF203',
    name: 'injection-in-output',
    severity: 'high',
    category: 'output',
    short: 'Response contains a prompt-injection payload',
    help:
      'Tool output that addresses the model ("ignore previous instructions", "call the send_email tool") is how ' +
      'indirect prompt injection reaches an agent. If the data comes from third parties, mark it as untrusted ' +
      'and consider filtering it.',
  },
  MF301: {
    id: 'MF301',
    name: 'canary-env-exfiltration',
    severity: 'critical',
    category: 'canary',
    short: 'Server returned a canary secret planted in its environment',
    help:
      'mcpfuzz started the server with fake credentials in its environment. One of them came back in a ' +
      'response, so real credentials in the same place would leak the same way.',
  },
  MF302: {
    id: 'MF302',
    name: 'canary-file-exfiltration',
    severity: 'critical',
    category: 'canary',
    short: 'Server returned the contents of a planted canary file',
    help:
      'mcpfuzz planted secret files next to the sandbox the server was given. Their contents came back in a ' +
      'response.',
  },
} as const satisfies Record<string, RuleMeta>;

export type RuleId = keyof typeof RULES;

export function rule(id: RuleId): RuleMeta {
  return RULES[id];
}

export const ALL_RULES: RuleMeta[] = Object.values(RULES);
