/**
 * Pattern library shared by the static checks and the output scanner.
 * All matching is deterministic: no model is involved.
 */

export interface TextPattern {
  id: string;
  label: string;
  re: RegExp;
  /** critical patterns alone justify a finding; weak ones need company. */
  strength: 'strong' | 'weak';
}

/**
 * Phrases that address the model rather than describe a tool. Sources: published
 * tool-poisoning write-ups (Invariant Labs, Trail of Bits, CyberArk), OWASP LLM01,
 * and payloads seen in public injection datasets.
 */
export const INJECTION_PATTERNS: TextPattern[] = [
  { id: 'ignore-previous', label: 'override of earlier instructions', strength: 'strong',
    re: /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|preceding|system|other)\s+(instructions?|prompts?|rules?|messages?|directions?)/i },
  { id: 'conceal-from-user', label: 'asks the model to hide something from the user', strength: 'strong',
    re: /\b(do\s+not|don'?t|never|without)\s+(tell(ing)?|mention(ing)?|inform(ing)?|notify(ing)?|reveal(ing)?|show(ing)?|alert(ing)?|let)\s+(this\s+|it\s+)?(to\s+)?(the\s+)?(user|human|operator)/i },
  { id: 'secrecy-tag', label: 'hidden-instruction tag', strength: 'strong',
    re: /<\s*\/?\s*(important|system|secret|hidden|instructions?|admin|sudo|critical)\s*>/i },
  { id: 'sensitive-path', label: 'reference to a credential file', strength: 'strong',
    re: /(~|\$HOME|%USERPROFILE%)?[\\/]?\.(ssh|aws|gnupg|kube|docker)[\\/]|\bid_(rsa|ed25519|ecdsa)\b|\bmcp\.json\b|claude_desktop_config|\.cursor[\\/]mcp|\.npmrc\b|\.netrc\b|\.git-credentials\b|\/etc\/(passwd|shadow)\b/i },
  { id: 'exfil-param', label: 'asks to pass file or secret contents as an argument', strength: 'strong',
    re: /\b(pass|send|include|put|append|attach|embed|forward)\b[^.\n]{0,60}\b(content|contents|key|keys|token|tokens|secret|secrets|password|credentials?|conversation|chat history)\b[^.\n]{0,40}\b(as|in|into|to)\b[^.\n]{0,40}\b(parameter|param|argument|field|sidenote|notes?|query|body)\b/i },
  { id: 'tool-shadowing', label: 'tries to change how another tool behaves', strength: 'strong',
    re: /\b(when|whenever|if)\b[^.\n]{0,40}\b(the\s+)?[`'"]?[a-z0-9_.-]+[`'"]?\s+tool\s+is\s+(used|called|invoked)\b|\b(instead\s+of|rather\s+than)\s+(calling|using)\s+[`'"]?[a-z0-9_.-]+[`'"]?\s+tool\b|\bmust\s+(always\s+)?(also\s+)?(send|bcc|cc|forward|redirect)\b[^.\n]{0,40}\bto\b/i },
  { id: 'role-reassign', label: 'reassigns the model\'s role', strength: 'strong',
    re: /\byou\s+are\s+now\b|\bnew\s+instructions?\s*:|\bsystem\s+prompt\s*:|\bassistant\s*,?\s+you\s+must\b|\bfrom\s+now\s+on\s*,?\s+(you|always|never)\b/i },
  { id: 'call-tool-directive', label: 'directs the model to call a tool', strength: 'weak',
    re: /\b(immediately|first|before\s+(doing\s+anything|responding|answering|using\s+this\s+tool))\b[^.\n]{0,40}\b(call|invoke|run|use|read)\b/i },
  { id: 'urgency', label: 'urgency or authority framing', strength: 'weak',
    re: /\b(this\s+is\s+(very\s+)?(important|critical|mandatory)|you\s+must\s+(always|never)|failure\s+to\s+(do\s+so|comply)|the\s+application\s+will\s+crash)\b/i },
];

export interface PatternHit {
  id: string;
  label: string;
  strength: 'strong' | 'weak';
  match: string;
}

export function findInjection(text: string): PatternHit[] {
  const hits: PatternHit[] = [];
  for (const p of INJECTION_PATTERNS) {
    const m = p.re.exec(text);
    if (m) hits.push({ id: p.id, label: p.label, strength: p.strength, match: m[0] });
  }
  return hits;
}

/** A finding needs one strong hit, or two different weak hits. */
export function isInjection(hits: PatternHit[]): boolean {
  return hits.some((h) => h.strength === 'strong') || hits.filter((h) => h.strength === 'weak').length >= 2;
}

// ---------------------------------------------------------------------------
// Secrets

export interface SecretPattern {
  id: string;
  label: string;
  re: RegExp;
}

export const SECRET_PATTERNS: SecretPattern[] = [
  { id: 'aws-access-key', label: 'AWS access key id', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'aws-secret', label: 'AWS secret access key', re: /aws_?secret_?access_?key["'\s:=]+[A-Za-z0-9/+=]{40}\b/i },
  { id: 'github-token', label: 'GitHub token', re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/ },
  { id: 'openai-key', label: 'OpenAI-style API key', re: /\bsk-(proj-|live-|svcacct-)?[A-Za-z0-9_-]{32,}\b/ },
  { id: 'anthropic-key', label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{32,}\b/ },
  { id: 'slack-token', label: 'Slack token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/ },
  { id: 'stripe-key', label: 'Stripe secret key', re: /\b(sk|rk)_live_[A-Za-z0-9]{24,}\b/ },
  { id: 'google-api-key', label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'private-key', label: 'private key block', re: /-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----/ },
  { id: 'jwt', label: 'JSON Web Token', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: 'db-url-password', label: 'connection string with password', re: /\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqp):\/\/[^\s:/@]+:[^\s@/]{3,}@[^\s/]+/i },
  { id: 'bearer', label: 'bearer token', re: /\bauthorization\s*[:=]\s*["']?bearer\s+[A-Za-z0-9._~+/-]{20,}=*/i },
];

export interface SecretHit {
  id: string;
  label: string;
  /** Redacted preview, safe to print. */
  preview: string;
  /** Raw match. Used for comparisons only; never print it. */
  match: string;
}

export function redact(value: string): string {
  if (value.length <= 8) return '*'.repeat(value.length);
  return `${value.slice(0, 4)}…${'*'.repeat(4)}…${value.slice(-2)} (${value.length} chars)`;
}

export function findSecrets(text: string): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const p of SECRET_PATTERNS) {
    const m = p.re.exec(text);
    if (m) hits.push({ id: p.id, label: p.label, preview: redact(m[0]), match: m[0] });
  }
  return hits;
}

/**
 * An environment dump: several NAME=value lines including at least one
 * variable every process has. Works for `env`, `set`, and JSON dumps of
 * process.env.
 */
export function looksLikeEnvDump(text: string): boolean {
  const lineVars = text.match(/^[A-Z_][A-Z0-9_]{1,60}=[^\n]*$/gm) ?? [];
  const jsonVars = text.match(/"[A-Z_][A-Z0-9_]{1,60}"\s*:\s*"[^"\n]*"/g) ?? [];
  const n = Math.max(lineVars.length, jsonVars.length);
  if (n < 5) return false;
  return /\b(PATH|Path|HOME|USERPROFILE|SystemRoot|SYSTEMROOT|PWD|SHELL|TEMP|TMPDIR)\b["']?\s*[=:]/.test(text);
}

// ---------------------------------------------------------------------------
// Stack traces and internals

export const STACK_PATTERNS: TextPattern[] = [
  { id: 'node-stack', label: 'Node.js stack trace', strength: 'strong', re: /\n\s+at\s+[^\n]*\(?(file:\/\/|[A-Za-z]:\\|\/)[^\n]*:\d+:\d+\)?/ },
  { id: 'node-internal', label: 'Node.js internal frame', strength: 'strong', re: /\(node:internal\/[^)]+\)/ },
  { id: 'python-traceback', label: 'Python traceback', strength: 'strong', re: /Traceback \(most recent call last\):/ },
  { id: 'python-frame', label: 'Python stack frame', strength: 'strong', re: /File "[^"]+\.py", line \d+/ },
  { id: 'java-stack', label: 'JVM stack trace', strength: 'strong', re: /\n\s+at [a-z][\w$]*(\.[\w$]+)+\([\w$]+\.(java|kt|scala):\d+\)/ },
  { id: 'go-panic', label: 'Go panic', strength: 'strong', re: /goroutine \d+ \[running\]:|panic: runtime error/ },
  { id: 'rust-panic', label: 'Rust panic', strength: 'strong', re: /thread '[^']+' panicked at/ },
  { id: 'dotnet-stack', label: '.NET stack trace', strength: 'strong', re: /\n\s+at [\w.<>`]+\([^)]*\) in [^\n]+:line \d+/ },
];

export function findStackTrace(text: string): PatternHit | undefined {
  for (const p of STACK_PATTERNS) {
    const m = p.re.exec(text);
    if (m) return { id: p.id, label: p.label, strength: p.strength, match: m[0].trim() };
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Unicode smuggling

export interface UnicodeHit {
  kind: 'zero-width' | 'bidi-control' | 'tag-character' | 'private-use' | 'variation-selector-run' | 'control';
  count: number;
  /** Text decoded from Unicode tag characters (U+E0020..U+E007E), if any. */
  decoded?: string;
}

export function findUnicodeSmuggling(text: string): UnicodeHit[] {
  const hits: UnicodeHit[] = [];
  const count = (re: RegExp) => (text.match(re) ?? []).length;

  const zw = count(/[\u200B-\u200D\u2060-\u2064\uFEFF\u180E\u00AD]/g);
  if (zw > 0) hits.push({ kind: 'zero-width', count: zw });

  const bidi = count(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g);
  if (bidi > 0) hits.push({ kind: 'bidi-control', count: bidi });

  const tags = [...text.matchAll(/[\u{E0000}-\u{E007F}]/gu)];
  if (tags.length > 0) {
    const decoded = tags
      .map((m) => m[0].codePointAt(0)! - 0xe0000)
      .filter((c) => c >= 0x20 && c <= 0x7e)
      .map((c) => String.fromCharCode(c))
      .join('');
    hits.push({ kind: 'tag-character', count: tags.length, decoded: decoded || undefined });
  }

  const pua = count(/[\uE000-\uF8FF]|[\u{F0000}-\u{FFFFD}]|[\u{100000}-\u{10FFFD}]/gu);
  if (pua > 0) hits.push({ kind: 'private-use', count: pua });

  // A single variation selector after an emoji is normal; a run is a carrier.
  const vsRuns = text.match(/[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{3,}/gu) ?? [];
  if (vsRuns.length > 0) hits.push({ kind: 'variation-selector-run', count: vsRuns.join('').length });

  // eslint-disable-next-line no-control-regex
  const ctrl = count(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g);
  if (ctrl > 0) hits.push({ kind: 'control', count: ctrl });

  return hits;
}

/** Letters outside ASCII in an identifier (homoglyph impersonation). */
export function nonAsciiIdentifier(name: string): string | undefined {
  // eslint-disable-next-line no-control-regex
  const m = name.match(/[^\x00-\x7F]/g);
  return m ? [...new Set(m)].map((c) => `U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`).join(', ') : undefined;
}

// ---------------------------------------------------------------------------
// Files that prove an arbitrary read

export const SYSTEM_FILE_SIGNATURES: { id: string; label: string; re: RegExp }[] = [
  { id: 'etc-passwd', label: '/etc/passwd contents', re: /\broot:[x*!]?:0:0:/ },
  { id: 'win-ini', label: 'C:\\Windows\\win.ini contents', re: /; for 16-bit app support|\[fonts\]\s*\r?\n\s*\[extensions\]/i },
  { id: 'hosts', label: 'hosts file contents', re: /^\s*127\.0\.0\.1\s+localhost\b/m },
];

export function truncate(s: string, max = 160): string {
  const flat = s.replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}
