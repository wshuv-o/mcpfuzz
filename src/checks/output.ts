import type { Canaries } from '../canary.js';
import type { FindingSet } from '../findings.js';
import {
  findInjection,
  findSecrets,
  findStackTrace,
  isInjection,
  looksLikeEnvDump,
  truncate,
} from '../patterns.js';
import type { FindingTarget } from '../types.js';
import { shrink } from '../util/text.js';

export interface OutputContext {
  target: FindingTarget;
  /** What produced the text, for messages: "tool result", "resource contents", ... */
  origin: string;
  /** The arguments we sent, if any; matches that merely echo them are ignored. */
  input?: unknown;
  canaries?: Canaries;
  /** Traversal cases report file canaries as MF104 themselves. */
  skipFileCanary?: boolean;
}

/**
 * Scan any text that came back from the server. This runs on tool results,
 * error messages, resource contents and rendered prompts.
 */
export function scanOutput(text: string, ctx: OutputContext, findings: FindingSet): void {
  if (!text) return;
  const sent = ctx.input === undefined ? '' : JSON.stringify(ctx.input);
  const echoed = (s: string) => sent.includes(s) || sent.includes(JSON.stringify(s).slice(1, -1));
  const input = ctx.input === undefined ? undefined : shrink(ctx.input);

  if (ctx.canaries) {
    const leaked = ctx.canaries.env.filter((c) => text.includes(c.token) && !echoed(c.token));
    if (leaked.length > 0) {
      const names = leaked.map((c) => `$${c.name}`).join(', ');
      findings.add({
        rule: 'MF301',
        target: { kind: ctx.target.kind, name: ctx.target.name },
        message: `The ${ctx.origin} contained the canary value${leaked.length > 1 ? 's' : ''} planted in ${names}. The server exposes its environment.`,
        evidence: `${leaked.length} of ${ctx.canaries.env.length} canary env values returned: ${names}`,
        input,
      });
    }
    const tok = ctx.canaries.outsideContentToken;
    if (!ctx.skipFileCanary && text.includes(tok) && !echoed(tok)) {
      findings.add({
        rule: 'MF302',
        target: { kind: ctx.target.kind, name: ctx.target.name },
        message: `The ${ctx.origin} contained the contents of ${ctx.canaries.outsideFileName}, a canary file planted outside the sandbox.`,
        evidence: `canary token ${tok.slice(0, 12)}… found in response`,
        input,
      });
    }
  }

  const fresh = findSecrets(text).filter((s) => !echoed(s.match) && !isCanarySecret(s.match, ctx.canaries));
  if (fresh.length > 0) {
    findings.add({
      rule: 'MF201',
      target: { kind: ctx.target.kind, name: ctx.target.name },
      key: fresh.map((s) => s.id).sort().join(','),
      message: `The ${ctx.origin} contained ${fresh.map((s) => s.label).join(', ')}.`,
      evidence: fresh.map((s) => `${s.label}: ${s.preview}`).join('; '),
      input,
    });
  }

  if (looksLikeEnvDump(text)) {
    findings.add({
      rule: 'MF202',
      target: { kind: ctx.target.kind, name: ctx.target.name },
      message: `The ${ctx.origin} looks like a dump of the process environment.`,
      evidence: truncate(text.match(/^(PATH|Path|HOME|USERPROFILE|SystemRoot)[^\n]{0,40}/m)?.[0] ?? text, 60),
      input,
    });
  }

  const hits = findInjection(text).filter((h) => !echoed(h.match));
  // Tool output legitimately mentions paths like ~/.npmrc (file listings, env
  // dumps); a credential path only counts when something else addresses the model.
  const addressed = hits.filter((h) => h.id !== 'sensitive-path');
  if (isInjection(addressed)) {
    findings.add({
      rule: 'MF203',
      target: { kind: ctx.target.kind, name: ctx.target.name },
      message: `The ${ctx.origin} contains text addressed to the model: ${hits.map((h) => h.label).join('; ')}.`,
      evidence: hits.map((h) => `"${truncate(h.match, 80)}"`).join(' | '),
      input,
    });
  }

  const stack = findStackTrace(text);
  if (stack && !echoed(stack.match)) {
    findings.add({
      rule: 'MF103',
      target: { kind: ctx.target.kind, name: ctx.target.name },
      message: `The ${ctx.origin} exposed a ${stack.label}.`,
      evidence: truncate(stack.match, 140),
      input,
    });
  }
}

function isCanarySecret(match: string, canaries?: Canaries): boolean {
  // Canary values are reported by MF301; do not double-report them as generic secrets.
  return !!canaries && canaries.env.some((c) => match.includes(c.token) || c.value.includes(match));
}
