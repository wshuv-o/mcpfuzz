import { RULES, type RuleId } from './rules.js';
import type { Finding, FindingTarget, Severity } from './types.js';
import { SEVERITY_ORDER } from './types.js';

export interface AddFinding {
  rule: RuleId;
  target: FindingTarget;
  message: string;
  severity?: Severity;
  evidence?: string;
  input?: unknown;
  /** Extra dedupe key: findings with the same rule, target and key collapse. */
  key?: string;
}

export class FindingSet {
  private readonly byKey = new Map<string, Finding>();

  add(f: AddFinding): void {
    const meta = RULES[f.rule];
    const key = [f.rule, f.target.kind, f.target.name, f.target.field ?? '', f.key ?? ''].join('|');
    const severity = f.severity ?? meta.severity;
    const existing = this.byKey.get(key);
    // Keep the most severe instance of a duplicate.
    if (existing && SEVERITY_ORDER[existing.severity] >= SEVERITY_ORDER[severity]) return;
    this.byKey.set(key, {
      ruleId: meta.id,
      severity,
      title: meta.short,
      message: f.message,
      target: f.target,
      evidence: f.evidence,
      input: f.input,
    });
  }

  has(rule: RuleId, targetName?: string): boolean {
    for (const f of this.byKey.values()) {
      if (f.ruleId === rule && (targetName === undefined || f.target.name === targetName)) return true;
    }
    return false;
  }

  list(): Finding[] {
    return [...this.byKey.values()].sort(
      (a, b) =>
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        a.ruleId.localeCompare(b.ruleId) ||
        a.target.name.localeCompare(b.target.name),
    );
  }
}
