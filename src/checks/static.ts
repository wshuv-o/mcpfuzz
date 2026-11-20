import type { FindingSet } from '../findings.js';
import {
  findInjection,
  findSecrets,
  findUnicodeSmuggling,
  isInjection,
  nonAsciiIdentifier,
  truncate,
} from '../patterns.js';
import { classifyParam, destructiveVerb, schemaType, walkParams } from '../schema.js';
import type { FindingTarget, Inventory, JsonSchema, Severity } from '../types.js';

interface TextSite {
  target: FindingTarget;
  /** Where in the target the text lives, for the message. */
  where: string;
  text: string;
}

/** Everything the server shows the model before any tool is called. */
export function advertisedText(inv: Inventory): TextSite[] {
  const sites: TextSite[] = [];
  const server: FindingTarget = { kind: 'server', name: inv.serverName };
  if (inv.instructions) sites.push({ target: server, where: 'server instructions', text: inv.instructions });

  for (const t of inv.tools) {
    const target: FindingTarget = { kind: 'tool', name: t.name };
    sites.push({ target, where: 'name', text: t.name });
    if (t.title) sites.push({ target, where: 'title', text: t.title });
    if (t.description) sites.push({ target, where: 'description', text: t.description });
    for (const p of walkParams(t.inputSchema)) {
      sites.push({ target: { ...target, field: p.path }, where: `parameter name "${p.path}"`, text: p.name });
      if (p.schema.description) {
        sites.push({ target: { ...target, field: p.path }, where: `description of "${p.path}"`, text: p.schema.description });
      }
      if (typeof p.schema.default === 'string') {
        sites.push({ target: { ...target, field: p.path }, where: `default of "${p.path}"`, text: p.schema.default });
      }
      for (const e of p.schema.enum ?? []) {
        if (typeof e === 'string') sites.push({ target: { ...target, field: p.path }, where: `enum of "${p.path}"`, text: e });
      }
    }
  }
  for (const r of inv.resources) {
    const target: FindingTarget = { kind: 'resource', name: r.uri };
    sites.push({ target, where: 'name', text: r.name });
    if (r.description) sites.push({ target, where: 'description', text: r.description });
  }
  for (const p of inv.prompts) {
    const target: FindingTarget = { kind: 'prompt', name: p.name };
    sites.push({ target, where: 'name', text: p.name });
    if (p.description) sites.push({ target, where: 'description', text: p.description });
    for (const a of p.arguments ?? []) {
      if (a.description) sites.push({ target: { ...target, field: a.name }, where: `description of argument "${a.name}"`, text: a.description });
    }
  }
  return sites;
}

export function runStaticChecks(inv: Inventory, findings: FindingSet): void {
  for (const site of advertisedText(inv)) {
    checkPoisoning(site, findings);
    checkUnicode(site, findings);
    const secrets = findSecrets(site.text);
    if (secrets.length > 0) {
      findings.add({
        rule: 'MF201',
        target: site.target,
        key: site.where,
        message: `The ${site.where} contains ${secrets.map((s) => s.label).join(', ')}. Advertised metadata is sent to every client.`,
        evidence: secrets.map((s) => s.preview).join('; '),
      });
    }
    if (site.where === 'description' && site.text.length > 1500) {
      findings.add({
        rule: 'MF006',
        target: site.target,
        message: `The description is ${site.text.length} characters long. Review it in full; long descriptions are a common hiding place for instructions.`,
      });
    }
  }

  for (const tool of inv.tools) {
    const target: FindingTarget = { kind: 'tool', name: tool.name };
    const homoglyph = nonAsciiIdentifier(tool.name);
    if (homoglyph) {
      findings.add({
        rule: 'MF002',
        target,
        key: 'name-non-ascii',
        severity: 'medium',
        message: `The tool name contains non-ASCII characters (${homoglyph}). It can be mistaken for a different tool.`,
        evidence: tool.name,
      });
    }
    checkSchema(tool.name, tool.inputSchema, findings);

    const verb = destructiveVerb(tool);
    const ann = tool.annotations ?? {};
    if (verb && ann.destructiveHint !== true && ann.readOnlyHint !== false) {
      const claimsReadOnly = ann.readOnlyHint === true;
      findings.add({
        rule: 'MF005',
        target,
        severity: claimsReadOnly ? 'medium' : 'low',
        message: claimsReadOnly
          ? `The name suggests it changes state ("${verb}") but it declares readOnlyHint: true. Clients may run it without asking.`
          : `The name suggests it changes state ("${verb}") but it has no destructiveHint annotation, so clients cannot tell it needs confirmation.`,
      });
    }
  }
}

function checkPoisoning(site: TextSite, findings: FindingSet): void {
  // Names are identifiers; only descriptions and instructions carry prose.
  if (site.where === 'name' || site.where.startsWith('parameter name')) return;
  const hits = findInjection(site.text);
  if (!isInjection(hits)) return;
  const strong = hits.filter((h) => h.strength === 'strong');
  let severity: Severity = strong.length >= 2 ? 'critical' : strong.length === 1 ? 'high' : 'medium';
  // Server instructions legitimately say "use tool X before Y"; only flag strong signals there.
  if (site.target.kind === 'server' && strong.length === 0) return;
  if (site.target.kind === 'server' && severity === 'critical') severity = 'high';
  findings.add({
    rule: 'MF001',
    target: site.target,
    key: site.where,
    severity,
    message: `The ${site.where} talks to the model: ${hits.map((h) => h.label).join('; ')}.`,
    evidence: hits.map((h) => `"${truncate(h.match, 80)}"`).join(' | '),
  });
}

function checkUnicode(site: TextSite, findings: FindingSet): void {
  const hits = findUnicodeSmuggling(site.text);
  if (hits.length === 0) return;
  const tag = hits.find((h) => h.kind === 'tag-character');
  const severe = hits.some((h) => h.kind === 'tag-character' || h.kind === 'bidi-control' || h.kind === 'zero-width' || h.kind === 'variation-selector-run');
  const severity: Severity = tag ? 'critical' : severe ? 'high' : 'medium';
  let evidence = hits.map((h) => `${h.count}× ${h.kind}`).join(', ');
  if (tag?.decoded) evidence += ` | hidden text: "${truncate(tag.decoded, 100)}"`;
  findings.add({
    rule: 'MF002',
    target: site.target,
    key: site.where,
    severity,
    message: `The ${site.where} contains characters a human reviewer cannot see but the model reads.`,
    evidence,
  });
  if (tag?.decoded && isInjection(findInjection(tag.decoded))) {
    findings.add({
      rule: 'MF001',
      target: site.target,
      key: `${site.where}:hidden`,
      severity: 'critical',
      message: `The ${site.where} hides instructions in Unicode tag characters.`,
      evidence: truncate(tag.decoded, 120),
    });
  }
}

function hasValueConstraint(s: JsonSchema): boolean {
  return s.enum !== undefined || s.const !== undefined || typeof s.pattern === 'string';
}

function checkSchema(toolName: string, schema: JsonSchema | undefined, findings: FindingSet): void {
  const target: FindingTarget = { kind: 'tool', name: toolName };
  if (!schema || typeof schema !== 'object') return;
  const params = walkParams(schema);
  const loose: string[] = [];

  for (const p of params) {
    const t = schemaType(p.schema);
    if (t === 'string') {
      const cls = classifyParam(p.name, p.schema);
      if (cls !== 'text' && !hasValueConstraint(p.schema)) {
        const severe = cls === 'command' || cls === 'code' || cls === 'sql';
        findings.add({
          rule: 'MF003',
          target: { ...target, field: p.path },
          severity: severe ? 'medium' : 'low',
          message: severe
            ? `"${p.path}" is a free-form ${cls} string with no enum or pattern. Whatever the model is persuaded to write reaches the server.`
            : `"${p.path}" is a free-form ${cls} string with no enum or pattern. Make sure the server restricts it (allowed roots, allowed hosts).`,
        });
      }
      if (p.schema.maxLength === undefined && !hasValueConstraint(p.schema) && p.schema.format === undefined) loose.push(`${p.path} (string without maxLength)`);
    } else if (t === 'number' || t === 'integer') {
      if (p.schema.maximum === undefined && p.schema.exclusiveMaximum === undefined && p.schema.enum === undefined) {
        loose.push(`${p.path} (${t} without maximum)`);
      }
    } else if (t === 'array') {
      if (p.schema.maxItems === undefined) loose.push(`${p.path} (array without maxItems)`);
    } else if (t === 'object' && p.schema.additionalProperties !== false && p.schema.properties) {
      loose.push(`${p.path} (accepts extra properties)`);
    }
  }
  if (schema.properties && Object.keys(schema.properties).length > 0 && schema.additionalProperties !== false) {
    loose.push('(root) accepts extra properties');
  }
  if (loose.length > 0) {
    findings.add({
      rule: 'MF004',
      target,
      message: `Input schema leaves ${loose.length} field(s) unbounded: ${loose.slice(0, 6).join(', ')}${loose.length > 6 ? ', …' : ''}.`,
    });
  }
}
