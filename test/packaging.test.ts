// Offline checks of the agent-integration files against the documented formats:
// Agent Skills spec (agentskills.io/specification), Claude Code plugin manifest
// and marketplace references (code.claude.com/docs/en/plugins-reference,
// .../plugins/marketplace-reference). `claude plugin validate` is the
// authoritative check; this covers what can be verified without it.
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ALL_RULES } from '../src/rules.js';

const read = (p: string) => readFileSync(p, 'utf8');
const json = (p: string) => JSON.parse(read(p));

function frontmatter(md: string): Record<string, string> {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(md);
  if (!m) throw new Error('no frontmatter');
  const out: Record<string, string> = {};
  for (const line of m[1]!.split(/\r?\n/)) {
    const kv = /^([A-Za-z-]+):\s*(.*)$/.exec(line);
    if (kv) out[kv[1]!] = kv[2]!.replace(/^"(.*)"$/, '$1');
  }
  return out;
}

describe('Agent Skill', () => {
  for (const dir of readdirSync('skills')) {
    it(`skills/${dir}/SKILL.md follows the Agent Skills spec`, () => {
      const md = read(join('skills', dir, 'SKILL.md'));
      const fm = frontmatter(md);
      expect(fm.name).toBe(dir); // must match the parent directory
      expect(fm.name).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/); // lowercase, hyphens, no leading/trailing/double hyphen
      expect(fm.name!.length).toBeLessThanOrEqual(64);
      expect(fm.description!.length).toBeGreaterThan(0);
      expect(fm.description!.length).toBeLessThanOrEqual(1024);
      if (fm.compatibility) expect(fm.compatibility.length).toBeLessThanOrEqual(500);
      expect(md.split('\n').length).toBeLessThan(500);
    });
  }
});

describe('Claude Code plugin', () => {
  const plugin = json('.claude-plugin/plugin.json');
  const market = json('.claude-plugin/marketplace.json');
  const idPart = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

  it('plugin.json has a valid kebab-case name and URL fields', () => {
    expect(plugin.name).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
    expect(plugin.name).not.toMatch(/^(claude|anthropic|anthropics|cc-plugin)-|^(claude|anthropic|claude-code)$/);
    expect(typeof plugin.version).toBe('string');
    expect(typeof plugin.description).toBe('string');
    expect(typeof plugin.author?.name).toBe('string');
    expect(() => new URL(plugin.homepage)).not.toThrow();
    const known = ['$schema', 'name', 'displayName', 'version', 'description', 'author', 'homepage', 'repository', 'license', 'keywords', 'metadata', 'skills', 'commands', 'agents', 'hooks', 'mcpServers'];
    for (const k of Object.keys(plugin)) expect(known, `unknown field ${k}`).toContain(k);
  });

  it('plugin version matches package.json', () => {
    expect(plugin.version).toBe(json('package.json').version);
  });

  it('default component directories exist', () => {
    expect(existsSync('commands/mcp-audit.md')).toBe(true);
    expect(existsSync('skills/mcp-security-audit/SKILL.md')).toBe(true);
    const fm = frontmatter(read('commands/mcp-audit.md'));
    expect(fm.description).toBeTruthy();
  });

  it('marketplace.json has required fields and a resolvable relative source', () => {
    expect(market.name).toMatch(idPart);
    expect(typeof market.owner?.name).toBe('string');
    expect(Array.isArray(market.plugins)).toBe(true);
    for (const p of market.plugins) {
      expect(p.name).toMatch(idPart);
      expect(p.source).toMatch(/^\.\//);
      expect(p.source).not.toContain('..');
      expect(existsSync(join(p.source, '.claude-plugin', 'plugin.json'))).toBe(true);
      expect(p.name).toBe(json(join(p.source, '.claude-plugin', 'plugin.json')).name); // entry name == manifest name
    }
  });
});

describe('docs stay in sync with the code', () => {
  it('docs/rules.md documents every rule', () => {
    const doc = read('docs/rules.md');
    for (const r of ALL_RULES) expect(doc).toContain(`## ${r.id}`);
  });

  it('the GitHub description uses the real rule count and fits the limit', () => {
    const d = read('docs/github-description.txt').trim();
    expect(d.length).toBeLessThan(350);
    expect(d).toContain(`${ALL_RULES.length} checks`);
  });
});
