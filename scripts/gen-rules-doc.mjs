// Regenerate docs/rules.md from the rule catalog in dist/rules.js.
// Usage: npm run build && node scripts/gen-rules-doc.mjs
import { writeFileSync } from 'node:fs';
import { ALL_RULES } from '../dist/rules.js';

const families = {
  static: 'Static checks (no tool is called)',
  dynamic: 'Dynamic checks (`--dynamic`)',
  output: 'Output scanning (every response, `--dynamic`)',
  canary: 'Canary checks (stdio, `--dynamic`)',
};

let md = `# Rule reference

This file is generated from [src/rules.ts](../src/rules.ts) by \`node scripts/gen-rules-doc.mjs\`. Rule ids are stable.
Each rule has a default severity; individual findings can be raised or lowered when the evidence is stronger or weaker
(for example, MF104 is \`critical\` when a canary file's contents come back and \`low\` when only an error message names an outside path).

| Id | Name | Default severity | Family |
|---|---|---|---|
${ALL_RULES.map((r) => `| [${r.id}](#${r.id.toLowerCase()}) | \`${r.name}\` | ${r.severity} | ${r.category} |`).join('\n')}
`;

for (const [fam, title] of Object.entries(families)) {
  md += `\n# ${title}\n`;
  for (const r of ALL_RULES.filter((x) => x.category === fam)) {
    md += `\n## ${r.id}\n\n**${r.name}**: ${r.short}. Default severity: **${r.severity}**.\n\n${r.help}\n`;
  }
}
writeFileSync(new URL('../docs/rules.md', import.meta.url), md);
console.log(`wrote docs/rules.md (${ALL_RULES.length} rules)`);
