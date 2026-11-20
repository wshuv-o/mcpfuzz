// Print a compact summary of one or more mcpfuzz JSON reports.
import { readFileSync } from 'node:fs';

for (const file of process.argv.slice(2)) {
  let r;
  try {
    r = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    console.log(`== ${file}: unreadable (${e.message})`);
    continue;
  }
  const inv = r.inventory;
  const counts = {};
  for (const f of r.findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  const byRule = {};
  for (const f of r.findings) byRule[`${f.severity} ${f.ruleId}`] = (byRule[`${f.severity} ${f.ruleId}`] ?? 0) + 1;
  console.log(`== ${inv.serverName} ${inv.serverVersion}: ${inv.tools.length} tools, ${inv.resources.length} resources, ${inv.prompts.length} prompts`);
  console.log(`   ${r.stats.toolsFuzzed} tools fuzzed, ${r.stats.calls} calls, ${r.stats.restarts} restarts, ${(r.stats.durationMs / 1000).toFixed(1)} s`);
  console.log(`   skipped: ${r.stats.toolsSkipped.map((t) => t.name).join(', ') || 'none'}`);
  console.log(`   severities: ${JSON.stringify(counts)}`);
  console.log(`   by rule: ${JSON.stringify(byRule)}`);
  for (const f of r.findings.filter((x) => x.severity !== 'low' && x.severity !== 'info')) {
    console.log(`   ${f.severity} ${f.ruleId} ${f.target.name}${f.target.field ? ` (${f.target.field})` : ''}: ${f.message.slice(0, 180)}`);
    if (f.evidence) console.log(`      evidence: ${f.evidence.slice(0, 160)}`);
  }
}
