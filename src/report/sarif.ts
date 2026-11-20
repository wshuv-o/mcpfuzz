import { createHash } from 'node:crypto';
import { ALL_RULES } from '../rules.js';
import type { Finding, ScanResult, Severity } from '../types.js';

const SECURITY_SEVERITY: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '1.0' };
const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const INFO_URI = 'https://github.com/wshuv-o/mcpfuzz';

export interface SarifOptions {
  /**
   * File the results are attached to in GitHub code scanning. MCP findings are
   * about a running server, not a line of code, so this is usually the server's
   * entry point or the MCP config file that launches it.
   */
  artifactUri: string;
}

function where(f: Finding): string {
  return `${f.target.kind} "${f.target.name}"${f.target.field ? ` (${f.target.field})` : ''}`;
}

export function toSarif(result: ScanResult, opts: SarifOptions): object {
  const ruleIndex = new Map(ALL_RULES.map((r, i) => [r.id, i]));
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcpfuzz',
            semanticVersion: result.tool.version,
            informationUri: INFO_URI,
            rules: ALL_RULES.map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.short },
              fullDescription: { text: r.help },
              help: { text: r.help, markdown: `**${r.short}**\n\n${r.help}\n\n[Rule reference](${INFO_URI}/blob/main/docs/rules.md#${r.id.toLowerCase()})` },
              defaultConfiguration: { level: LEVEL[r.severity] },
              properties: { 'security-severity': SECURITY_SEVERITY[r.severity], tags: ['security', 'mcp', r.category], precision: r.category === 'static' ? 'medium' : 'high' },
            })),
          },
        },
        automationDetails: { id: `mcpfuzz/${result.inventory.serverName}/` },
        properties: { target: result.target, transport: result.transport, server: `${result.inventory.serverName} ${result.inventory.serverVersion}`, dynamic: result.dynamic },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          ruleIndex: ruleIndex.get(f.ruleId),
          level: LEVEL[f.severity],
          message: { text: `[${f.severity}] ${where(f)}: ${f.message}${f.evidence ? ` Evidence: ${f.evidence}` : ''}` },
          locations: [
            {
              physicalLocation: { artifactLocation: { uri: opts.artifactUri }, region: { startLine: 1 } },
              logicalLocations: [{ name: f.target.field ? `${f.target.name}.${f.target.field}` : f.target.name, kind: f.target.kind === 'tool' ? 'function' : 'resource' }],
            },
          ],
          partialFingerprints: {
            'mcpfuzz/v1': createHash('sha256').update([f.ruleId, result.inventory.serverName, f.target.kind, f.target.name, f.target.field ?? ''].join('|')).digest('hex').slice(0, 32),
          },
          properties: { 'security-severity': SECURITY_SEVERITY[f.severity], severity: f.severity, target: f.target },
        })),
      },
    ],
  };
}
