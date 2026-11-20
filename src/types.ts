export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export type TargetKind = 'tool' | 'resource' | 'prompt' | 'server';

export interface FindingTarget {
  kind: TargetKind;
  /** Tool/resource/prompt name, or the server name for server-level findings. */
  name: string;
  /** Dotted path to the argument or field the finding is about, if any. */
  field?: string;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  title: string;
  message: string;
  target: FindingTarget;
  /** Short, already-truncated evidence string. Never contains full secrets. */
  evidence?: string;
  /** The arguments that triggered a dynamic finding (truncated). */
  input?: unknown;
}

export interface RuleMeta {
  id: string;
  name: string;
  /** Default severity; individual findings may override it. */
  severity: Severity;
  category: 'static' | 'dynamic' | 'output' | 'canary';
  short: string;
  help: string;
}

export interface ToolInfo {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: JsonSchema;
  annotations?: Record<string, unknown>;
}

export interface ResourceInfo {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

export interface PromptInfo {
  name: string;
  description?: string;
  arguments?: { name: string; description?: string; required?: boolean }[];
}

export interface Inventory {
  serverName: string;
  serverVersion: string;
  protocolVersion?: string;
  instructions?: string;
  tools: ToolInfo[];
  resources: ResourceInfo[];
  prompts: PromptInfo[];
}

// A deliberately loose JSON Schema type: servers send whatever they like.
export interface JsonSchema {
  type?: string | string[];
  properties?: Record<string, JsonSchema>;
  required?: string[];
  items?: JsonSchema | JsonSchema[];
  enum?: unknown[];
  const?: unknown;
  pattern?: string;
  format?: string;
  maxLength?: number;
  minLength?: number;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  maxItems?: number;
  additionalProperties?: boolean | JsonSchema;
  anyOf?: JsonSchema[];
  oneOf?: JsonSchema[];
  allOf?: JsonSchema[];
  default?: unknown;
  description?: string;
  [key: string]: unknown;
}

export interface ScanStats {
  toolsFuzzed: number;
  toolsSkipped: { name: string; reason: string }[];
  calls: number;
  restarts: number;
  resourcesRead: number;
  promptsRendered: number;
  durationMs: number;
}

export interface ScanResult {
  tool: { name: 'mcpfuzz'; version: string };
  target: string;
  transport: 'stdio' | 'http';
  startedAt: string;
  dynamic: boolean;
  inventory: Inventory;
  findings: Finding[];
  stats: ScanStats;
}
