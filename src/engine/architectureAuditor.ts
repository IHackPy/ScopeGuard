import yaml from 'js-yaml';
import type { Severity } from './scopeguardAuditor';

export type ArchFormat = 'mermaid' | 'markdown' | 'yaml' | 'json';

export type MaestroLayerId = 'L1' | 'L2' | 'L3' | 'L4' | 'L5' | 'L6' | 'L7';

export type StrideCategory = 'S' | 'T' | 'R' | 'I' | 'D' | 'E';

export type TrustZone =
  | 'public'
  | 'dmz'
  | 'agent-plane'
  | 'data-plane'
  | 'observability';

export type ArchNodeKind =
  | 'external-user'
  | 'untrusted-source'
  | 'gateway'
  | 'guardrail'
  | 'llm'
  | 'agent'
  | 'rag-data'
  | 'mcp-tool'
  | 'database'
  | 'observability'
  | 'policy'
  | 'service';

export interface ArchNode {
  id: string;
  label: string;
  kind: ArchNodeKind;
  trustZone: TrustZone;
  zoneLabel: string;
  controls: string[];
  riskLevel: Severity | 'safe';
  relatedFindingIds: string[];
}

export interface ArchFlow {
  id: string;
  from: string;
  to: string;
  fromLabel: string;
  toLabel: string;
  label: string;
  protocol: string;
  crossesBoundary: boolean;
  controlsDetected: string[];
  strideRisks: StrideCategory[];
  status: 'protected' | 'warning' | 'critical';
  relatedFindingIds: string[];
}

export interface MaestroLayerStatus {
  id: MaestroLayerId;
  name: string;
  shortName: string;
  status: 'pass' | 'warning' | 'critical';
  findingCount: number;
  summary: string;
}

export interface ArchFinding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  maestroLayer: MaestroLayerId;
  maestroLayerName: string;
  strideTags: StrideCategory[];
  owaspTags: string[];
  affectedTarget: string;
  evidence: string;
  developerContext?: string;
  attackScenario: string;
  remediationSummary: string;
  referenceSnippet: string;
}

export interface ArchVerdict {
  status: 'SAFE' | 'CONDITIONALLY_SAFE' | 'UNSAFE';
  headline: string;
  summary: string;
  blockers: Array<{ title: string; action: string; severity: Severity }>;
  recommendations: Array<{ title: string; action: string; severity: Severity }>;
}

export interface ArchAuditResult {
  valid: boolean;
  parseError?: string;
  format: ArchFormat;
  artifactLabel: string;
  verdict: ArchVerdict;
  summary: {
    riskScore: number;
    posture: 'Hardened' | 'Low Risk' | 'Elevated' | 'High Risk' | 'Critical Exposure';
    counts: Record<Severity, number>;
    strideCounts: Record<StrideCategory, number>;
    nodeCount: number;
    flowCount: number;
    crossBoundaryCount: number;
    unguardedFlowCount: number;
  };
  maestroLayers: MaestroLayerStatus[];
  nodes: ArchNode[];
  flows: ArchFlow[];
  findings: ArchFinding[];
  analyzedAtIso: string;
}

const MAX_INPUT_BYTES = 512 * 1024;
const MAX_ITEMS = 600;
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const MAESTRO_LAYER_META: Record<MaestroLayerId, { name: string; shortName: string }> = {
  L1: { name: 'L1: Foundation Models', shortName: 'Foundation Models' },
  L2: { name: 'L2: Data Operations (RAG & Memory)', shortName: 'Data & RAG' },
  L3: { name: 'L3: Agent Frameworks & Orchestration', shortName: 'Agent Frameworks' },
  L4: { name: 'L4: Deployment & Infrastructure', shortName: 'Infra & Network' },
  L5: { name: 'L5: Evaluation, Observability & HITL', shortName: 'Observability & HITL' },
  L6: { name: 'L6: Security & Compliance', shortName: 'Security & IAM' },
  L7: { name: 'L7: Agent Ecosystem (MCP & A2A)', shortName: 'MCP & Ecosystem' },
};

export const STRIDE_LABELS: Record<StrideCategory, string> = {
  S: 'Spoofing',
  T: 'Tampering',
  R: 'Repudiation',
  I: 'Info Disclosure',
  D: 'Denial of Service',
  E: 'Elevation of Priv',
};

function normalizeText(val: string): string {
  return val.replace(/[\u200B-\u200D\uFEFF\u00AD]/g, '').trim();
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function sanitizeParsed(val: unknown, visited = new WeakSet<object>(), depth = 0): unknown {
  if (depth > 24) return null;
  if (typeof val === 'string') return normalizeText(val);
  if (typeof val !== 'object' || val === null) return val;
  if (visited.has(val)) return null;
  visited.add(val);
  if (Array.isArray(val)) return val.slice(0, MAX_ITEMS).map((x) => sanitizeParsed(x, visited, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(val)) {
    const ck = normalizeText(k);
    if (DANGEROUS_KEYS.has(ck)) continue;
    out[ck] = sanitizeParsed(v, visited, depth + 1);
  }
  return out;
}

function classifyNodeKind(label: string, hintZone = ''): { kind: ArchNodeKind; defaultZone: TrustZone } {
  const text = `${label} ${hintZone}`.toLowerCase();

  if (/\b(siem|splunk|datadog|otel|opentelemetry|audit[-_ ]?log|audit[-_ ]?filter|telemetry|logging|prometheus|cloudtrail|observability)\b/.test(text)) {
    return { kind: 'observability', defaultZone: 'observability' };
  }
  if (/\b(opa|cedar|policy[-_ ]?engine|rbac|hitl|human[-_ ]?in[-_ ]?the[-_ ]?loop|human[-_ ]?approval|approval[-_ ]?gate|cognito|okta|auth0|oidc|jwks|idp|secret[-_ ]?client|secrets[-_ ]?manager|vault|kms)\b/.test(text)) {
    return { kind: 'policy', defaultZone: 'observability' };
  }
  if (/\b(jenkins|artifactory|argocd|ci\/cd|build\s*&\s*release|github\s*actions)\b/.test(text)) {
    return { kind: 'service', defaultZone: 'observability' };
  }
  if (/\b(guardrail|nemo|lakera|prompt[-_ ]?firewall|dlp|pii[-_ ]?redaction|content[-_ ]?filter)\b/.test(text)) {
    return { kind: 'guardrail', defaultZone: 'agent-plane' };
  }
  if (/\b(api[-_ ]?gateway|gateway|waf|ingress|load[-_ ]?balancer|alb|nlb|kong|envoy|cloudflare|reverse[-_ ]?proxy|auth[-_ ]?proxy)\b/.test(text)) {
    return { kind: 'gateway', defaultZone: 'dmz' };
  }
  if (/\b(web[-_ ]?scraper|fetch|external[-_ ]?web|internet|rss|github[-_ ]?issues|public[-_ ]?web|email|slack|jira[-_ ]?comments|untrusted)\b/.test(text)) {
    return { kind: 'untrusted-source', defaultZone: 'public' };
  }
  if (/\b(user|client|browser|mobile|employee|developer|attacker|public|ibot|mcp\s*clients?)\b/.test(text)) {
    return { kind: 'external-user', defaultZone: 'public' };
  }
  if (/\b(vector[-_ ]?db|pinecone|weaviate|qdrant|chroma|pgvector|milvus|rag|knowledge[-_ ]?base|memory|embeddings?|opensearch|elasticsearch)\b/.test(text)) {
    return { kind: 'rag-data', defaultZone: 'data-plane' };
  }
  if (/\b(postgres|postgresql|mysql|sqlite|mongo|dynamodb|rds|database|db|prod[-_ ]?db|sql|salesforce|servicenow|snowflake|bigquery|saas)\b/.test(text)) {
    return { kind: 'database', defaultZone: 'data-plane' };
  }
  if (/\b(mcp|shell|bash|terminal|filesystem|fs|git|github|webhook|deploy|k8s|kubectl|terraform|docker|tool|stripe|payment|transfer)\b/.test(text)) {
    return { kind: 'mcp-tool', defaultZone: 'data-plane' };
  }
  if (/\b(llm|gpt|claude|gemini|bedrock|openai|anthropic|ollama|vllm|foundation[-_ ]?model|model)\b/.test(text)) {
    return { kind: 'llm', defaultZone: 'agent-plane' };
  }
  if (/\b(agent|orchestrator|planner|langgraph|crewai|autogen|rovo|copilot|bot|router|multi[-_ ]?agent|spring\s*ai|eks|application)\b/.test(text)) {
    return { kind: 'agent', defaultZone: 'agent-plane' };
  }

  return { kind: 'service', defaultZone: 'agent-plane' };
}

function mapZoneLabelToTrustZone(zoneRaw: string, fallback: TrustZone): TrustZone {
  const z = zoneRaw.toLowerCase();
  if (/\b(public|internet|external|untrusted|client)\b/.test(z)) return 'public';
  if (/\b(dmz|edge|perimeter|gateway|ingress)\b/.test(z)) return 'dmz';
  if (/\b(observability|governance|audit|security|control|siem|monitoring)\b/.test(z)) return 'observability';
  if (/\b(data|storage|db|sink|privileged|host|prod|backend|saas)\b/.test(z)) return 'data-plane';
  if (/\b(agent|ai|model|llm|orchestrat|vpc|private|internal|app)\b/.test(z)) return 'agent-plane';
  return fallback;
}

function extractControlsFromText(text: string): string[] {
  const found: string[] = [];
  const checks: Array<[RegExp, string]> = [
    [/\b(oauth\s*2\.1|oauth2|oidc|pkce|jwt|authn|mtls|mutual\s*tls|bearer|sigv4|cognito|jwks)\b/i, 'AuthN'],
    [/\b(https|tls\s*1\.[23]|tls|wss|mtls|encrypted)\b/i, 'TLS'],
    [/\b(waf|rate[-_ ]?limit|throttl|quota|token[-_ ]?budget|circuit[-_ ]?breaker)\b/i, 'RateLimit'],
    [/\b(hitl|human[-_ ]?in[-_ ]?the[-_ ]?loop|confirmation|approval|elicitation)\b/i, 'HITL'],
    [/\b(opa|cedar|rbac|abac|acl|tenant[-_ ]?isolation|least[-_ ]?privilege|policy)\b/i, 'Policy/RBAC'],
    [/\b(dlp|pii|redact|sanitiz|guardrail|prompt[-_ ]?filter)\b/i, 'Guardrail/DLP'],
    [/\b(siem|audit|otel|opentelemetry|log|trace|telemetry)\b/i, 'AuditLog'],
    [/\b(sandbox|gvisor|firecracker|read[-_ ]?only|only\s*read|pinned|@[\d.]+)\b/i, 'Sandboxed/Pinned'],
    [/\b(kms|vault|secret[-_ ]?manager|secret[-_ ]?client|\$\{[A-Z0-9_]+\})\b/i, 'SecretsMgr'],
  ];
  for (const [re, tag] of checks) {
    if (re.test(text)) found.push(tag);
  }
  return found;
}

function parseMermaidBlocks(raw: string): {
  nodes: Map<string, { id: string; label: string; zoneLabel: string; controls: string[] }>;
  edges: Array<{ from: string; to: string; label: string }>;
  detectedControls: Set<string>;
} {
  const nodes = new Map<string, { id: string; label: string; zoneLabel: string; controls: string[] }>();
  const edges: Array<{ from: string; to: string; label: string }> = [];
  const detectedControls = new Set<string>(extractControlsFromText(raw));

  // Extract mermaid fenced blocks if markdown, else treat entire raw as mermaid
  const fenceMatches = [...raw.matchAll(/```mermaid\s*([\s\S]*?)```/gi)];
  const mermaidBodies = fenceMatches.length > 0 ? fenceMatches.map((m) => m[1]) : [raw];

  const cleanNodeToken = (token: string): { id: string; label: string } => {
    const trimmed = token.trim();
    const shapeMatch = /^([A-Za-z0-9_.-]+)\s*(?:\[\[|\[\(|\[\{|\[|\(\(|\(\[|\(|\{\{|\{)\s*["']?([^"'\n\]\)\}]+)["']?\s*(?:\]\]|\)\]|\]\}|\]|\)\)|\]\)|\)|\}\}|\})$/.exec(trimmed);
    if (shapeMatch) {
      return { id: shapeMatch[1], label: shapeMatch[2].trim() };
    }
    const idOnly = trimmed.replace(/[^A-Za-z0-9_.-]/g, '');
    return { id: idOnly || trimmed, label: idOnly || trimmed };
  };

  const ensureNode = (id: string, label: string, zoneLabel: string) => {
    if (!id) return;
    const existing = nodes.get(id);
    if (existing) {
      if (label && label !== id && existing.label === existing.id) {
        existing.label = label;
      }
      if (zoneLabel && !existing.zoneLabel) {
        existing.zoneLabel = zoneLabel;
      }
      return;
    }
    nodes.set(id, {
      id,
      label: label || id,
      zoneLabel,
      controls: extractControlsFromText(label),
    });
  };

  for (const body of mermaidBodies) {
    const lines = body.split(/\r?\n/);
    const zoneStack: string[] = [];

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('%%') || /^(flowchart|graph|sequenceDiagram|style|classDef|class|linkStyle)\b/i.test(line)) {
        continue;
      }

      // subgraph ZoneName [Zone Label]
      const subMatch = /^subgraph\s+([^\s\[]+)(?:\s*\[["']?([^"'\]]+)["']?\])?/i.exec(line);
      if (subMatch) {
        zoneStack.push((subMatch[2] ?? subMatch[1]).trim());
        continue;
      }
      if (/^end\b/i.test(line)) {
        zoneStack.pop();
        continue;
      }

      const currentZone = zoneStack[zoneStack.length - 1] ?? '';

      // sequenceDiagram participant X as Label
      const partMatch = /^(?:participant|actor)\s+([A-Za-z0-9_.-]+)(?:\s+as\s+(.+))?$/i.exec(line);
      if (partMatch) {
        ensureNode(partMatch[1], (partMatch[2] ?? partMatch[1]).trim(), currentZone);
        continue;
      }

      // sequenceDiagram flow: A ->> B: msg
      const seqEdgeMatch = /^([A-Za-z0-9_.-]+)\s*(?:->>|-->>|->|-->|-x|--x)\s*([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(line);
      if (seqEdgeMatch) {
        const fromId = seqEdgeMatch[1];
        const toId = seqEdgeMatch[2];
        const msg = seqEdgeMatch[3].trim();
        ensureNode(fromId, fromId, currentZone);
        ensureNode(toId, toId, currentZone);
        if (edges.length < MAX_ITEMS) {
          edges.push({ from: fromId, to: toId, label: msg });
        }
        continue;
      }

      // flowchart edge: A[Label] -->|edge label| B[Label]  or  A -- edge label --> B
      const pipeEdgeMatch =
        /^(.+?)\s*(?:-->|-.->|==>|---|--)\s*\|([^|]+)\|\s*(.+)$/.exec(line);
      if (pipeEdgeMatch) {
        const left = cleanNodeToken(pipeEdgeMatch[1]);
        const edgeLabel = pipeEdgeMatch[2].trim();
        const right = cleanNodeToken(pipeEdgeMatch[3]);
        ensureNode(left.id, left.label, currentZone);
        ensureNode(right.id, right.label, currentZone);
        if (edges.length < MAX_ITEMS) {
          edges.push({ from: left.id, to: right.id, label: edgeLabel });
        }
        continue;
      }

      const plainEdgeMatch =
        /^(.+?)\s*(?:-->|-.->|==>|->)\s*(.+)$/.exec(line);
      if (plainEdgeMatch) {
        const left = cleanNodeToken(plainEdgeMatch[1]);
        const right = cleanNodeToken(plainEdgeMatch[2]);
        ensureNode(left.id, left.label, currentZone);
        ensureNode(right.id, right.label, currentZone);
        if (edges.length < MAX_ITEMS) {
          edges.push({ from: left.id, to: right.id, label: '' });
        }
        continue;
      }

      // Standalone node declaration inside subgraph: A[Label]
      const nodeOnlyMatch =
        /^([A-Za-z0-9_.-]+)\s*(?:\[\[|\[\(|\[\{|\[|\(\(|\(\[|\(|\{\{|\{)\s*["']?([^"'\n\]\)\}]+)["']?\s*(?:\]\]|\)\]|\]\}|\]|\)\)|\]\)|\)|\}\}|\})$/.exec(line);
      if (nodeOnlyMatch) {
        ensureNode(nodeOnlyMatch[1], nodeOnlyMatch[2].trim(), currentZone);
      }
    }
  }

  return { nodes, edges, detectedControls };
}

function parseStructuredArch(doc: Record<string, unknown>, rawText: string): {
  nodes: Map<string, { id: string; label: string; zoneLabel: string; controls: string[]; rawObj?: Record<string, unknown> }>;
  edges: Array<{ from: string; to: string; label: string }>;
  detectedControls: Set<string>;
} {
  const nodes = new Map<string, { id: string; label: string; zoneLabel: string; controls: string[]; rawObj?: Record<string, unknown> }>();
  const edges: Array<{ from: string; to: string; label: string }> = [];
  const detectedControls = new Set<string>(extractControlsFromText(rawText));

  if (isPlainObject(doc.controls)) {
    for (const [k, v] of Object.entries(doc.controls)) {
      if (v === true) detectedControls.add(k);
    }
  }
  if (Array.isArray(doc.controls)) {
    doc.controls.forEach((c) => {
      if (typeof c === 'string') detectedControls.add(c);
    });
  }

  // Support components / nodes / services (including docker-compose services)
  const compList = Array.isArray(doc.components)
    ? doc.components
    : Array.isArray(doc.nodes)
      ? doc.nodes
      : [];

  for (const item of compList.slice(0, MAX_ITEMS)) {
    if (!isPlainObject(item)) continue;
    const id = String(item.id ?? item.name ?? '');
    if (!id) continue;
    const label = String(item.label ?? item.name ?? id);
    const zoneLabel = String(item.trustZone ?? item.zone ?? item.layer ?? '');
    const itemText = JSON.stringify(item);
    nodes.set(id, {
      id,
      label,
      zoneLabel,
      controls: extractControlsFromText(itemText),
      rawObj: item,
    });
  }

  // Docker Compose services fallback
  if (isPlainObject(doc.services)) {
    for (const [svcName, svcVal] of Object.entries(doc.services)) {
      if (!isPlainObject(svcVal)) continue;
      const svcText = JSON.stringify(svcVal);
      const zoneLabel = Array.isArray(svcVal.ports) && svcVal.ports.length > 0 ? 'dmz' : 'agent-plane';
      nodes.set(svcName, {
        id: svcName,
        label: svcName,
        zoneLabel,
        controls: extractControlsFromText(svcText),
        rawObj: svcVal,
      });
      if (Array.isArray(svcVal.depends_on)) {
        for (const dep of svcVal.depends_on) {
          if (typeof dep === 'string') {
            edges.push({ from: svcName, to: dep, label: 'depends_on' });
          }
        }
      }
    }
  }

  // Flows / Edges
  const flowList = Array.isArray(doc.flows)
    ? doc.flows
    : Array.isArray(doc.edges)
      ? doc.edges
      : [];

  for (const f of flowList.slice(0, MAX_ITEMS)) {
    if (!isPlainObject(f)) continue;
    const from = String(f.from ?? f.source ?? '');
    const to = String(f.to ?? f.target ?? '');
    if (!from || !to) continue;
    const protocol = typeof f.protocol === 'string' ? f.protocol : '';
    const auth = typeof f.auth === 'string' ? f.auth : '';
    const desc = typeof f.label === 'string' ? f.label : typeof f.description === 'string' ? f.description : '';
    const combinedLabel = [protocol, auth, desc].filter(Boolean).join(' / ');
    if (!nodes.has(from)) {
      nodes.set(from, { id: from, label: from, zoneLabel: '', controls: [] });
    }
    if (!nodes.has(to)) {
      nodes.set(to, { id: to, label: to, zoneLabel: '', controls: [] });
    }
    edges.push({ from, to, label: combinedLabel });
  }

  return { nodes, edges, detectedControls };
}

function detectArchFormat(raw: string): {
  format: ArchFormat;
  label: string;
  parsedDoc?: Record<string, unknown>;
} {
  const trimmed = raw.trim();
  if (/```mermaid/i.test(trimmed) || /^#\s+/m.test(trimmed)) {
    return { format: 'markdown', label: 'Markdown Architecture Design Doc' };
  }
  if (/^(flowchart|graph|sequenceDiagram)\b/im.test(trimmed)) {
    return { format: 'mermaid', label: 'Mermaid Architecture / DFD Diagram' };
  }
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (isPlainObject(parsed)) {
        return {
          format: 'json',
          label: 'Structured Architecture Manifest (JSON)',
          parsedDoc: sanitizeParsed(parsed) as Record<string, unknown>,
        };
      }
    } catch {
      return { format: 'json', label: 'Invalid JSON Architecture' };
    }
  }
  try {
    const parsed = yaml.load(trimmed, { schema: yaml.CORE_SCHEMA });
    if (isPlainObject(parsed)) {
      return {
        format: 'yaml',
        label: isPlainObject(parsed.services)
          ? 'Docker Compose / Infrastructure YAML'
          : 'Structured Architecture Manifest (YAML)',
        parsedDoc: sanitizeParsed(parsed) as Record<string, unknown>,
      };
    }
  } catch {
    // Fall through
  }
  return { format: 'mermaid', label: 'Architecture Document' };
}

export function auditArchitecture(rawInput: string): ArchAuditResult {
  const emptyResult = (format: ArchFormat, parseError: string): ArchAuditResult => ({
    valid: false,
    parseError,
    format,
    artifactLabel: 'Unparsed Architecture',
    verdict: {
      status: 'CONDITIONALLY_SAFE',
      headline: 'Awaiting Valid Architecture Input',
      summary: parseError,
      blockers: [],
      recommendations: [],
    },
    summary: {
      riskScore: 0,
      posture: 'Hardened',
      counts: { critical: 0, high: 0, medium: 0, low: 0 },
      strideCounts: { S: 0, T: 0, R: 0, I: 0, D: 0, E: 0 },
      nodeCount: 0,
      flowCount: 0,
      crossBoundaryCount: 0,
      unguardedFlowCount: 0,
    },
    maestroLayers: (Object.keys(MAESTRO_LAYER_META) as MaestroLayerId[]).map((id) => ({
      id,
      ...MAESTRO_LAYER_META[id],
      status: 'pass',
      findingCount: 0,
      summary: 'Awaiting valid architecture input',
    })),
    nodes: [],
    flows: [],
    findings: [],
    analyzedAtIso: new Date().toISOString(),
  });

  if (rawInput.length > MAX_INPUT_BYTES) {
    return emptyResult('mermaid', `Architecture document exceeds ${MAX_INPUT_BYTES / 1024} KB limit.`);
  }

  const trimmed = normalizeText(rawInput);
  if (!trimmed) {
    return emptyResult('mermaid', 'Paste a Mermaid diagram, Markdown design doc, or Architecture YAML/JSON.');
  }

  const detected = detectArchFormat(trimmed);
  const extracted =
    (detected.format === 'json' || detected.format === 'yaml') && detected.parsedDoc
      ? parseStructuredArch(detected.parsedDoc, trimmed)
      : parseMermaidBlocks(trimmed);

  if (extracted.nodes.size === 0) {
    return emptyResult(
      detected.format,
      'No architecture components or data flows were found. Use Mermaid (flowchart/sequenceDiagram), Markdown with ```mermaid blocks, or YAML/JSON with components & flows.'
    );
  }

  // Build normalized ArchNodes
  const archNodes: ArchNode[] = [];
  const nodeMap = new Map<string, ArchNode>();

  for (const rawNode of extracted.nodes.values()) {
    const { kind, defaultZone } = classifyNodeKind(rawNode.label, rawNode.zoneLabel);
    const trustZone = rawNode.zoneLabel
      ? mapZoneLabelToTrustZone(rawNode.zoneLabel, defaultZone)
      : defaultZone;

    const node: ArchNode = {
      id: rawNode.id,
      label: rawNode.label,
      kind,
      trustZone,
      zoneLabel: rawNode.zoneLabel || trustZone,
      controls: rawNode.controls,
      riskLevel: 'safe',
      relatedFindingIds: [],
    };
    archNodes.push(node);
    nodeMap.set(node.id, node);
  }

  const findings: ArchFinding[] = [];
  let seq = 1;
  const nextId = (p: string) => `${p}-${seq++}`;

  const rawCorpusLower = trimmed.toLowerCase();
  const hasGlobalControl = (re: RegExp) => re.test(rawCorpusLower);

  const hasGateway = archNodes.some((n) => n.kind === 'gateway');
  const hasGuardrail = archNodes.some((n) => n.kind === 'guardrail') || hasGlobalControl(/\b(lakera|nemo[-_ ]?guardrails|bedrock[-_ ]?guardrails|prompt[-_ ]?firewall|input[-_ ]?guardrail|output[-_ ]?guardrail)\b/);
  const hasObservability = archNodes.some((n) => n.kind === 'observability') || hasGlobalControl(/\b(siem|opentelemetry|otel|audit[-_ ]?log|audit[-_ ]?filter|audit[-_ ]?rows|immutable[-_ ]?log|cloudtrail)\b/);
  const hasExternalSiem = hasGlobalControl(/\b(siem|splunk|datadog|opentelemetry|otel|cloudtrail|immutable[-_ ]?log)\b/);
  const hasPolicyEngine = hasGlobalControl(/\b(opa|cedar|policy[-_ ]?engine|per[-_ ]?tool[-_ ]?rbac|fine[-_ ]?grained[-_ ]?scopes?)\b/);
  const hasHitlControl = hasGlobalControl(/\b(hitl|human[-_ ]?in[-_ ]?the[-_ ]?loop|human[-_ ]?approval|requiresconfirmation|approval[-_ ]?gate)\b/);
  const isReadOnlyArch = hasGlobalControl(/\b(only\s+read\s+data|read[-_ ]?only\s+mcp|only\s+write\s+is\s+the\s+audit|read[-_ ]?only\s+tools?)\b/);
  const hasRateLimit = hasGlobalControl(/\b(rate[-_ ]?limit|throttl|token[-_ ]?budget|cost[-_ ]?cap|circuit[-_ ]?breaker|waf)\b/);
  const hasDlp = hasGlobalControl(/\b(dlp|pii[-_ ]?redaction|presidio|redaction|anonymiz)\b/);
  const hasRagAcl = hasGlobalControl(/\b(tenant[-_ ]?isolation|metadata[-_ ]?filter|acl|row[-_ ]?level|chunk[-_ ]?rbac)\b/);
  const hasServiceMeshMtls = hasGlobalControl(/\b(istio|linkerd|service[-_ ]?mesh|pod[-_ ]?mtls|end[-_ ]?to[-_ ]?end\s+mtls|tls\s+to\s+pod)\b/);

  const llmNodes = archNodes.filter((n) => n.kind === 'llm');
  const agentNodes = archNodes.filter((n) => n.kind === 'agent');
  const ragNodes = archNodes.filter((n) => n.kind === 'rag-data');
  const publicNodes = archNodes.filter((n) => n.trustZone === 'public');
  const untrustedSourceNodes = archNodes.filter((n) => n.kind === 'untrusted-source');
  const sinkNodes = archNodes.filter((n) => n.kind === 'mcp-tool' || n.kind === 'database');

  // Evaluate Flows with STRIDE per-flow trust-boundary analysis
  const archFlows: ArchFlow[] = extracted.edges.map((edge, idx) => {
    const src = nodeMap.get(edge.from);
    const dst = nodeMap.get(edge.to);
    const crossesBoundary = Boolean(src && dst && src.trustZone !== dst.trustZone);
    const edgeText = `${edge.label} ${src?.label ?? ''} ${dst?.label ?? ''}`;
    const controlsDetected = extractControlsFromText(edge.label);
    const strideRisks: StrideCategory[] = [];

    const hasTls = /\b(https|tls|wss|mtls|sigv4|stdio|local|encrypted)\b/i.test(edge.label);
    const hasCleartext = /\b(http:\/\/|ws:\/\/|http\b|ws\b|plaintext|unencrypted)\b/i.test(edge.label);
    const hasAuth = /\b(oauth|oidc|jwt|mtls|pkce|token|auth|api[-_ ]?key)\b/i.test(edge.label);

    if (crossesBoundary) {
      if (hasCleartext || (!hasTls && (src?.trustZone === 'public' || dst?.trustZone === 'data-plane'))) {
        strideRisks.push('T', 'I');
      }
      if (src?.trustZone === 'public' && !hasAuth && dst?.kind !== 'gateway' && dst?.trustZone !== 'dmz') {
        strideRisks.push('S');
      }
      if (src?.kind === 'agent' && dst?.kind === 'database' && !hasPolicyEngine && !/rbac|read[-_ ]?only|policy/i.test(edgeText)) {
        strideRisks.push('E');
      }
    }

    const uniqueStride = [...new Set(strideRisks)];
    const status: ArchFlow['status'] =
      uniqueStride.includes('S') || uniqueStride.includes('E') || hasCleartext
        ? 'critical'
        : uniqueStride.length > 0
          ? 'warning'
          : 'protected';

    return {
      id: `flow-${idx + 1}`,
      from: edge.from,
      to: edge.to,
      fromLabel: src?.label ?? edge.from,
      toLabel: dst?.label ?? edge.to,
      label: edge.label || 'data flow',
      protocol: hasCleartext ? 'Cleartext HTTP/WS' : hasTls ? 'TLS / Encrypted' : 'Unspecified Transport',
      crossesBoundary,
      controlsDetected,
      strideRisks: uniqueStride,
      status,
      relatedFindingIds: [],
    };
  });

  // ------------------------------------------------------------------
  // MAESTRO L1: Foundation Models
  // ------------------------------------------------------------------
  if (llmNodes.length > 0 && !hasGuardrail) {
    findings.push({
      id: nextId('MAESTRO-L1'),
      ruleId: 'ARCH-MAESTRO-L1-NO-GUARDRAIL',
      title: 'Foundation Model Exposed Without Input/Output Guardrail Layer',
      severity: 'high',
      maestroLayer: 'L1',
      maestroLayerName: MAESTRO_LAYER_META.L1.name,
      strideTags: ['I', 'T'],
      owaspTags: ['LLM01', 'LLM07'],
      affectedTarget: llmNodes.map((n) => n.label).join(', '),
      evidence: `Model component(s) [${llmNodes.map((n) => n.label).join(', ')}] have no Prompt Firewall / Guardrail control.`,
      attackScenario:
        'Adversarial user inputs or indirect prompt injections reach the foundation model unfiltered, enabling system-prompt extraction (LLM07) or unmoderated harmful/hallucinated tool-call generation.',
      remediationSummary:
        'Place a dedicated Guardrail / Prompt-Firewall proxy (e.g., NeMo Guardrails, Bedrock Guardrails, or Lakera) in front of LLM inference and enforce structured output schema validation.',
      referenceSnippet: `subgraph AgentPlane["Agent & Model Plane"]\n  Guardrail["Input/Output Prompt Guardrail"] -->|Validated Schema| LLM["${llmNodes[0].label}"]\nend`,
    });
  }

  // ------------------------------------------------------------------
  // MAESTRO L2: Data Operations (RAG, Vector DB, PII/DLP)
  // ------------------------------------------------------------------
  if (ragNodes.length > 0 && !hasRagAcl) {
    findings.push({
      id: nextId('MAESTRO-L2'),
      ruleId: 'ARCH-MAESTRO-L2-RAG-TENANT-ACL',
      title: 'RAG / Vector Store Lacks Tenant & Document ACL Isolation',
      severity: 'critical',
      maestroLayer: 'L2',
      maestroLayerName: MAESTRO_LAYER_META.L2.name,
      strideTags: ['I', 'E'],
      owaspTags: ['LLM08', 'ASI06'],
      affectedTarget: ragNodes.map((n) => n.label).join(', '),
      evidence: `Vector/RAG data store [${ragNodes.map((n) => n.label).join(', ')}] has no metadata ACL / tenant-isolation filter.`,
      attackScenario:
        'Without pre-retrieval document ACL filtering, semantic similarity search retrieves confidential chunks belonging to other tenants or HR/executive folders and injects them into the LLM response.',
      remediationSummary:
        'Enforce user-scoped metadata ACL filtering (`tenant_id`, `group_acl`) on every vector query before context reaches the LLM, and encrypt embeddings at rest.',
      referenceSnippet: `rag_security:\n  tenantIsolation: true\n  metadataAclFilter: "user.groups intersects doc.acl"\n  encryptionAtRest: "KMS-CMK"`,
    });
  }

  const untrustedToRag = archFlows.filter((f) => {
    const src = nodeMap.get(f.from);
    const dst = nodeMap.get(f.to);
    return (src?.kind === 'untrusted-source' || src?.trustZone === 'public') && dst?.kind === 'rag-data';
  });
  if (untrustedToRag.length > 0 && !hasGuardrail) {
    findings.push({
      id: nextId('MAESTRO-L2'),
      ruleId: 'ARCH-MAESTRO-L2-RAG-POISONING',
      title: 'Untrusted External Data Writes Directly Into RAG / Vector Memory',
      severity: 'critical',
      maestroLayer: 'L2',
      maestroLayerName: MAESTRO_LAYER_META.L2.name,
      strideTags: ['T'],
      owaspTags: ['LLM04', 'ASI06'],
      affectedTarget: untrustedToRag.map((f) => `${f.fromLabel} -> ${f.toLabel}`).join(', '),
      evidence: `Direct ingestion flow from untrusted source into vector/memory store without sanitization or provenance quarantine.`,
      attackScenario:
        'An attacker plants hidden instructions inside external web pages, emails, or tickets ingested into the RAG store. Every future user query retrieving that chunk becomes persistently compromised (second-order RAG poisoning).',
      remediationSummary:
        'Insert a sanitization, provenance-tagging, and quarantine pipeline before indexing external documents into shared RAG memory.',
      referenceSnippet: `ExternalSource -->|Unverified| Sanitizer["Content Sanitizer + Provenance Tag"] -->|Signed Chunks| VectorDB`,
    });
  }

  if (llmNodes.length > 0 && (ragNodes.length > 0 || sinkNodes.some((n) => n.kind === 'database')) && !hasDlp) {
    findings.push({
      id: nextId('MAESTRO-L2'),
      ruleId: 'ARCH-MAESTRO-L2-MISSING-DLP',
      title: 'Missing PII Redaction / DLP Before External LLM Inference',
      severity: 'medium',
      maestroLayer: 'L2',
      maestroLayerName: MAESTRO_LAYER_META.L2.name,
      strideTags: ['I'],
      owaspTags: ['LLM02', 'LLM08'],
      affectedTarget: llmNodes.map((n) => n.label).join(', '),
      evidence: `Enterprise data stores feed LLM context without a PII redaction or DLP inspection control.`,
      attackScenario:
        'Sensitive customer PII, credentials, or regulated records retrieved from internal stores are sent verbatim into LLM prompts, logging pipelines, or external model provider APIs.',
      remediationSummary:
        'Deploy an inline PII/DLP redaction proxy (e.g., Microsoft Presidio or gateway DLP) to mask sensitive entities before LLM prompt assembly.',
      referenceSnippet: `DataStore --> DLP["PII Redaction / DLP Proxy"] --> LLM`,
    });
  }

  // ------------------------------------------------------------------
  // MAESTRO L3: Agent Frameworks & Orchestration
  // ------------------------------------------------------------------
  if ((untrustedSourceNodes.length > 0 || publicNodes.length > 0) && (agentNodes.length > 0 || llmNodes.length > 0) && sinkNodes.length > 0 && !hasHitlControl && !isReadOnlyArch) {
    findings.push({
      id: nextId('MAESTRO-L3'),
      ruleId: 'ARCH-MAESTRO-L3-TOXIC-FLOW',
      title: 'Unconstrained Agent Flow From Untrusted Inputs to Privileged Sinks',
      severity: 'critical',
      maestroLayer: 'L3',
      maestroLayerName: MAESTRO_LAYER_META.L3.name,
      strideTags: ['E', 'T'],
      owaspTags: ['ASI01', 'ASI02', 'LLM03'],
      affectedTarget: `${(untrustedSourceNodes[0] ?? publicNodes[0]).label} -> ${(agentNodes[0] ?? llmNodes[0]).label} -> ${sinkNodes.map((s) => s.label).join(', ')}`,
      evidence: `Architecture connects untrusted inputs to privileged sink(s) [${sinkNodes.map((s) => s.label).join(', ')}] through the AI orchestrator without HITL or policy gating.`,
      attackScenario:
        'Indirect prompt injection hijacks the agent planner to autonomously invoke privileged MCP tools or write to production databases without human confirmation.',
      remediationSummary:
        'Segregate untrusted read paths from privileged execution paths, enforce a deterministic Policy Engine (OPA/Cedar), and gate all state-changing actions behind explicit HITL approval.',
      referenceSnippet: `Agent -->|Tool Intent| OPA["OPA Policy + HITL Gate"] -->|Approved Least-Privilege| PrivilegedSink`,
    });
  }

  if ((agentNodes.length > 0 || llmNodes.length > 0) && !hasRateLimit) {
    findings.push({
      id: nextId('MAESTRO-L3'),
      ruleId: 'ARCH-MAESTRO-L3-NO-LOOP-BUDGET',
      title: 'Missing Rate Limits, Token Caps & Agent Loop Budgets (Denial of Wallet)',
      severity: 'medium',
      maestroLayer: 'L3',
      maestroLayerName: MAESTRO_LAYER_META.L3.name,
      strideTags: ['D'],
      owaspTags: ['LLM10', 'ASI08'],
      affectedTarget: (agentNodes[0] ?? llmNodes[0]).label,
      evidence: `No rate limiting, max-step recursion budget, or token/cost circuit breaker was found in the architecture.`,
      attackScenario:
        'An attacker triggers recursive tool-call loops or floods the agent endpoint, exhausting LLM API quotas, spiking cloud spend (Denial of Wallet), and starving legitimate users.',
      remediationSummary:
        'Enforce per-user rate limiting at the API Gateway plus hard `maxIterations`, token-per-request caps, and circuit breakers inside the agent orchestrator.',
      referenceSnippet: `orchestrator_limits:\n  maxToolSteps: 8\n  maxTokensPerSession: 32000\n  rateLimitPerMinute: 30`,
    });
  }

  // ------------------------------------------------------------------
  // MAESTRO L4: Deployment, Network & Infrastructure (STRIDE Flow Checks)
  // ------------------------------------------------------------------
  const publicBypassFlows = archFlows.filter((f) => {
    const src = nodeMap.get(f.from);
    const dst = nodeMap.get(f.to);
    return src?.trustZone === 'public' && dst && dst.kind !== 'gateway' && dst.trustZone !== 'dmz' && dst.trustZone !== 'public';
  });

  if (publicBypassFlows.length > 0 || (publicNodes.length > 0 && !hasGateway)) {
    findings.push({
      id: nextId('MAESTRO-L4'),
      ruleId: 'ARCH-STRIDE-NO-GATEWAY-BOUNDARY',
      title: 'Public Trust Boundary Crossed Without API Gateway / WAF Edge',
      severity: 'critical',
      maestroLayer: 'L4',
      maestroLayerName: MAESTRO_LAYER_META.L4.name,
      strideTags: ['S', 'D'],
      owaspTags: ['ASI05', 'OWASP-A01'],
      affectedTarget:
        publicBypassFlows.length > 0
          ? publicBypassFlows.map((f) => `${f.fromLabel} -> ${f.toLabel}`).join(', ')
          : publicNodes.map((n) => n.label).join(', '),
      evidence: `External/public traffic reaches internal agent or model components without passing through an API Gateway / WAF boundary.`,
      attackScenario:
        'Without a perimeter Gateway enforcing TLS termination, OAuth token validation, and WAF throttling, attackers can spoof callers and directly hammer expensive LLM/agent endpoints.',
      remediationSummary:
        'Route all external traffic through a hardened API Gateway + WAF enforcing OAuth 2.1/OIDC validation and per-identity rate limits before entering the Agent Plane.',
      referenceSnippet: `PublicUser -->|HTTPS + OAuth 2.1| Gateway["API Gateway + WAF + RateLimit"] -->|mTLS| Agent`,
    });
  }

  const cleartextFlows = archFlows.filter((f) => f.protocol === 'Cleartext HTTP/WS' || (f.crossesBoundary && f.protocol === 'Unspecified Transport'));
  if (cleartextFlows.length > 0) {
    const hasExplicitHttp = cleartextFlows.some((f) => f.protocol === 'Cleartext HTTP/WS');
    findings.push({
      id: nextId('MAESTRO-L4'),
      ruleId: 'ARCH-STRIDE-CLEARTEXT-FLOW',
      title: hasExplicitHttp
        ? 'Cleartext (HTTP / WS) Cross-Boundary Data Flow Detected'
        : 'Cross-Boundary Flows Lack Explicit TLS / mTLS Transport Controls',
      severity: hasExplicitHttp ? 'high' : 'medium',
      maestroLayer: 'L4',
      maestroLayerName: MAESTRO_LAYER_META.L4.name,
      strideTags: ['T', 'I'],
      owaspTags: ['ASI05', 'OWASP-A02'],
      affectedTarget: cleartextFlows.map((f) => `${f.fromLabel} -> ${f.toLabel}`).join(', '),
      evidence: `${cleartextFlows.length} cross-boundary flow(s) use cleartext or unspecified transport encryption.`,
      attackScenario:
        'Unencrypted service-to-service or client-to-agent flows allow network eavesdropping of bearer tokens, RAG context, and PII, as well as man-in-the-middle tampering of tool responses.',
      remediationSummary:
        'Mandate TLS 1.3 for external ingress and mutual TLS (mTLS) across internal microservice, agent, MCP, and database boundaries.',
      referenceSnippet: `Gateway -->|mTLS + TLS 1.3| Agent -->|mTLS| MCPServer`,
    });
  }

  if (/\b(169\.254\.169\.254|metadata\.google\.internal|--privileged|docker\.sock)\b/i.test(trimmed)) {
    findings.push({
      id: nextId('MAESTRO-L4'),
      ruleId: 'ARCH-MAESTRO-L4-PRIVILEGED-INFRA',
      title: 'Privileged Container / Docker Socket / Metadata SSRF Exposure',
      severity: 'critical',
      maestroLayer: 'L4',
      maestroLayerName: MAESTRO_LAYER_META.L4.name,
      strideTags: ['E', 'I'],
      owaspTags: ['OWASP-A10', 'ASI05'],
      affectedTarget: 'Deployment Infrastructure',
      evidence: 'Detected privileged container flag, host Docker socket mount, or cloud metadata endpoint.',
      attackScenario:
        'A compromised agent or MCP server running with host Docker socket access or SSRF reachability to 169.254.169.254 can escape the container and harvest cloud IAM credentials.',
      remediationSummary:
        'Run agent/MCP workloads as non-root inside rootless/gVisor sandboxes and block link-local metadata IP ranges via network egress policies.',
      referenceSnippet: `securityContext:\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false\n  egressDeny: ["169.254.0.0/16"]`,
    });
  }

  // Ingress / Load Balancer TLS termination -> plaintext internal app port without service-mesh mTLS
  if (/\b(tls\s+ingress|alb|nlb|load\s*balancer|ingress)\b/i.test(trimmed) && /\b(port\s*\d{2,5}|:\d{2,5}|http\s+pod|cleartext\s+vpc)\b/i.test(trimmed) && !hasServiceMeshMtls) {
    findings.push({
      id: nextId('MAESTRO-L4'),
      ruleId: 'ARCH-MAESTRO-L4-ALB-INTERNAL-HTTP',
      title: 'Ingress TLS Termination Without Pod/Service mTLS',
      severity: 'medium',
      maestroLayer: 'L4',
      maestroLayerName: MAESTRO_LAYER_META.L4.name,
      strideTags: ['T', 'I'],
      owaspTags: ['OWASP-A02', 'ASI05'],
      affectedTarget: 'Ingress / LB -> App Runtime',
      evidence: 'TLS terminates at the edge load balancer/ingress, while downstream cluster traffic targets a plaintext app port without documented service-mesh mTLS.',
      developerContext: 'Verify if HTTPS target groups or Istio/Linkerd strict mTLS + NetworkPolicies are enabled outside this diagram.',
      attackScenario:
        'A compromised pod or lateral-movement foothold inside the VPC/cluster can sniff bearer tokens, proxy headers, or sensitive tool payloads between the ingress and application container.',
      remediationSummary:
        'Enable end-to-end TLS to the container or enforce service-mesh strict mTLS plus NetworkPolicies restricting app-port ingress solely to the gateway/LB.',
      referenceSnippet: `kind: PeerAuthentication\nspec:\n  mtls:\n    mode: STRICT`,
    });
  }

  // ------------------------------------------------------------------
  // MAESTRO L5: Evaluation, Observability & HITL
  // ------------------------------------------------------------------
  if (!hasObservability) {
    findings.push({
      id: nextId('MAESTRO-L5'),
      ruleId: 'ARCH-STRIDE-NO-OBSERVABILITY',
      title: 'Repudiation Gap: No Audit Log, SIEM, or Trace Sink',
      severity: 'high',
      maestroLayer: 'L5',
      maestroLayerName: MAESTRO_LAYER_META.L5.name,
      strideTags: ['R'],
      owaspTags: ['ASI10', 'OWASP-A09'],
      affectedTarget: 'Observability Plane',
      evidence: 'No SIEM, OpenTelemetry collector, or immutable audit-log sink is modeled in the architecture.',
      developerContext: 'Confirm if cluster-level CloudTrail/OTel log shipping exists outside the app diagram.',
      attackScenario:
        'Without correlated traces linking caller identity, prompt/tool arguments, and responses, teams cannot investigate unauthorized tool calls (Repudiation).',
      remediationSummary:
        'Emit structured, tamper-evident traces (caller identity, tool name, arguments, policy decision) to a centralized SIEM or append-only audit store.',
      referenceSnippet: `Agent -->|Signed Audit Events| SIEM["SIEM / OpenTelemetry Audit Store"]`,
    });
  } else if (!hasExternalSiem && /\b(audit[-_ ]?rows?|postgres|postgresql|mysql|mongodb|audit[-_ ]?filter)\b/i.test(trimmed)) {
    findings.push({
      id: nextId('MAESTRO-L5'),
      ruleId: 'ARCH-MAESTRO-L5-LOCAL-AUDIT-ONLY',
      title: 'Audit Logs Persisted Locally Without External Immutable SIEM',
      severity: 'low',
      maestroLayer: 'L5',
      maestroLayerName: MAESTRO_LAYER_META.L5.name,
      strideTags: ['R'],
      owaspTags: ['OWASP-A09', 'ASI10'],
      affectedTarget: 'Audit Filter -> Operational DB',
      evidence: 'Audit records are written to an operational database without an external append-only SIEM/log sink shown.',
      developerContext: 'If log shippers (FluentBit/OTel) forward DB or stdout audit logs to a central SIEM, document that sink explicitly.',
      attackScenario:
        'If application database credentials are compromised, an attacker can alter or purge local audit rows to hide unauthorized MCP queries.',
      remediationSummary:
        'Forward audit events asynchronously to an immutable external SIEM or WORM object store in addition to the operational table.',
      referenceSnippet: `AuditFilter -->|Async OTel/JSON| SIEM["Immutable SIEM / Object Lock"]`,
    });
  }

  // ------------------------------------------------------------------
  // MAESTRO L6: Security, Identity & Compliance
  // ------------------------------------------------------------------
  if (!hasPolicyEngine && sinkNodes.length > 0) {
    findings.push({
      id: nextId('MAESTRO-L6'),
      ruleId: 'ARCH-MAESTRO-L6-NO-POLICY-ENGINE',
      title: 'Missing Policy Enforcement Point (OPA / Cedar / RBAC) Before Sinks',
      severity: 'high',
      maestroLayer: 'L6',
      maestroLayerName: MAESTRO_LAYER_META.L6.name,
      strideTags: ['E', 'S'],
      owaspTags: ['ASI03', 'LLM03'],
      affectedTarget: sinkNodes.map((s) => s.label).join(', '),
      evidence: `Component(s) access downstream sinks [${sinkNodes.map((s) => s.label).join(', ')}] without an explicit out-of-band Policy Engine.`,
      developerContext: 'Verify if per-endpoint authorization annotations or external policy checks are enforced in code.',
      attackScenario:
        'Authorization relying on prompt instructions or coarse network trust can be bypassed via prompt injection, escalating access across downstream tools and data stores.',
      remediationSummary:
        'Enforce deterministic, out-of-band authorization (OPA, Cedar, or per-tool RBAC middleware) before every downstream tool or database call.',
      referenceSnippet: `Agent -->|Tool Request + User JWT| PolicyEngine["OPA / Cedar Policy Gate"] -->|Least-Privilege Scope| Sink`,
    });
  }

  // Header-based client cert / proxy trust skipping token verification
  if (/\b(x-ssl-cert|x-forwarded-client-cert|x-client-cert|skip\s+token\s+checks?|bypass\s+token)\b/i.test(trimmed)) {
    findings.push({
      id: nextId('MAESTRO-L6'),
      ruleId: 'ARCH-MAESTRO-L6-CERT-HEADER-BYPASS',
      title: 'Trusted Proxy Cert Header Bypasses Token Verification',
      severity: 'critical',
      maestroLayer: 'L6',
      maestroLayerName: MAESTRO_LAYER_META.L6.name,
      strideTags: ['S', 'E'],
      owaspTags: ['ASI03', 'OWASP-A01'],
      affectedTarget: 'Auth Filter / Proxy Cert Header',
      evidence: 'Authentication flow trusts an HTTP client-cert header (`x-ssl-cert` / `x-forwarded-client-cert`) and skips bearer-token checks.',
      developerContext: 'Verify edge header-stripping and Kubernetes NetworkPolicies; if internal pods can hit the app port directly, header spoofing bypasses auth.',
      attackScenario:
        'If an upstream proxy fails to strip spoofed cert headers or any compromised workload in the VPC reaches the app port directly, attackers bypass IdP authentication and inherit full tool access.',
      remediationSummary:
        'Do not skip token/scope validation based solely on an HTTP header. Require true pod-level mTLS, strip proxy headers at the edge, enforce NetworkPolicies, and validate caller scopes.',
      referenceSnippet: `auth_filter:\n  requireTrueMtlsPeer: true\n  stripUntrustedHeadersAtEdge: ["x-ssl-cert", "x-forwarded-client-cert"]\n  enforceJwtScopesEvenWithCert: true`,
    });
  }

  // Coarse client_id-only AuthN without per-tool / per-user RBAC
  if (/\b(client_id\s+registered|registered\s+app\s+clients?|cognito|okta|auth0|entra)\b/i.test(trimmed) && !hasPolicyEngine) {
    findings.push({
      id: nextId('MAESTRO-L6'),
      ruleId: 'ARCH-MAESTRO-L6-COARSE-AUTHZ',
      title: 'Client-Level AuthN Without Per-Tool Scope Authorization',
      severity: 'high',
      maestroLayer: 'L6',
      maestroLayerName: MAESTRO_LAYER_META.L6.name,
      strideTags: ['E', 'I'],
      owaspTags: ['ASI03', 'LLM03'],
      affectedTarget: 'IdP Auth Filter -> MCP Tools',
      evidence: 'Diagram verifies client registration/token signature via IdP, without showing per-tool OAuth scopes or user-delegated RBAC.',
      developerContext: 'Confirm whether downstream services or Spring/FastAPI method annotations enforce tool-level scopes beyond client_id.',
      attackScenario:
        'Any registered client application gains uniform access to all exposed MCP tools and downstream SaaS/DB records regardless of caller least privilege.',
      remediationSummary:
        'Enforce granular per-tool OAuth scopes (e.g., `SCOPE_mcp:tool.read`) and user-level entitlement checks on every tool invocation.',
      referenceSnippet: `tool_authz:\n  requireScopePerTool: true\n  userDelegatedClaims: ["sub", "groups"]`,
    });
  }

  // Long-lived auth caches & shared cached SaaS OAuth token
  if (/\b(cached\s+daily|daily\s+at\s+\d{1,2}:\d{2}|fetched\s+on\s+first\s+use|oauth\s+token\s+cached|reloaded\s+when\s+it\s+expires)\b/i.test(trimmed)) {
    findings.push({
      id: nextId('MAESTRO-L6'),
      ruleId: 'ARCH-MAESTRO-L6-STALE-TOKEN-CACHE',
      title: 'Long-Lived Auth Cache & Shared Downstream SaaS Token',
      severity: 'medium',
      maestroLayer: 'L6',
      maestroLayerName: MAESTRO_LAYER_META.L6.name,
      strideTags: ['S', 'I'],
      owaspTags: ['ASI03', 'OWASP-A07'],
      affectedTarget: 'JWKS / Client Allowlist / SaaS Token Cache',
      evidence: 'Diagram indicates 24h client allowlist caching, single-fetch JWKS, or a shared cached downstream OAuth token.',
      developerContext: 'Ensure cache invalidation on unknown `kid` and evaluate whether shared downstream SaaS tokens satisfy row-level access rules.',
      attackScenario:
        'Revoked app clients remain authorized until the next daily refresh, key rotations risk validation failures, and a shared SaaS token prevents user-scoped row-level authorization.',
      remediationSummary:
        'Reduce client/JWKS cache TTLs (5–15 min) with unknown-`kid` refresh, and prefer OAuth On-Behalf-Of (OBO) delegation for downstream SaaS calls.',
      referenceSnippet: `auth_cache:\n  clientAllowlistTtlMinutes: 5\n  jwksRefreshOnUnknownKid: true\n  downstreamAuth: "oauth2_obo_preferred"`,
    });
  }

  // Verbose error leakage on MCP tool / 500 responses
  if (/\b(iserror\s+result\s+with\s+the\s+message|unexpected\s+error\s+in\s+the\s+auth\s+filter|stack\s*trace|downstream\s+failure)\b/i.test(trimmed)) {
    findings.push({
      id: nextId('MAESTRO-L1'),
      ruleId: 'ARCH-MAESTRO-L1-ERROR-LEAK',
      title: 'Unfiltered Downstream or Auth Error Details in Tool Responses',
      severity: 'low',
      maestroLayer: 'L1',
      maestroLayerName: MAESTRO_LAYER_META.L1.name,
      strideTags: ['I'],
      owaspTags: ['LLM08', 'OWASP-A05'],
      affectedTarget: 'MCP Result / Error Handler',
      evidence: 'Diagram indicates raw downstream or auth-filter error messages are returned directly to MCP clients.',
      developerContext: 'Check whether error handlers scrub internal hostnames, stack traces, and record-existence hints before serialization.',
      attackScenario:
        'Prompt-injected agents or probing clients can trigger malformed queries to enumerate internal backend states, record existence, or auth filter behavior.',
      remediationSummary:
        'Return generic errors with opaque correlation IDs to MCP clients while logging full diagnostic details exclusively to internal observability.',
      referenceSnippet: `error_handling:\n  clientMessage: "Request failed (ref: correlationId)"\n  logFullDetailsTo: "SIEM"`,
    });
  }

  if (/\b(client_credentials|shared[-_ ]?service[-_ ]?account|static[-_ ]?api[-_ ]?key|sk-[A-Za-z0-9_-]{12,}|ATATT[A-Za-z0-9_-]{12,})\b/i.test(trimmed)) {
    findings.push({
      id: nextId('MAESTRO-L6'),
      ruleId: 'ARCH-MAESTRO-L6-IDENTITY-ABUSE',
      title: 'Shared Service Account / Inline Secret Breaks User-Delegated RBAC',
      severity: 'critical',
      maestroLayer: 'L6',
      maestroLayerName: MAESTRO_LAYER_META.L6.name,
      strideTags: ['S', 'I', 'E'],
      owaspTags: ['ASI03', 'LLM08'],
      affectedTarget: 'Identity & Secrets Plane',
      evidence: 'Architecture references shared `client_credentials`, static service-account access, or inline credential material.',
      attackScenario:
        'Using a shared service account creates a Confused Deputy vulnerability: low-privilege users query or mutate resources they are forbidden to access directly.',
      remediationSummary:
        'Adopt OAuth 2.1 On-Behalf-Of (OBO) token exchange with short-lived scoped tokens stored in Vault/KMS.',
      referenceSnippet: `identity:\n  flow: "oauth2.1_obo"\n  secretsProvider: "Vault / AWS KMS"`,
    });
  }

  // ------------------------------------------------------------------
  // MAESTRO L7: Agent Ecosystem (MCP Supply Chain & Multi-Agent A2A)
  // ------------------------------------------------------------------
  if (/\b(npx\s+-y|@latest|uvx|dynamic[-_ ]?client[-_ ]?registration|dcr:\s*true)\b/i.test(trimmed)) {
    findings.push({
      id: nextId('MAESTRO-L7'),
      ruleId: 'ARCH-MAESTRO-L7-UNPINNED-MCP',
      title: 'Unpinned Third-Party MCP Server / Supply-Chain Risk in Ecosystem',
      severity: 'high',
      maestroLayer: 'L7',
      maestroLayerName: MAESTRO_LAYER_META.L7.name,
      strideTags: ['T', 'E'],
      owaspTags: ['ASI04', 'LLM04'],
      affectedTarget: 'MCP Ecosystem',
      evidence: 'Detected unpinned `@latest` / `npx -y` execution or Dynamic Client Registration in architecture spec.',
      attackScenario:
        'Mutable upstream MCP dependencies allow silent supply-chain compromise or tool-poisoning rug pulls across developer and production agent nodes.',
      remediationSummary:
        'Pin all MCP servers to immutable versions/SHA256 digests hosted in an internal vetted registry and disable unauthenticated DCR.',
      referenceSnippet: `mcp_supply_chain:\n  registry: "internal-vetted-registry.corp"\n  pinning: "semver + sha256"\n  dcr: false`,
    });
  }

  if (agentNodes.length > 1) {
    const a2aFlows = archFlows.filter((f) => {
      const s = nodeMap.get(f.from);
      const d = nodeMap.get(f.to);
      return s?.kind === 'agent' && d?.kind === 'agent';
    });
    const unauthA2a = a2aFlows.filter((f) => !/\b(mtls|oauth|jwt|signed)\b/i.test(f.label));
    if (unauthA2a.length > 0) {
      findings.push({
        id: nextId('MAESTRO-L7'),
        ruleId: 'ARCH-MAESTRO-L7-UNAUTH-A2A',
        title: 'Unauthenticated Multi-Agent (A2A) Delegation Handoff',
        severity: 'high',
        maestroLayer: 'L7',
        maestroLayerName: MAESTRO_LAYER_META.L7.name,
        strideTags: ['S', 'E'],
        owaspTags: ['ASI07', 'ASI03'],
        affectedTarget: unauthA2a.map((f) => `${f.fromLabel} -> ${f.toLabel}`).join(', '),
        evidence: 'Agent-to-agent flow lacks signed agent cards, mTLS, or attenuated OBO token verification.',
        attackScenario:
          'A compromised sub-agent or spoofed A2A message injects forged task delegations into downstream agents without cryptographic provenance.',
        remediationSummary:
          'Require mTLS plus cryptographically signed A2A Agent Cards and attenuated OAuth OBO tokens on every inter-agent handoff.',
        referenceSnippet: `AgentA -->|mTLS + Signed A2A Token| AgentB`,
      });
    }
  }

  // Link findings back to nodes and flows
  for (const f of findings) {
    for (const n of archNodes) {
      if (f.affectedTarget.includes(n.label) || f.affectedTarget.includes(n.id)) {
        n.relatedFindingIds.push(f.id);
      }
    }
    for (const fl of archFlows) {
      if (
        f.affectedTarget.includes(`${fl.fromLabel} -> ${fl.toLabel}`) ||
        (f.ruleId === 'ARCH-STRIDE-NO-GATEWAY-BOUNDARY' && publicBypassFlows.some((pf) => pf.id === fl.id)) ||
        (f.ruleId === 'ARCH-STRIDE-CLEARTEXT-FLOW' && cleartextFlows.some((cf) => cf.id === fl.id))
      ) {
        fl.relatedFindingIds.push(f.id);
      }
    }
  }

  // Update node riskLevels
  const sevRank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity]);

  for (const n of archNodes) {
    const related = findings.filter((f) => n.relatedFindingIds.includes(f.id));
    if (related.length > 0) {
      n.riskLevel = related[0].severity;
    } else if (n.kind === 'untrusted-source' && findings.some((f) => f.severity === 'critical')) {
      n.riskLevel = 'high';
    }
  }

  // Build MAESTRO 7-layer heatmap
  const maestroLayers: MaestroLayerStatus[] = (Object.keys(MAESTRO_LAYER_META) as MaestroLayerId[]).map((layerId) => {
    const layerFindings = findings.filter((f) => f.maestroLayer === layerId);
    const hasCrit = layerFindings.some((f) => f.severity === 'critical');
    const hasHigh = layerFindings.some((f) => f.severity === 'high');
    const status: MaestroLayerStatus['status'] =
      hasCrit ? 'critical' : layerFindings.length > 0 ? (hasHigh ? 'warning' : 'warning') : 'pass';
    return {
      id: layerId,
      ...MAESTRO_LAYER_META[layerId],
      status,
      findingCount: layerFindings.length,
      summary:
        layerFindings.length === 0
          ? 'Controls verified'
          : layerFindings.map((f) => f.title).slice(0, 1)[0],
    };
  });

  // Compute counts & score
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const strideCounts: Record<StrideCategory, number> = { S: 0, T: 0, R: 0, I: 0, D: 0, E: 0 };
  for (const f of findings) {
    counts[f.severity] += 1;
    for (const s of f.strideTags) {
      strideCounts[s] += 1;
    }
  }

  const rawScore = counts.critical * 25 + counts.high * 15 + counts.medium * 8 + counts.low * 3;
  const riskScore = Math.min(100, rawScore);
  const posture: ArchAuditResult['summary']['posture'] =
    riskScore >= 85
      ? 'Critical Exposure'
      : riskScore >= 60
        ? 'High Risk'
        : riskScore >= 30
          ? 'Elevated'
          : riskScore > 0
            ? 'Low Risk'
            : 'Hardened';

  const blockers = findings
    .filter((f) => f.severity === 'critical' || f.severity === 'high')
    .map((f) => ({ title: f.title, action: f.remediationSummary, severity: f.severity }));
  const recommendations = findings
    .filter((f) => f.severity === 'medium' || f.severity === 'low')
    .map((f) => ({ title: f.title, action: f.remediationSummary, severity: f.severity }));

  const verdictStatus: ArchVerdict['status'] =
    counts.critical > 0
      ? 'UNSAFE'
      : counts.high > 0 || counts.medium > 0
        ? 'CONDITIONALLY_SAFE'
        : 'SAFE';

  const verdict: ArchVerdict = {
    status: verdictStatus,
    headline:
      verdictStatus === 'SAFE'
        ? 'SAFE — Production Ready Architecture'
        : verdictStatus === 'CONDITIONALLY_SAFE'
          ? 'CONDITIONALLY SAFE — Hardening Required Before Prod'
          : 'UNSAFE — Critical Security Blockers Must Be Fixed',
    summary:
      verdictStatus === 'SAFE'
        ? 'All 7 CSA MAESTRO layers and cross-boundary STRIDE flows meet Zero-Trust least-privilege baselines.'
        : verdictStatus === 'CONDITIONALLY_SAFE'
          ? `Found ${counts.high} High and ${counts.medium} Medium gap(s). Core controls exist, but teams should complete the required hardening items below prior to broad rollout.`
          : `Found ${counts.critical} Critical blocker(s) and ${counts.high} High gap(s). Resolve all blockers below before exposing this architecture to untrusted agents or production data.`,
    blockers,
    recommendations,
  };

  return {
    valid: true,
    format: detected.format,
    artifactLabel: detected.label,
    verdict,
    summary: {
      riskScore,
      posture,
      counts,
      strideCounts,
      nodeCount: archNodes.length,
      flowCount: archFlows.length,
      crossBoundaryCount: archFlows.filter((f) => f.crossesBoundary).length,
      unguardedFlowCount: archFlows.filter((f) => f.status !== 'protected').length,
    },
    maestroLayers,
    nodes: archNodes,
    flows: archFlows,
    findings,
    analyzedAtIso: new Date().toISOString(),
  };
}
