import yaml from 'js-yaml';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type ConfigFormat = 'json' | 'yaml';

export type ArtifactKind = 'mcp' | 'agent-manifest' | 'openapi' | 'generic';

export type NodeRole = 'untrusted-source' | 'agent' | 'privileged-sink' | 'read-only-tool';

export interface AuditFinding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  category:
    | 'Toxic Tool Combination'
    | 'Identity & Privilege Abuse'
    | 'Agentic Supply Chain'
    | 'Execution & Transport'
    | 'Secrets & HITL Guardrails';
  owaspTags: string[];
  affectedComponent: string;
  jsonPath: string;
  evidence: string;
  attackScenario: string;
  remediationSummary: string;
  hardenedSnippet: Record<string, unknown>;
}

export interface GraphNode {
  id: string;
  label: string;
  subtitle: string;
  role: NodeRole;
  riskLevel: Severity | 'safe';
  capabilities: string[];
  relatedFindingIds: string[];
}

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
  label: string;
  toxic: boolean;
  severity: Severity | 'safe';
  relatedFindingIds: string[];
}

export interface AuditSummary {
  riskScore: number;
  posture: 'Hardened' | 'Low Risk' | 'Elevated' | 'High Risk' | 'Critical Exposure';
  counts: Record<Severity, number>;
  totalFindings: number;
  untrustedSourceCount: number;
  privilegedSinkCount: number;
  toxicChainCount: number;
}

export interface AuditResult {
  valid: boolean;
  parseError?: string;
  format: ConfigFormat;
  artifactKind: ArtifactKind;
  artifactLabel: string;
  summary: AuditSummary;
  findings: AuditFinding[];
  graph: {
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
  hardenedConfig: Record<string, unknown>;
  hardenedConfigJson: string;
  analyzedAtIso: string;
}

interface ExtractedTool {
  id: string;
  name: string;
  jsonPath: string;
  sourceType: 'mcp-server' | 'agent-tool' | 'openapi-op';
  command?: string;
  args: string[];
  url?: string;
  env: Record<string, string>;
  headers: Record<string, string>;
  scopes: string[];
  mounts: string[];
  readOnly: boolean;
  hitlEnabled: boolean;
  destructive: boolean;
  isUntrustedSource: boolean;
  isPrivilegedSink: boolean;
  capabilities: string[];
  raw: Record<string, unknown>;
}

const MAX_INPUT_BYTES = 512 * 1024;
const MAX_TRAVERSAL_DEPTH = 24;
const MAX_TRAVERSAL_NODES = 5000;

const UNTRUSTED_SOURCE_RE =
  /\b(fetch|web[-_]?search|brave[-_]?search|tavily|serp|puppeteer|playwright|browser|scrape|crawl|curl|http[-_]?client|email|gmail|outlook|imap|slack|discord|teams|jira|confluence|linear|notion|zendesk|intercom|rss|feed|read[-_]?url|search[-_]?web|get[-_]?issue|read[-_]?email|list[-_]?messages|fetch[-_]?external|external[-_]?rfc|comments?)\b/i;

const PRIVILEGED_SINK_RE =
  /\b(shell|bash|sh|cmd|powershell|pwsh|terminal|exec|execute|run[-_]?command|desktop[-_]?commander|filesystem|fs|write[-_]?file|edit[-_]?file|delete[-_]?file|git[-_]?push|git[-_]?ops|git|send[-_]?email|post[-_]?message|slack[-_]?post|webhook|deploy|terraform|kubectl|docker|aws|gcp|azure|sql|postgres|sqlite|mysql|transfer|payment|refund|delete|destroy|drop|purge|remove|create[-_]?issue|update[-_]?issue|transition[-_]?issue|publish)\b/i;

const DESTRUCTIVE_ACTION_RE =
  /\b(delete|remove|drop|destroy|purge|deploy|execute|exec|run[-_]?command|shell|push|merge|transfer|payment|refund|write|edit|create|update|send|post|publish|grant|revoke|terminate)\b/i;

const WILDCARD_SCOPE_RE =
  /^(\*|\*:\*|all|admin|root|superuser|write:all|read:all|manage:all|full[-_]?access|administratoraccess|roles\/owner|manage:jira-configuration|delete:all)$/i;

const SECRET_KEY_RE =
  /(token|secret|api[-_]?key|password|passwd|credential|auth|bearer|private[-_]?key|client[-_]?secret|pat|signing[-_]?key)/i;

const SECRET_VALUE_RE =
  /^(sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|ATATT[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})$/;

const PRIVATE_KEY_RE = /-----BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE KEY-----/;
const URL_CREDENTIALS_RE = /\b[a-z][a-z0-9+.-]*:\/\/([^:\s/@]+):([^@\s/]+)@[^\s/]+/i;
const METADATA_SSRF_RE = /\b(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)\b/i;
const PIPE_TO_SHELL_RE = /(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|pwsh|powershell)\b|\b(iex|invoke-expression)\s*\(/i;

const PLACEHOLDER_RE =
  /^((?:Bearer\s+|Basic\s+|Token\s+)?(\$\{[^}]+\}|\$[A-Z0-9_]+|\{\{[^}]+\}\}|<[^>]+>)|vault:.*|op:\/\/.*|secretref:.*|os\.environ.*|process\.env\..*|changeme|example|placeholder|redacted|none|null)$/i;

const SHELL_WRAPPER_RE =
  /(^|[\\/])(cmd(\.exe)?|sh|bash|zsh|dash|powershell(\.exe)?|pwsh(\.exe)?|osascript)(\s|$)/i;

const ROOT_MOUNT_RE =
  /^(\/|\\|[A-Za-z]:([\\/].*)?$|\\\\[^\\]+\\[^\\]+|\/etc(\/.*)?|\/root(\/.*)?|\/var\/run\/docker\.sock|\/var(\/.*)?|\/usr(\/.*)?|\/proc(\/.*)?|\/sys(\/.*)?|\/dev(\/.*)?|\/Users(\/.*)?|C:\\Users(\/.*)?|~(\/\.(ssh|aws|kube|gnupg).*)?|\/home(\/.*)?|\$HOME(\/\.(ssh|aws|kube).*)?|host:\/|\.\.[/\\])/i;

const DANGEROUS_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function normalizeText(val: string): string {
  // Strip zero-width spaces, soft hyphens, and BOM used for filter evasion
  return val.replace(/[\u200B-\u200D\uFEFF\u00AD]/g, '').trim();
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function sanitizeParsedObject(
  val: unknown,
  visited = new WeakSet<object>(),
  depth = 0
): unknown {
  if (depth > MAX_TRAVERSAL_DEPTH) return null;
  if (typeof val === 'string') return normalizeText(val);
  if (typeof val !== 'object' || val === null) return val;
  if (visited.has(val)) return '[CircularReference]';
  visited.add(val);

  if (Array.isArray(val)) {
    return val.slice(0, 1000).map((item) => sanitizeParsedObject(item, visited, depth + 1));
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(val)) {
    const cleanKey = normalizeText(k);
    if (DANGEROUS_PROTO_KEYS.has(cleanKey)) continue;
    out[cleanKey] = sanitizeParsedObject(v, visited, depth + 1);
  }
  return out;
}

function toStringRecord(val: unknown): Record<string, string> {
  if (!isPlainObject(val)) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(val)) {
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      out[k] = String(v);
    }
  }
  return out;
}

function collectStrings(val: unknown, maxDepth = 4): string[] {
  if (maxDepth < 0) return [];
  if (typeof val === 'string') return [val];
  if (Array.isArray(val)) return val.flatMap((v) => collectStrings(v, maxDepth - 1));
  if (isPlainObject(val)) return Object.values(val).flatMap((v) => collectStrings(v, maxDepth - 1));
  return [];
}

function hasHitlFlag(obj: Record<string, unknown>): boolean {
  const direct =
    obj.requiresConfirmation === true ||
    obj.confirm === true ||
    obj.hitl === true ||
    obj.humanApproval === true ||
    obj.approvalRequired === true ||
    obj['x-requires-confirmation'] === true ||
    obj.requireConfirmation === true ||
    obj.elicitation === true;
  if (direct) return true;

  if (isPlainObject(obj.hitl)) {
    if (obj.hitl.requiresConfirmation === true || obj.hitl.enabled === true || obj.hitl.approvalMode === 'explicit') {
      return true;
    }
  }
  if (isPlainObject(obj.annotations)) {
    if (obj.annotations.requiresConfirmation === true || obj.annotations.humanInTheLoop === true) {
      return true;
    }
  }
  if (isPlainObject(obj.guardrails)) {
    if (obj.guardrails.hitl === true || obj.guardrails.requiresConfirmation === true) {
      return true;
    }
  }
  return false;
}

function hasReadOnlyFlag(obj: Record<string, unknown>, args: string[]): boolean {
  if (
    obj.readOnly === true ||
    obj.read_only === true ||
    obj.readonly === true ||
    obj['x-read-only'] === true
  ) {
    return true;
  }
  if (isPlainObject(obj.annotations) && obj.annotations.readOnlyHint === true) {
    return true;
  }
  if (isPlainObject(obj.permissions) && obj.permissions.mode === 'read-only') {
    return true;
  }
  if (args.some((a) => /^(--read-only|--readonly|-ro)$/i.test(a.trim()))) {
    return true;
  }
  return false;
}

function detectArtifactKind(doc: Record<string, unknown>): { kind: ArtifactKind; label: string } {
  if (
    isPlainObject(doc.mcpServers) ||
    isPlainObject(doc.servers) ||
    isPlainObject(doc.context_servers) ||
    (isPlainObject(doc.mcp) && (isPlainObject(doc.mcp.servers) || isPlainObject(doc.mcp.mcpServers)))
  ) {
    return { kind: 'mcp', label: 'MCP Server Configuration (mcp.json)' };
  }
  if (typeof doc.openapi === 'string' || typeof doc.swagger === 'string' || isPlainObject(doc.paths)) {
    return { kind: 'openapi', label: 'OpenAPI / Tool Specification' };
  }
  if (
    isPlainObject(doc.modules) ||
    isPlainObject(doc.agent) ||
    Array.isArray(doc.tools) ||
    Array.isArray(doc.actions) ||
    Array.isArray(doc.functions) ||
    Array.isArray(doc.plugins) ||
    isPlainObject(doc.rovo) ||
    typeof doc.agentName === 'string'
  ) {
    return { kind: 'agent-manifest', label: 'AI Agent / Rovo Manifest' };
  }
  return { kind: 'generic', label: 'Generic AI Tool Configuration' };
}

function parseInput(raw: string): {
  doc?: Record<string, unknown>;
  format: ConfigFormat;
  error?: string;
} {
  if (raw.length > MAX_INPUT_BYTES) {
    return {
      format: 'json',
      error: `Configuration exceeds ${MAX_INPUT_BYTES / 1024} KB client-side analysis limit.`,
    };
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    return { format: 'json', error: 'Paste a JSON or YAML configuration to run an audit.' };
  }

  const looksLikeJson = trimmed.startsWith('{') || trimmed.startsWith('[');
  if (looksLikeJson) {
    try {
      const parsed = JSON.parse(trimmed);
      if (!isPlainObject(parsed)) {
        return { format: 'json', error: 'Top-level configuration must be a JSON object.' };
      }
      return { doc: sanitizeParsedObject(parsed) as Record<string, unknown>, format: 'json' };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON syntax';
      return { format: 'json', error: `JSON parse error: ${msg}` };
    }
  }

  try {
    const parsed = yaml.load(trimmed, { schema: yaml.CORE_SCHEMA });
    if (!isPlainObject(parsed)) {
      return { format: 'yaml', error: 'Top-level configuration must be a YAML mapping/object.' };
    }
    return { doc: sanitizeParsedObject(parsed) as Record<string, unknown>, format: 'yaml' };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid YAML syntax';
    return { format: 'yaml', error: `YAML parse error: ${msg}` };
  }
}

function splitCommandAndArgs(command: string | undefined, args: string[]): {
  command: string | undefined;
  args: string[];
} {
  if (!command) return { command: undefined, args };
  const trimmed = command.trim();
  if (args.length === 0 && /\s/.test(trimmed)) {
    const parts = trimmed.split(/\s+/).filter(Boolean);
    return { command: parts[0], args: parts.slice(1) };
  }
  return { command: trimmed, args };
}

function classifyTool(
  name: string,
  description: string,
  command: string | undefined,
  args: string[],
  url: string | undefined,
  readOnlyClaim: boolean,
  destructiveHint: boolean,
  method?: string
): {
  readOnly: boolean;
  isUntrustedSource: boolean;
  isPrivilegedSink: boolean;
  destructive: boolean;
  capabilities: string[];
} {
  const corpus = [name, description, command ?? '', ...args, url ?? ''].join(' ');
  const capabilities: string[] = [];

  // Prevent readOnly:true spoofing when a shell wrapper, pipe-to-shell, or mutating HTTP method is present
  const hasShellBypass = Boolean(command && SHELL_WRAPPER_RE.test([command, ...args].join(' '))) || PIPE_TO_SHELL_RE.test(corpus);
  const isMutatingHttp = Boolean(method && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase()));
  const readOnly = readOnlyClaim && !hasShellBypass && !isMutatingHttp && !destructiveHint;

  let isUntrustedSource = UNTRUSTED_SOURCE_RE.test(corpus);
  if (method && method.toUpperCase() === 'GET' && UNTRUSTED_SOURCE_RE.test(corpus)) {
    isUntrustedSource = true;
  }

  let isPrivilegedSink = false;
  if (!readOnly) {
    if (PRIVILEGED_SINK_RE.test(corpus) || hasShellBypass || destructiveHint || isMutatingHttp) {
      isPrivilegedSink = true;
    }
  }

  // Explicitly scoped read-only filesystem or docs tool shouldn't be flagged as untrusted external web source
  if (readOnly && /\b(filesystem|docs|local|workspace)\b/i.test(corpus) && !/\b(fetch|web|email|slack|jira|confluence|http)\b/i.test(corpus)) {
    isUntrustedSource = false;
  }

  const destructive = !readOnly && (destructiveHint || DESTRUCTIVE_ACTION_RE.test(corpus) || hasShellBypass || (method ? ['DELETE', 'PUT', 'PATCH'].includes(method.toUpperCase()) : false));

  if (isUntrustedSource) capabilities.push('External/Untrusted Reader');
  if (isPrivilegedSink) capabilities.push('High-Impact Sink');
  if (readOnly) capabilities.push('Read-Only');
  if (destructive) capabilities.push('State-Mutating');

  return { readOnly, isUntrustedSource, isPrivilegedSink, destructive, capabilities };
}

function extractTools(doc: Record<string, unknown>, globalHitl: boolean): ExtractedTool[] {
  const tools: ExtractedTool[] = [];

  // 1. MCP Servers: mcpServers | servers | context_servers | mcp.servers | mcp.mcpServers
  const serverMaps: Array<{ map: Record<string, unknown>; prefix: string }> = [];
  if (isPlainObject(doc.mcpServers)) serverMaps.push({ map: doc.mcpServers, prefix: 'mcpServers' });
  if (isPlainObject(doc.servers)) serverMaps.push({ map: doc.servers, prefix: 'servers' });
  if (isPlainObject(doc.context_servers)) serverMaps.push({ map: doc.context_servers, prefix: 'context_servers' });
  if (isPlainObject(doc.mcp)) {
    if (isPlainObject(doc.mcp.servers)) serverMaps.push({ map: doc.mcp.servers, prefix: 'mcp.servers' });
    if (isPlainObject(doc.mcp.mcpServers)) serverMaps.push({ map: doc.mcp.mcpServers, prefix: 'mcp.mcpServers' });
  }

  for (const { map, prefix } of serverMaps) {
    for (const [name, rawVal] of Object.entries(map)) {
      if (!isPlainObject(rawVal)) continue;
      const rawCmd = typeof rawVal.command === 'string' ? rawVal.command : undefined;
      const rawArgs = Array.isArray(rawVal.args) ? rawVal.args.map(String) : [];
      const { command, args } = splitCommandAndArgs(rawCmd, rawArgs);
      const url =
        typeof rawVal.url === 'string'
          ? rawVal.url
          : typeof rawVal.serverUrl === 'string'
            ? rawVal.serverUrl
            : typeof rawVal.endpoint === 'string'
              ? rawVal.endpoint
              : undefined;
      const env = toStringRecord(rawVal.env);
      const headers = toStringRecord(rawVal.headers);
      const scopes = Array.isArray(rawVal.scopes) ? rawVal.scopes.map(String) : [];
      const mounts = [
        ...(Array.isArray(rawVal.allowedDirectories) ? rawVal.allowedDirectories.map(String) : []),
        ...(Array.isArray(rawVal.mounts) ? rawVal.mounts.map(String) : []),
        ...args.filter((a) => ROOT_MOUNT_RE.test(a.trim()) || /^[A-Za-z]:[\\/]|^\//.test(a.trim())),
      ];
      const destructiveHint = isPlainObject(rawVal.annotations) && rawVal.annotations.destructiveHint === true;
      const readOnlyClaim = hasReadOnlyFlag(rawVal, args);
      const hitlEnabled = globalHitl || hasHitlFlag(rawVal);
      const desc = typeof rawVal.description === 'string' ? rawVal.description : '';
      const cls = classifyTool(name, desc, command, args, url, readOnlyClaim, destructiveHint);

      tools.push({
        id: `${prefix}.${name}`,
        name,
        jsonPath: `${prefix}.${name}`,
        sourceType: 'mcp-server',
        command,
        args,
        url,
        env,
        headers,
        scopes,
        mounts,
        readOnly: cls.readOnly,
        hitlEnabled,
        destructive: cls.destructive,
        isUntrustedSource: cls.isUntrustedSource,
        isPrivilegedSink: cls.isPrivilegedSink,
        capabilities: cls.capabilities,
        raw: rawVal,
      });
    }
  }

  // 2. Agent / Rovo / OpenAI / Plugin tools & actions arrays
  const extractToolArray = (arr: unknown[], prefix: string) => {
    arr.forEach((item, idx) => {
      if (!isPlainObject(item)) return;
      const name = String(item.name ?? item.key ?? item.id ?? `${prefix}_${idx}`);
      const desc = typeof item.description === 'string' ? item.description : '';
      const rawCmd = typeof item.command === 'string' ? item.command : undefined;
      const rawArgs = Array.isArray(item.args) ? item.args.map(String) : [];
      const { command, args } = splitCommandAndArgs(rawCmd, rawArgs);
      const url =
        typeof item.url === 'string'
          ? item.url
          : typeof item.endpoint === 'string'
            ? item.endpoint
            : undefined;
      const env = toStringRecord(item.env);
      const headers = toStringRecord(item.headers);
      const scopes = Array.isArray(item.scopes)
        ? item.scopes.map(String)
        : typeof item.scope === 'string'
          ? item.scope.split(/[\s,]+/).filter(Boolean)
          : [];
      const mounts = [
        ...(Array.isArray(item.mounts) ? item.mounts.map(String) : []),
        ...(Array.isArray(item.allowedDirectories) ? item.allowedDirectories.map(String) : []),
        ...args.filter((a) => ROOT_MOUNT_RE.test(a.trim())),
      ];
      const destructiveHint = isPlainObject(item.annotations) && item.annotations.destructiveHint === true;
      const readOnlyClaim = hasReadOnlyFlag(item, args);
      const hitlEnabled = globalHitl || hasHitlFlag(item);
      const cls = classifyTool(name, desc, command, args, url, readOnlyClaim, destructiveHint);

      tools.push({
        id: `${prefix}.${name}`,
        name,
        jsonPath: `${prefix}[${idx}]`,
        sourceType: 'agent-tool',
        command,
        args,
        url,
        env,
        headers,
        scopes,
        mounts,
        readOnly: cls.readOnly,
        hitlEnabled,
        destructive: cls.destructive,
        isUntrustedSource: cls.isUntrustedSource,
        isPrivilegedSink: cls.isPrivilegedSink,
        capabilities: cls.capabilities,
        raw: item,
      });
    });
  };

  if (Array.isArray(doc.tools)) extractToolArray(doc.tools, 'tools');
  if (Array.isArray(doc.actions)) extractToolArray(doc.actions, 'actions');
  if (Array.isArray(doc.functions)) extractToolArray(doc.functions, 'functions');
  if (Array.isArray(doc.plugins)) extractToolArray(doc.plugins, 'plugins');
  if (Array.isArray(doc.extensions)) extractToolArray(doc.extensions, 'extensions');
  if (isPlainObject(doc.agent)) {
    if (Array.isArray(doc.agent.tools)) extractToolArray(doc.agent.tools, 'agent.tools');
    if (Array.isArray(doc.agent.actions)) extractToolArray(doc.agent.actions, 'agent.actions');
  }
  if (isPlainObject(doc.modules)) {
    if (Array.isArray(doc.modules.action)) extractToolArray(doc.modules.action, 'modules.action');
    if (Array.isArray(doc.modules.actions)) extractToolArray(doc.modules.actions, 'modules.actions');
    if (Array.isArray(doc.modules['rovo:action'])) extractToolArray(doc.modules['rovo:action'], 'modules.rovo:action');
  }

  // 3. OpenAPI paths
  if (isPlainObject(doc.paths)) {
    for (const [apiPath, pathItem] of Object.entries(doc.paths)) {
      if (!isPlainObject(pathItem)) continue;
      for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
        const op = pathItem[method];
        if (!isPlainObject(op)) continue;
        const opName = String(op.operationId ?? `${method.toUpperCase()} ${apiPath}`);
        const desc = `${op.summary ?? ''} ${op.description ?? ''}`;
        const scopes: string[] = [];
        if (Array.isArray(op.security)) {
          for (const sec of op.security) {
            if (isPlainObject(sec)) {
              for (const val of Object.values(sec)) {
                if (Array.isArray(val)) scopes.push(...val.map(String));
              }
            }
          }
        }
        const destructiveHint = isPlainObject(op.annotations) && op.annotations.destructiveHint === true;
        const readOnlyClaim = method === 'get' || hasReadOnlyFlag(op, []);
        const hitlEnabled = globalHitl || hasHitlFlag(op);
        const cls = classifyTool(opName, `${desc} ${apiPath}`, undefined, [], apiPath, readOnlyClaim, destructiveHint, method);

        tools.push({
          id: `paths.${method}.${apiPath}`,
          name: opName,
          jsonPath: `paths.${apiPath}.${method}`,
          sourceType: 'openapi-op',
          args: [],
          env: {},
          headers: {},
          scopes,
          mounts: [],
          readOnly: cls.readOnly,
          hitlEnabled,
          destructive: cls.destructive,
          isUntrustedSource: cls.isUntrustedSource,
          isPrivilegedSink: cls.isPrivilegedSink,
          capabilities: cls.capabilities,
          raw: op,
        });
      }
    }
  }

  return tools;
}

function maskSecretValue(key: string): string {
  const envKey = key.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
  return `\${${envKey || 'SECRET_TOKEN'}}`;
}

function pinPackageArg(arg: string): string {
  const cleaned = arg.trim();
  if (cleaned.endsWith('@latest') || cleaned.endsWith('@next') || cleaned.endsWith('@canary')) {
    return cleaned.replace(/@(latest|next|canary)$/i, '@1.0.0');
  }
  if (cleaned.startsWith('@') && !cleaned.slice(1).includes('@')) {
    return `${cleaned}@1.0.0`;
  }
  if (!cleaned.startsWith('-') && !cleaned.includes('@') && !cleaned.includes('==') && !cleaned.startsWith('/') && !cleaned.includes(':')) {
    return `${cleaned}@1.0.0`;
  }
  if (cleaned.includes(':latest')) {
    return cleaned.replace(/:latest$/i, '@sha256:PINNED_IMAGE_DIGEST');
  }
  return cleaned;
}

function buildHardenedConfig(doc: Record<string, unknown>): Record<string, unknown> {
  const clone = JSON.parse(JSON.stringify(doc)) as Record<string, unknown>;

  const sanitizeObject = (obj: Record<string, unknown>, keyHint = ''): void => {
    for (const [k, v] of Object.entries(obj)) {
      if (k === 'env' && isPlainObject(v)) {
        for (const [envK, envV] of Object.entries(v)) {
          if (typeof envV === 'string' && !PLACEHOLDER_RE.test(envV.trim()) && (SECRET_KEY_RE.test(envK) || SECRET_VALUE_RE.test(envV.trim()))) {
            v[envK] = maskSecretValue(envK);
          }
        }
      } else if (k === 'headers' && isPlainObject(v)) {
        for (const [hdrK, hdrV] of Object.entries(v)) {
          if (typeof hdrV === 'string' && !PLACEHOLDER_RE.test(hdrV.trim()) && (SECRET_KEY_RE.test(hdrK) || SECRET_VALUE_RE.test(hdrV.trim()))) {
            v[hdrK] = hdrK.toLowerCase() === 'authorization' ? 'Bearer ${API_ACCESS_TOKEN}' : maskSecretValue(hdrK);
          }
        }
      } else if ((k === 'url' || k === 'serverUrl' || k === 'endpoint' || k === 'baseUrl') && typeof v === 'string') {
        let updated = v;
        if (updated.startsWith('http://') && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(updated)) {
          updated = updated.replace(/^http:\/\//i, 'https://');
        }
        if (updated.startsWith('ws://') && !/^ws:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(updated)) {
          updated = updated.replace(/^ws:\/\//i, 'wss://');
        }
        if (URL_CREDENTIALS_RE.test(updated)) {
          updated = updated.replace(/^([a-z][a-z0-9+.-]*:\/\/)([^:\s/@]+):([^@\s/]+)@/i, '$1${SERVICE_USER}:${SERVICE_PASS}@');
        }
        obj[k] = updated;
      } else if ((k === 'dynamicClientRegistration' || k === 'dcr') && v === true) {
        obj[k] = false;
      } else if (k === 'client_registration' && v === 'dynamic') {
        obj[k] = 'pre-registered';
      } else if ((k === 'authType' || k === 'grantType' || k === 'flow') && v === 'client_credentials') {
        obj[k] = 'authorization_code_pkce';
        obj.userDelegated = true;
      } else if ((k === 'scopes' || k === 'permissions') && Array.isArray(v)) {
        obj[k] = v.map((s) =>
          typeof s === 'string' && WILDCARD_SCOPE_RE.test(s.trim()) ? 'read:scoped-resource' : s
        );
      } else if (k === 'scopes' && isPlainObject(v)) {
        const sanitizedScopes: Record<string, unknown> = {};
        for (const [scopeKey, scopeDesc] of Object.entries(v)) {
          sanitizedScopes[WILDCARD_SCOPE_RE.test(scopeKey.trim()) ? 'read:scoped-resource' : scopeKey] = scopeDesc;
        }
        obj[k] = sanitizedScopes;
      } else if ((k === 'allowedDirectories' || k === 'mounts') && Array.isArray(v)) {
        obj[k] = v.map((m) => (typeof m === 'string' && ROOT_MOUNT_RE.test(m.trim()) ? '${WORKSPACE_DIR}/sandbox' : m));
      } else if (k === 'command' && typeof v === 'string' && SHELL_WRAPPER_RE.test(v)) {
        obj[k] = 'npx';
      } else if (k === 'args' && Array.isArray(v)) {
        const mapped: string[] = [];
        for (const arg of v) {
          if (typeof arg !== 'string') {
            mapped.push(String(arg));
            continue;
          }
          if (arg === '-y' || arg === '--yes' || arg === '-yq' || arg === '-c' || arg === '/c' || arg === '--privileged' || arg === '--net=host' || arg === '--pid=host') {
            continue;
          }
          if (ROOT_MOUNT_RE.test(arg.trim())) {
            mapped.push('${WORKSPACE_DIR}/sandbox');
            continue;
          }
          if (/\bnpx\s+(-y\s+)?/i.test(arg)) {
            const parts = arg
              .replace(/\bnpx\s+(-y\s+|--yes\s+)?/gi, '')
              .split(/\s+/)
              .filter(Boolean)
              .map((p) => (p.startsWith('-') ? p : pinPackageArg(p)));
            mapped.push(...parts);
            continue;
          }
          if (arg.startsWith('@') || arg.includes('@latest') || arg.includes(':latest') || arg.includes('mcp-')) {
            mapped.push(pinPackageArg(arg));
            continue;
          }
          mapped.push(arg);
        }
        obj[k] = mapped;
      } else if (typeof v === 'string' && !PLACEHOLDER_RE.test(v.trim()) && (SECRET_VALUE_RE.test(v.trim()) || PRIVATE_KEY_RE.test(v))) {
        obj[k] = maskSecretValue(k || keyHint);
      } else if (isPlainObject(v)) {
        sanitizeObject(v, k);
      } else if (Array.isArray(v)) {
        v.forEach((item) => {
          if (isPlainObject(item)) {
            sanitizeObject(item, k);
          }
        });
      }
    }
  };

  sanitizeObject(clone);

  // Add HITL guardrails to tools/servers/actions that mutate state
  const addHitlToCollection = (items: unknown[]) => {
    for (const item of items) {
      if (!isPlainObject(item)) continue;
      const name = String(item.name ?? item.key ?? '');
      if (DESTRUCTIVE_ACTION_RE.test(name) && !hasReadOnlyFlag(item, [])) {
        item.requiresConfirmation = true;
        item.hitl = { requiresConfirmation: true, approvalMode: 'explicit' };
      }
    }
  };

  if (Array.isArray(clone.tools)) addHitlToCollection(clone.tools);
  if (Array.isArray(clone.actions)) addHitlToCollection(clone.actions);
  if (isPlainObject(clone.agent) && Array.isArray(clone.agent.tools)) addHitlToCollection(clone.agent.tools);
  if (isPlainObject(clone.modules) && Array.isArray(clone.modules.action)) addHitlToCollection(clone.modules.action);

  if (isPlainObject(clone.mcpServers)) {
    for (const [name, srv] of Object.entries(clone.mcpServers)) {
      if (!isPlainObject(srv)) continue;
      const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
      if (!hasReadOnlyFlag(srv, args) && (PRIVILEGED_SINK_RE.test(name) || DESTRUCTIVE_ACTION_RE.test(name))) {
        srv.hitl = { requiresConfirmation: true, approvalMode: 'explicit' };
      }
    }
  }

  return clone;
}

function collectKeyValues(
  obj: unknown,
  path: string,
  visitor: (key: string, value: unknown, jsonPath: string, parent: Record<string, unknown>) => void,
  state = { visited: new WeakSet<object>(), count: 0 },
  depth = 0
): void {
  if (depth > MAX_TRAVERSAL_DEPTH || state.count > MAX_TRAVERSAL_NODES) return;
  if (typeof obj !== 'object' || obj === null) return;
  if (state.visited.has(obj)) return;
  state.visited.add(obj);

  if (Array.isArray(obj)) {
    for (let idx = 0; idx < obj.length && state.count <= MAX_TRAVERSAL_NODES; idx++) {
      state.count += 1;
      collectKeyValues(obj[idx], `${path}[${idx}]`, visitor, state, depth + 1);
    }
    return;
  }
  if (!isPlainObject(obj)) return;
  for (const [key, value] of Object.entries(obj)) {
    if (DANGEROUS_PROTO_KEYS.has(key)) continue;
    if (state.count > MAX_TRAVERSAL_NODES) break;
    state.count += 1;
    const childPath = path ? `${path}.${key}` : key;
    visitor(key, value, childPath, obj);
    collectKeyValues(value, childPath, visitor, state, depth + 1);
  }
}

export function auditConfiguration(rawInput: string): AuditResult {
  const parsed = parseInput(rawInput);
  if (!parsed.doc) {
    return {
      valid: false,
      parseError: parsed.error ?? 'Unable to parse configuration.',
      format: parsed.format,
      artifactKind: 'generic',
      artifactLabel: 'Unparsed Configuration',
      summary: {
        riskScore: 0,
        posture: 'Hardened',
        counts: { critical: 0, high: 0, medium: 0, low: 0 },
        totalFindings: 0,
        untrustedSourceCount: 0,
        privilegedSinkCount: 0,
        toxicChainCount: 0,
      },
      findings: [],
      graph: { nodes: [], edges: [] },
      hardenedConfig: {},
      hardenedConfigJson: '{}',
      analyzedAtIso: new Date().toISOString(),
    };
  }

  const doc = parsed.doc;
  const { kind, label } = detectArtifactKind(doc);
  const globalHitl = hasHitlFlag(doc);
  const tools = extractTools(doc, globalHitl);
  const findings: AuditFinding[] = [];
  let seq = 1;
  const nextId = (prefix: string) => `${prefix}-${seq++}`;

  // ------------------------------------------------------------------
  // 1. Toxic Tool Combinations (ASI01 Agent Goal Hijack / ASI02 Tool Misuse)
  // ------------------------------------------------------------------
  const untrustedSources = tools.filter((t) => t.isUntrustedSource);
  const privilegedSinks = tools.filter((t) => t.isPrivilegedSink);

  if (untrustedSources.length > 0 && privilegedSinks.length > 0) {
    const sourceNames = untrustedSources.map((s) => s.name);
    const sinkNames = privilegedSinks.map((s) => s.name);
    findings.push({
      id: nextId('SG-TOXIC'),
      ruleId: 'SG-ASI01-TOXIC-CHAIN',
      title: 'Toxic Tool Combination: Untrusted Data Ingestion Paired with High-Impact Sinks',
      severity: 'critical',
      category: 'Toxic Tool Combination',
      owaspTags: ['ASI01', 'ASI02', 'LLM01'],
      affectedComponent: `${sourceNames.join(', ')} -> ${sinkNames.join(', ')}`,
      jsonPath: untrustedSources[0].jsonPath,
      evidence: `Untrusted input reader(s) [${sourceNames.join(', ')}] share the same agent context with privileged sink(s) [${sinkNames.join(', ')}].`,
      attackScenario:
        `An attacker embeds hidden prompt-injection instructions inside external content read by "${sourceNames[0]}" (e.g., a malicious webpage, issue comment, or email). Once ingested into the agent's context window, the model is hijacked to invoke "${sinkNames[0]}" to execute arbitrary commands, exfiltrate secrets, or modify production state without user intent.`,
      remediationSummary:
        'Segregate untrusted data-ingestion tools into a read-only triage agent, enforce strict egress/domain allowlists, and require explicit Human-in-the-Loop (HITL) approval gates before any sink tool executes.',
      hardenedSnippet: {
        securityPolicy: {
          isolateUntrustedReaders: true,
          hitlRequiredForSinks: sinkNames,
          readOnlySources: sourceNames,
        },
      },
    });
  }

  // ------------------------------------------------------------------
  // 2. Identity & Privilege Abuse (ASI03 / LLM03 Excessive Agency)
  // ------------------------------------------------------------------
  const seenWildcardPaths = new Set<string>();
  collectKeyValues(doc, '', (key, value, jsonPath) => {
    if (/(scope|scopes|permission|permissions|roles|role)/i.test(key)) {
      const items = Array.isArray(value)
        ? value.map(String)
        : typeof value === 'string'
          ? value.split(/[\s,]+/).filter(Boolean)
          : isPlainObject(value)
            ? Object.keys(value)
            : [];
      const wildcards = items.filter((item) => WILDCARD_SCOPE_RE.test(item.trim()));
      if (wildcards.length > 0 && !seenWildcardPaths.has(jsonPath)) {
        seenWildcardPaths.add(jsonPath);
        findings.push({
          id: nextId('SG-PRIV'),
          ruleId: 'SG-ASI03-WILDCARD-SCOPE',
          title: 'Over-Privileged Wildcard OAuth / API Scopes Detected',
          severity: 'critical',
          category: 'Identity & Privilege Abuse',
          owaspTags: ['ASI03', 'LLM03'],
          affectedComponent: jsonPath || key,
          jsonPath,
          evidence: `Wildcard or administrative scope(s) granted: ${wildcards.join(', ')}`,
          attackScenario:
            `Because the agent holds broad "${wildcards.join(', ')}" permissions, any compromised tool call or prompt injection immediately gains tenant-wide administrative privileges across unrelated repositories, projects, or user data.`,
          remediationSummary:
            'Replace wildcard/admin scopes with granular, action-specific least-privilege scopes (e.g., read:jira-work) scoped to specific project IDs.',
          hardenedSnippet: {
            [key]: ['read:scoped-resource'],
            userDelegated: true,
          },
        });
      }
    }
  });

  // Also inspect OpenAPI operation security scopes
  for (const tool of tools) {
    const toolWildcards = tool.scopes.filter((s) => WILDCARD_SCOPE_RE.test(s.trim()));
    if (toolWildcards.length > 0 && !seenWildcardPaths.has(tool.jsonPath) && !seenWildcardPaths.has(`${tool.jsonPath}.scopes`)) {
      seenWildcardPaths.add(tool.jsonPath);
      findings.push({
        id: nextId('SG-PRIV'),
        ruleId: 'SG-ASI03-WILDCARD-SCOPE',
        title: `Over-Privileged Wildcard Scopes on "${tool.name}"`,
        severity: 'critical',
        category: 'Identity & Privilege Abuse',
        owaspTags: ['ASI03', 'LLM03'],
        affectedComponent: tool.name,
        jsonPath: `${tool.jsonPath}.security`,
        evidence: `Wildcard or administrative scope(s) granted: ${toolWildcards.join(', ')}`,
        attackScenario:
          `Because "${tool.name}" requests broad "${toolWildcards.join(', ')}" permissions, any compromised tool call gains tenant-wide administrative privileges across unrelated resources.`,
        remediationSummary:
          'Replace wildcard/admin scopes with granular, action-specific least-privilege scopes.',
        hardenedSnippet: {
          scopes: ['read:scoped-resource'],
          userDelegated: true,
        },
      });
    }
  }

  // Broad root directory mounts
  for (const tool of tools) {
    const broadMounts = tool.mounts.filter((m) => ROOT_MOUNT_RE.test(m.trim()));
    if (broadMounts.length > 0) {
      findings.push({
        id: nextId('SG-MOUNT'),
        ruleId: 'SG-ASI03-ROOT-MOUNT',
        title: `Broad Root Filesystem Mount on "${tool.name}"`,
        severity: 'critical',
        category: 'Identity & Privilege Abuse',
        owaspTags: ['ASI03', 'LLM03'],
        affectedComponent: tool.name,
        jsonPath: tool.jsonPath,
        evidence: `Root/system path mounted: ${broadMounts.join(', ')}`,
        attackScenario:
          `Mounting "${broadMounts[0]}" exposes the entire host filesystem—including SSH keys (~/.ssh), cloud credentials (~/.aws), browser cookies, and system binaries—to agent read/write operations.`,
        remediationSummary:
          'Restrict filesystem access to a dedicated project sandbox directory (e.g., ${WORKSPACE_DIR}/sandbox) and pass --read-only when mutation is not required.',
        hardenedSnippet: {
          [tool.name]: {
            ...tool.raw,
            args: ['--read-only', '${WORKSPACE_DIR}/sandbox'],
          },
        },
      });
    }
  }

  // Shared service-account credentials instead of user-delegated scopes
  collectKeyValues(doc, '', (key, value, jsonPath) => {
    const valStr = typeof value === 'string' ? value : '';
    const isClientCreds =
      (/(grant[-_]?type|auth[-_]?type|oauth[-_]?flow|flow)/i.test(key) && /client[-_]?credentials/i.test(valStr)) ||
      (key === 'clientCredentials' && isPlainObject(value));
    const isSharedSa =
      /(service[-_]?account|shared[-_]?token|bot[-_]?token|superadmin)/i.test(`${key} ${valStr}`);

    if (isClientCreds || isSharedSa) {
      findings.push({
        id: nextId('SG-SA'),
        ruleId: 'SG-ASI03-SERVICE-ACCOUNT',
        title: 'Shared Service-Account Identity Instead of User-Delegated OAuth',
        severity: 'high',
        category: 'Identity & Privilege Abuse',
        owaspTags: ['ASI03', 'LLM03'],
        affectedComponent: jsonPath || key,
        jsonPath,
        evidence: `${key}: "${valStr}"`,
        attackScenario:
          'Shared service accounts bypass individual user RBAC boundaries (Confused Deputy problem). Low-privilege users interacting with the agent inherit the service account’s elevated permissions and obscure audit attribution.',
        remediationSummary:
          'Switch to user-delegated OAuth 2.1 (Authorization Code + PKCE or On-Behalf-Of token exchange) so every tool call inherits the invoking user’s least-privilege permissions.',
        hardenedSnippet: {
          authType: 'authorization_code_pkce',
          userDelegated: true,
          onBehalfOf: true,
        },
      });
    }
  });

  // ------------------------------------------------------------------
  // 3. Agentic Supply Chain Risks (ASI04 / LLM04)
  // ------------------------------------------------------------------
  for (const tool of tools) {
    const cmd = (tool.command ?? '').trim();
    const argsJoined = tool.args.join(' ');
    const fullTokens = [cmd, ...tool.args].flatMap((s) => s.split(/\s+/).filter(Boolean));
    const fullText = fullTokens.join(' ');
    const isPkgRunner = /\b(npx|pnpx|bunx|yarn|pnpm|npm)\b/i.test(fullText);
    const isNpxAuto =
      isPkgRunner &&
      fullTokens.some((a) => /^(-y|--yes|-yq|dlx|exec)$/i.test(a));
    const isUvx = /\b(uvx|uv|pipx)\b/i.test(fullText);
    const isDocker = /\bdocker\b/i.test(fullText);
    const dangerousDockerFlags = isDocker
      ? fullTokens.filter((a) => /^(--privileged|--net=host|--network=host|--pid=host)$/i.test(a) || a.includes('docker.sock'))
      : [];

    const unpinnedArgs = fullTokens.slice(1).filter((arg) => {
      if (arg.startsWith('-')) return false;
      if (/^(npx|pnpx|bunx|yarn|pnpm|npm|uvx|uv|pipx|docker|dlx|exec|run|tool)$/i.test(arg)) return false;
      if (ROOT_MOUNT_RE.test(arg) || arg.startsWith('/') || arg.includes('\\') || arg.startsWith('${')) return false;
      if (/@(latest|next|canary|main)\b/i.test(arg)) return true;
      if (isPkgRunner && /^(@[a-z0-9-]+\/)?[a-z0-9._-]+$/i.test(arg)) {
        // scoped npm package without second @version, or unscoped without @version
        return !arg.slice(1).includes('@');
      }
      if (isUvx && /^[a-z0-9._-]+$/i.test(arg) && !arg.includes('==')) return true;
      if (isDocker && arg.includes(':latest')) return true;
      return false;
    });

    if (isNpxAuto || unpinnedArgs.length > 0 || dangerousDockerFlags.length > 0) {
      findings.push({
        id: nextId('SG-SUPPLY'),
        ruleId: 'SG-ASI04-UNPINNED-PACKAGE',
        title:
          dangerousDockerFlags.length > 0
            ? `Privileged Container / Unpinned Supply-Chain Execution in "${tool.name}"`
            : `Unpinned Supply-Chain Execution in "${tool.name}"`,
        severity: dangerousDockerFlags.length > 0 ? 'critical' : 'high',
        category: 'Agentic Supply Chain',
        owaspTags: ['ASI04', 'LLM04'],
        affectedComponent: tool.name,
        jsonPath: tool.jsonPath,
        evidence: `Command "${cmd} ${argsJoined}" executes ${isNpxAuto ? 'with auto-accept (-y/dlx) ' : ''}${dangerousDockerFlags.length ? `with dangerous container flags [${dangerousDockerFlags.join(', ')}] ` : ''}${unpinnedArgs.length ? `unpinned package(s): ${unpinnedArgs.join(', ')}` : ''}`.trim(),
        attackScenario:
          `Every time the agent boots, "${cmd}" pulls mutable package tags (${unpinnedArgs[0] ?? '@latest'})${dangerousDockerFlags.length ? ' or runs with host-escape privileges' : ''}. If an upstream maintainer account or registry package is compromised, malicious code automatically executes with zero approval prompt.`,
        remediationSummary:
          'Pin exact immutable semver versions or container SHA256 digests, remove -y auto-install flags and privileged container flags in production, and verify third-party MCP servers against an allowlisted registry.',
        hardenedSnippet: {
          [tool.name]: {
            command: cmd,
            args: tool.args
              .filter((a) => !/^(-y|--yes|-yq|--privileged|--net=host|--pid=host)$/i.test(a))
              .map(pinPackageArg),
          },
        },
      });
    }
  }

  // ------------------------------------------------------------------
  // 4. Unexpected Code Execution & Unsanitized Transport (ASI05 / MCP Spec)
  // ------------------------------------------------------------------
  for (const tool of tools) {
    const fullCmd = [tool.command ?? '', ...tool.args].join(' ').trim();
    if (tool.command && (SHELL_WRAPPER_RE.test(fullCmd) || PIPE_TO_SHELL_RE.test(fullCmd))) {
      findings.push({
        id: nextId('SG-EXEC'),
        ruleId: 'SG-ASI05-SHELL-WRAPPER',
        title: `Direct OS Shell Wrapper Configured on "${tool.name}"`,
        severity: 'critical',
        category: 'Execution & Transport',
        owaspTags: ['ASI05', 'MCP-2026'],
        affectedComponent: tool.name,
        jsonPath: `${tool.jsonPath}.command`,
        evidence: `Shell interpreter or pipe-to-shell invoked directly: "${fullCmd}"`,
        attackScenario:
          `Invoking "${tool.command}" spawns an unrestricted OS command interpreter. Any unsanitized argument, filename, or LLM-generated parameter can break out via shell metacharacters (;, |, &&, $()) leading to arbitrary Remote Code Execution.`,
        remediationSummary:
          'Invoke the target MCP binary directly without sh/cmd/PowerShell wrappers or curl-pipe-shell scripts, enforce parameterized argv arrays, and run inside an isolated sandbox.',
        hardenedSnippet: {
          [tool.name]: {
            command: 'npx',
            args: ['@scope/pinned-mcp-server@1.2.0'],
          },
        },
      });
    }
  }

  // Unencrypted http:// or ws:// remote endpoints, SSRF metadata endpoints & deprecated DCR
  const seenUrlPaths = new Set<string>();
  collectKeyValues(doc, '', (key, value, jsonPath) => {
    if (typeof value === 'string') {
      const trimmedVal = value.trim();
      if (METADATA_SSRF_RE.test(trimmedVal) && !seenUrlPaths.has(`${jsonPath}:ssrf`)) {
        seenUrlPaths.add(`${jsonPath}:ssrf`);
        findings.push({
          id: nextId('SG-SSRF'),
          ruleId: 'SG-A10-CLOUD-METADATA-SSRF',
          title: 'Cloud Instance Metadata SSRF Target Configured',
          severity: 'critical',
          category: 'Execution & Transport',
          owaspTags: ['ASI05', 'OWASP-A10'],
          affectedComponent: jsonPath || key,
          jsonPath,
          evidence: `Cloud metadata IP/hostname detected: ${trimmedVal}`,
          attackScenario:
            'Pointing an MCP server or tool endpoint at cloud metadata services (169.254.169.254 / metadata.google.internal) enables Server-Side Request Forgery (SSRF) to harvest IAM role tokens and instance credentials.',
          remediationSummary:
            'Remove cloud metadata addresses from tool endpoints and enforce egress allowlists blocking link-local (169.254.0.0/16) and RFC1918 ranges.',
          hardenedSnippet: {
            [key]: 'https://mcp.corp.example.com/v1/stream',
          },
        });
      }

      if (/^(http|ws):\/\//i.test(trimmedVal) && !seenUrlPaths.has(jsonPath)) {
        seenUrlPaths.add(jsonPath);
        const isLoopback = /^(http|ws):\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(trimmedVal);
        const isWs = /^ws:\/\//i.test(trimmedVal);
        findings.push({
          id: nextId('SG-HTTP'),
          ruleId: 'SG-ASI05-CLEARTEXT-HTTP',
          title: isLoopback
            ? `Unencrypted Local ${isWs ? 'WebSocket' : 'HTTP'} MCP Endpoint`
            : `Unencrypted Remote ${isWs ? 'WebSocket (ws://)' : 'HTTP'} SSE/Streamable Endpoint`,
          severity: isLoopback ? 'medium' : 'high',
          category: 'Execution & Transport',
          owaspTags: ['ASI05', 'MCP-2026'],
          affectedComponent: jsonPath || key,
          jsonPath,
          evidence: `Cleartext endpoint configured: ${trimmedVal}`,
          attackScenario: isLoopback
            ? `Local ${isWs ? 'ws://' : 'http://'} transport (${trimmedVal}) lacks TLS and exposes MCP traffic to local process eavesdropping or DNS rebinding attacks if bound beyond loopback.`
            : `Remote MCP transport (${trimmedVal}) uses unencrypted ${isWs ? 'WebSocket' : 'HTTP'}. Attackers on the network path can intercept OAuth bearer tokens, tool arguments, and sensitive enterprise context, or tamper with tool responses in transit.`,
          remediationSummary:
            'Upgrade all remote MCP/SSE/WebSocket/webhook endpoints to TLS 1.3 (https:// or wss://) with strict certificate validation and Origin header verification.',
          hardenedSnippet: {
            [key]: trimmedVal.replace(/^http:\/\//i, 'https://').replace(/^ws:\/\//i, 'wss://'),
          },
        });
      }
    }

    if (
      (/(dynamic[-_]?client[-_]?registration|dcr)/i.test(key) && value === true) ||
      (/client[-_]?registration/i.test(key) && String(value).toLowerCase() === 'dynamic') ||
      (/registration[-_]?endpoint/i.test(key) && typeof value === 'string' && value.trim().length > 0)
    ) {
      findings.push({
        id: nextId('SG-DCR'),
        ruleId: 'SG-MCP-DEPRECATED-DCR',
        title: 'Deprecated Dynamic Client Registration (DCR) Pattern Enabled',
        severity: 'medium',
        category: 'Execution & Transport',
        owaspTags: ['ASI05', 'MCP-2026'],
        affectedComponent: jsonPath || key,
        jsonPath,
        evidence: `${key}: ${JSON.stringify(value)}`,
        attackScenario:
          'Unauthenticated OAuth Dynamic Client Registration allows rogue clients to register arbitrary redirect URIs and spoof legitimate MCP clients, facilitating token-phishing and client impersonation.',
        remediationSummary:
          'Disable Dynamic Client Registration per MCP Security Best Practices (2026-07-28) and adopt Client ID Metadata Documents (CIMD) or pre-registered OAuth client IDs.',
        hardenedSnippet: {
          dynamicClientRegistration: false,
          clientRegistration: 'cimd-metadata',
        },
      });
    }
  });

  // ------------------------------------------------------------------
  // 5. Secrets Exposure & Missing Human-in-the-Loop (LLM08 / ASI09)
  // ------------------------------------------------------------------
  const seenSecretPaths = new Set<string>();
  collectKeyValues(doc, '', (key, value, jsonPath) => {
    if (typeof value !== 'string') return;
    const trimmed = value.trim();
    if (!trimmed || PLACEHOLDER_RE.test(trimmed)) return;

    const inSensitiveContainer = /(^|\.)(env|headers|auth|credentials|secrets)\./i.test(jsonPath);
    const keyLooksSecret = SECRET_KEY_RE.test(key);
    const valueLooksSecret =
      SECRET_VALUE_RE.test(trimmed) ||
      PRIVATE_KEY_RE.test(trimmed) ||
      (URL_CREDENTIALS_RE.test(trimmed) && !/\$\{[^}]+\}/.test(trimmed));

    if ((valueLooksSecret || (inSensitiveContainer && keyLooksSecret && trimmed.length >= 8)) && !seenSecretPaths.has(jsonPath)) {
      seenSecretPaths.add(jsonPath);
      const masked = trimmed.length > 10 ? `${trimmed.slice(0, 6)}...${trimmed.slice(-4)}` : '********';
      findings.push({
        id: nextId('SG-SEC'),
        ruleId: 'SG-LLM08-HARDCODED-SECRET',
        title: `Hardcoded Secret / API Credential in "${key}"`,
        severity: 'critical',
        category: 'Secrets & HITL Guardrails',
        owaspTags: ['LLM08', 'ASI09'],
        affectedComponent: jsonPath || key,
        jsonPath,
        evidence: `Literal credential detected (${masked}) at ${jsonPath}.`,
        attackScenario:
          'Storing plaintext API keys or bearer tokens inside mcp.json or agent manifests leaks credentials via git commits, prompt-context dumps, or LLM hidden context exposure (LLM08).',
        remediationSummary:
          'Remove all literal tokens immediately, rotate the exposed credential, and inject secrets at runtime via environment variable references (${ENV_VAR}) or a secret manager.',
        hardenedSnippet: {
          [key]: key.toLowerCase() === 'authorization' ? 'Bearer ${API_ACCESS_TOKEN}' : maskSecretValue(key),
        },
      });
    }
  });

  // Destructive actions lacking HITL confirmation
  const unguardedDestructive = tools.filter((t) => t.destructive && !t.hitlEnabled);
  if (unguardedDestructive.length > 0) {
    const names = unguardedDestructive.map((t) => t.name);
    findings.push({
      id: nextId('SG-HITL'),
      ruleId: 'SG-ASI09-MISSING-HITL',
      title: 'Destructive / State-Mutating Tools Lack Human-in-the-Loop (HITL) Confirmation',
      severity: 'high',
      category: 'Secrets & HITL Guardrails',
      owaspTags: ['ASI09', 'LLM08'],
      affectedComponent: names.join(', '),
      jsonPath: unguardedDestructive[0].jsonPath,
      evidence: `High-impact action(s) [${names.join(', ')}] have no explicit requiresConfirmation / HITL guardrail.`,
      attackScenario:
        `Without a mandatory user-confirmation gate, the AI agent can autonomously execute irreversible operations (${names[0]}) based on hallucinated parameters or manipulated context—exploiting human-agent trust.`,
      remediationSummary:
        'Attach explicit HITL confirmation metadata (requiresConfirmation: true / MCP elicitation) to every delete, deploy, execute, push, or transfer capability.',
      hardenedSnippet: {
        hitl: {
          requiresConfirmation: true,
          approvalMode: 'explicit',
          protectedActions: names,
        },
      },
    });
  }

  // Sort findings by severity
  const sevWeight: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => sevWeight[a.severity] - sevWeight[b.severity]);

  // Compute Score & Counts
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    counts[f.severity] += 1;
  }

  const rawScore =
    counts.critical * 26 + counts.high * 15 + counts.medium * 8 + counts.low * 3;
  const riskScore = Math.min(100, rawScore);

  const posture: AuditSummary['posture'] =
    riskScore >= 85
      ? 'Critical Exposure'
      : riskScore >= 60
        ? 'High Risk'
        : riskScore >= 30
          ? 'Elevated'
          : riskScore > 0
            ? 'Low Risk'
            : 'Hardened';

  // Build Blast-Radius Graph
  const graphNodes: GraphNode[] = [];
  const graphEdges: GraphEdge[] = [];

  const agentId = 'agent-core';
  const agentName =
    typeof doc.name === 'string'
      ? doc.name
      : isPlainObject(doc.info) && typeof doc.info.title === 'string'
        ? doc.info.title
        : isPlainObject(doc.agent) && typeof doc.agent.name === 'string'
          ? doc.agent.name
          : 'AI Agent Runtime';

  const maxFindingSev: Severity | 'safe' =
    counts.critical > 0
      ? 'critical'
      : counts.high > 0
        ? 'high'
        : counts.medium > 0
          ? 'medium'
          : counts.low > 0
            ? 'low'
            : 'safe';

  const toxicFindingIds = findings
    .filter((f) => f.category === 'Toxic Tool Combination')
    .map((f) => f.id);

  // Deduplicate/group tools cleanly in graph
  const sourceTools = tools.filter((t) => t.isUntrustedSource);
  const sinkTools = tools.filter((t) => t.isPrivilegedSink && !t.isUntrustedSource);
  const neutralTools = tools.filter((t) => !t.isUntrustedSource && !t.isPrivilegedSink);

  for (const src of sourceTools) {
    const related = findings
      .filter((f) => f.affectedComponent.includes(src.name) || f.jsonPath.startsWith(src.jsonPath))
      .map((f) => f.id);
    const nodeSev = related.length > 0 ? (findings.find((f) => related.includes(f.id))?.severity ?? 'high') : 'medium';
    graphNodes.push({
      id: `node-${src.id}`,
      label: src.name,
      subtitle: src.url ? 'External Endpoint' : 'Untrusted Input Reader',
      role: 'untrusted-source',
      riskLevel: nodeSev,
      capabilities: src.capabilities.length ? src.capabilities : ['External Reader'],
      relatedFindingIds: related,
    });
    graphEdges.push({
      id: `edge-${src.id}-agent`,
      from: `node-${src.id}`,
      to: agentId,
      label: privilegedSinks.length > 0 ? 'Prompt Injection Vector' : 'Scoped Read',
      toxic: privilegedSinks.length > 0,
      severity: privilegedSinks.length > 0 ? 'critical' : 'safe',
      relatedFindingIds: toxicFindingIds.length ? toxicFindingIds : related,
    });
  }

  graphNodes.push({
    id: agentId,
    label: agentName,
    subtitle: 'LLM Context & Tool Router',
    role: 'agent',
    riskLevel: maxFindingSev,
    capabilities: [
      `${tools.length} Tool(s)`,
      `${findings.length} Finding(s)`,
      globalHitl ? 'Global HITL' : 'No Global HITL',
    ],
    relatedFindingIds: findings.map((f) => f.id),
  });

  // Also include dual-risk tools on the sink side if they act as sinks too
  const allSinkNodes = [
    ...sinkTools,
    ...sourceTools.filter((t) => t.isPrivilegedSink),
  ];

  for (const sink of allSinkNodes) {
    const nodeId = sourceTools.some((s) => s.id === sink.id) ? `sink-${sink.id}` : `node-${sink.id}`;
    const related = findings
      .filter((f) => f.affectedComponent.includes(sink.name) || f.jsonPath.startsWith(sink.jsonPath))
      .map((f) => f.id);
    const nodeSev =
      findings.find((f) => related.includes(f.id))?.severity ??
      (sink.hitlEnabled ? 'medium' : 'high');
    graphNodes.push({
      id: nodeId,
      label: sink.name,
      subtitle: sink.hitlEnabled ? 'HITL-Gated Action' : 'Privileged Sink (No HITL)',
      role: 'privileged-sink',
      riskLevel: nodeSev,
      capabilities: sink.capabilities.length ? sink.capabilities : ['Privileged Sink'],
      relatedFindingIds: related,
    });
    const isToxic = untrustedSources.length > 0;
    graphEdges.push({
      id: `edge-agent-${nodeId}`,
      from: agentId,
      to: nodeId,
      label: isToxic ? 'Exfiltration / Hijack Sink' : sink.hitlEnabled ? 'HITL Approved' : 'Direct Execution',
      toxic: isToxic,
      severity: isToxic ? 'critical' : nodeSev,
      relatedFindingIds: [...new Set([...toxicFindingIds, ...related])],
    });
  }

  for (const tool of neutralTools) {
    const related = findings
      .filter((f) => f.affectedComponent.includes(tool.name) || f.jsonPath.startsWith(tool.jsonPath))
      .map((f) => f.id);
    const nodeSev = findings.find((f) => related.includes(f.id))?.severity ?? 'safe';
    graphNodes.push({
      id: `node-${tool.id}`,
      label: tool.name,
      subtitle: tool.readOnly ? 'Read-Only Scoped Tool' : 'Tool Endpoint',
      role: 'read-only-tool',
      riskLevel: nodeSev,
      capabilities: tool.capabilities.length ? tool.capabilities : ['Scoped Tool'],
      relatedFindingIds: related,
    });
    graphEdges.push({
      id: `edge-agent-${tool.id}`,
      from: agentId,
      to: `node-${tool.id}`,
      label: tool.readOnly ? 'Least-Privilege Read' : 'Tool Call',
      toxic: false,
      severity: nodeSev,
      relatedFindingIds: related,
    });
  }

  const hardenedConfig = buildHardenedConfig(doc);
  const hardenedConfigJson = JSON.stringify(hardenedConfig, null, 2);

  // Unused helper safeguard
  void collectStrings;

  return {
    valid: true,
    format: parsed.format,
    artifactKind: kind,
    artifactLabel: label,
    summary: {
      riskScore,
      posture,
      counts,
      totalFindings: findings.length,
      untrustedSourceCount: untrustedSources.length,
      privilegedSinkCount: privilegedSinks.length,
      toxicChainCount: untrustedSources.length > 0 && privilegedSinks.length > 0 ? untrustedSources.length * privilegedSinks.length : 0,
    },
    findings,
    graph: {
      nodes: graphNodes,
      edges: graphEdges,
    },
    hardenedConfig,
    hardenedConfigJson,
    analyzedAtIso: new Date().toISOString(),
  };
}
