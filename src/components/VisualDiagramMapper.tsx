import React, { useState } from 'react';
import { Image as ImageIcon, Plus, Sparkles, X } from 'lucide-react';

interface VisualDiagramMapperProps {
  imageUrl: string;
  fileName: string;
  autoExtracted: boolean;
  sourceLabel?: string;
  onDismissImage: () => void;
  onApplyMermaid: (mermaidCode: string) => void;
}

interface PaletteNode {
  id: string;
  label: string;
  zone: 'Public' | 'DMZ' | 'AgentPlane' | 'DataPlane' | 'Governance';
}

const COMPONENT_PALETTE: PaletteNode[] = [
  { id: 'User', label: 'External MCP Client / Agent (ibot)', zone: 'Public' },
  { id: 'Web', label: 'Untrusted Web / Email Source', zone: 'Public' },
  { id: 'Gateway', label: 'API Gateway + AWS WAF + RateLimit', zone: 'DMZ' },
  { id: 'ALB', label: 'App Load Balancer (TLS Ingress)', zone: 'DMZ' },
  { id: 'Guardrail', label: 'Prompt Guardrail + DLP Redaction', zone: 'AgentPlane' },
  { id: 'Agent', label: 'AI Orchestrator / EKS MCP App (:8080)', zone: 'AgentPlane' },
  { id: 'LLM', label: 'Foundation Model LLM', zone: 'AgentPlane' },
  { id: 'VectorDB', label: 'Vector DB / Amazon OpenSearch', zone: 'DataPlane' },
  { id: 'MCP', label: 'MCP Tool / Shell Server', zone: 'DataPlane' },
  { id: 'ProdDB', label: 'PostgreSQL / Audit DB', zone: 'DataPlane' },
  { id: 'SaaS', label: 'External SaaS (Salesforce)', zone: 'DataPlane' },
  { id: 'Cognito', label: 'Amazon Cognito / OIDC IdP', zone: 'Governance' },
  { id: 'Secrets', label: 'Secrets Manager / Vault', zone: 'Governance' },
  { id: 'Policy', label: 'OPA Policy + HITL Gate', zone: 'Governance' },
  { id: 'SIEM', label: 'SIEM / Audit Log', zone: 'Governance' },
];

const TRANSPORT_OPTIONS = [
  'http:// (unencrypted)',
  'https:// + OAuth 2.1',
  'mTLS',
  'SigV4-signed HTTPS',
  'x-ssl-cert (skip token checks)',
  'TLS ingress -> port 8080',
  'OAuth token cached',
  'client_credentials',
  'direct call',
];

export const VisualDiagramMapper: React.FC<VisualDiagramMapperProps> = ({
  imageUrl,
  fileName,
  autoExtracted,
  sourceLabel,
  onDismissImage,
  onApplyMermaid,
}) => {
  const [selectedIds, setSelectedIds] = useState<string[]>(['User', 'Agent', 'LLM', 'MCP', 'ProdDB']);
  const [flows, setFlows] = useState<Array<{ from: string; to: string; label: string }>>([
    { from: 'User', to: 'Agent', label: 'http:// (unencrypted)' },
    { from: 'Agent', to: 'LLM', label: 'direct call' },
    { from: 'Agent', to: 'MCP', label: 'direct call' },
    { from: 'Agent', to: 'ProdDB', label: 'client_credentials' },
  ]);
  const [fromNode, setFromNode] = useState<string>('User');
  const [toNode, setToNode] = useState<string>('Agent');
  const [transport, setTransport] = useState<string>('https:// + OAuth 2.1');

  const rebuildMermaid = (
    nextIds: string[],
    nextFlows: Array<{ from: string; to: string; label: string }>
  ) => {
    const active = COMPONENT_PALETTE.filter((c) => nextIds.includes(c.id));
    if (active.length === 0) return;

    const zones = ['Public', 'DMZ', 'AgentPlane', 'DataPlane', 'Governance'] as const;
    const zoneTitles: Record<(typeof zones)[number], string> = {
      Public: 'Public Internet',
      DMZ: 'DMZ Perimeter',
      AgentPlane: 'Agent & Model Plane',
      DataPlane: 'Data & Privileged Sinks',
      Governance: 'Policy & Observability',
    };

    const lines: string[] = ['flowchart LR'];
    for (const z of zones) {
      const items = active.filter((a) => a.zone === z);
      if (items.length === 0) continue;
      lines.push(`  subgraph ${z}["${zoneTitles[z]}"]`);
      for (const item of items) {
        lines.push(`    ${item.id}["${item.label}"]`);
      }
      lines.push('  end');
    }

    for (const fl of nextFlows) {
      if (nextIds.includes(fl.from) && nextIds.includes(fl.to)) {
        lines.push(`  ${fl.from} -->|${fl.label}| ${fl.to}`);
      }
    }

    onApplyMermaid(lines.join('\n'));
  };

  const toggleNode = (id: string) => {
    const nextIds = selectedIds.includes(id)
      ? selectedIds.filter((x) => x !== id)
      : [...selectedIds, id];
    const nextFlows = flows.filter((f) => nextIds.includes(f.from) && nextIds.includes(f.to));
    setSelectedIds(nextIds);
    setFlows(nextFlows);
    rebuildMermaid(nextIds, nextFlows);
  };

  const handleAddFlow = () => {
    if (!fromNode || !toNode || fromNode === toNode) return;
    const nextIds = Array.from(new Set([...selectedIds, fromNode, toNode]));
    const nextFlows = [...flows, { from: fromNode, to: toNode, label: transport }];
    setSelectedIds(nextIds);
    setFlows(nextFlows);
    rebuildMermaid(nextIds, nextFlows);
  };

  return (
    <div className="rounded-xl border border-slate-800/90 bg-slate-900/80 p-3.5 shadow-lg shadow-black/20">
      <div className="mb-2.5 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ImageIcon className="h-4 w-4 text-violet-400" />
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Uploaded Diagram Image
          </span>
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-violet-300">
            {fileName}
          </span>
        </div>
        <button
          type="button"
          onClick={onDismissImage}
          title="Close image preview"
          className="rounded-md border border-slate-700 bg-slate-800 p-1 text-slate-400 hover:text-slate-200"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Image Preview */}
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-950/90 p-2">
        <img
          src={imageUrl}
          alt={`Uploaded architecture diagram ${fileName}`}
          className="mx-auto max-h-56 w-auto rounded object-contain"
        />
      </div>

      {autoExtracted ? (
        <div className="mt-2.5 flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
          <Sparkles className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>
            Auto-extracted architecture components &amp; flows from <strong>{sourceLabel}</strong> into the MAESTRO + STRIDE analyzer below.
          </span>
        </div>
      ) : (
        <div className="mt-3 space-y-2.5 rounded-lg border border-violet-500/30 bg-slate-950/70 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-violet-300">
              1-Click Visual Diagram Mapper (Air-Gap Safe)
            </span>
            <button
              type="button"
              onClick={() => rebuildMermaid(selectedIds, flows)}
              className="rounded border border-violet-500/50 bg-violet-500/15 px-2.5 py-1 text-[11px] font-semibold text-violet-200 hover:bg-violet-500/25"
            >
              Sync Selected Components to Audit
            </button>
          </div>
          <p className="text-[11px] text-slate-400">
            Plain raster images have no embedded graph metadata. Click the components visible in your screenshot to generate a live MAESTRO + STRIDE threat model:
          </p>

          {/* Component Chips */}
          <div className="flex flex-wrap gap-1.5">
            {COMPONENT_PALETTE.map((comp) => {
              const active = selectedIds.includes(comp.id);
              return (
                <button
                  key={comp.id}
                  type="button"
                  onClick={() => toggleNode(comp.id)}
                  className={`rounded-md border px-2 py-1 text-[11px] font-medium transition-all ${
                    active
                      ? 'border-cyan-500/60 bg-cyan-500/15 text-cyan-200'
                      : 'border-slate-800 bg-slate-900 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  {active ? '✓ ' : '+ '}
                  {comp.label}
                </button>
              );
            })}
          </div>

          {/* Add Flow Row */}
          <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-800/80 pt-2">
            <select
              aria-label="Source component"
              value={fromNode}
              onChange={(e) => setFromNode(e.target.value)}
              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
            >
              {COMPONENT_PALETTE.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id}
                </option>
              ))}
            </select>
            <span className="text-xs text-slate-500">→</span>
            <select
              aria-label="Target component"
              value={toNode}
              onChange={(e) => setToNode(e.target.value)}
              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
            >
              {COMPONENT_PALETTE.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id}
                </option>
              ))}
            </select>
            <select
              aria-label="Flow transport or auth"
              value={transport}
              onChange={(e) => setTransport(e.target.value)}
              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
            >
              {TRANSPORT_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={handleAddFlow}
              className="inline-flex items-center gap-1 rounded border border-emerald-500/50 bg-emerald-500/15 px-2.5 py-1 text-[11px] font-semibold text-emerald-300 hover:bg-emerald-500/25"
            >
              <Plus className="h-3 w-3" />
              Add Flow
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
