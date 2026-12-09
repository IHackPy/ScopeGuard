import React, { useState } from 'react';
import { GitFork, Globe, Terminal, ShieldCheck, Cpu } from 'lucide-react';
import type { GraphEdge, GraphNode } from '../engine/scopeguardAuditor';

interface BlastRadiusGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string | null, relatedFindingIds: string[]) => void;
}

const RISK_STYLES: Record<
  GraphNode['riskLevel'],
  { border: string; bg: string; badge: string; glow: string; stroke: string }
> = {
  critical: {
    border: 'border-rose-500/70',
    bg: 'bg-rose-950/40',
    badge: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    glow: 'shadow-[0_0_20px_-4px_rgba(244,63,94,0.45)]',
    stroke: '#f43f5e',
  },
  high: {
    border: 'border-orange-500/70',
    bg: 'bg-orange-950/35',
    badge: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    glow: 'shadow-[0_0_16px_-4px_rgba(249,115,22,0.35)]',
    stroke: '#f97316',
  },
  medium: {
    border: 'border-amber-500/60',
    bg: 'bg-amber-950/30',
    badge: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    glow: '',
    stroke: '#f59e0b',
  },
  low: {
    border: 'border-sky-500/60',
    bg: 'bg-sky-950/30',
    badge: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
    glow: '',
    stroke: '#38bdf8',
  },
  safe: {
    border: 'border-emerald-500/50',
    bg: 'bg-emerald-950/25',
    badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    glow: '',
    stroke: '#10b981',
  },
};

export const BlastRadiusGraph: React.FC<BlastRadiusGraphProps> = ({
  nodes,
  edges,
  selectedNodeId,
  onSelectNode,
}) => {
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const sourceNodes = nodes.filter((n) => n.role === 'untrusted-source');
  const agentNode = nodes.find((n) => n.role === 'agent');
  const sinkNodes = nodes.filter((n) => n.role === 'privileged-sink' || n.role === 'read-only-tool');

  if (nodes.length === 0) {
    return (
      <div className="flex h-56 items-center justify-center rounded-xl border border-slate-800 bg-slate-900/50 text-xs text-slate-500">
        No MCP servers, agent tools, or OpenAPI endpoints discovered in input.
      </div>
    );
  }

  // Compute deterministic SVG coordinates
  const width = 760;
  const maxColCount = Math.max(sourceNodes.length || 1, sinkNodes.length || 1, 1);
  const rowStep = 76;
  const height = Math.max(230, maxColCount * rowStep + 48);

  const positions = new Map<string, { x: number; y: number }>();

  const placeColumn = (colNodes: GraphNode[], x: number) => {
    const count = colNodes.length;
    if (count === 0) return;
    const totalH = (count - 1) * rowStep;
    const startY = height / 2 - totalH / 2;
    colNodes.forEach((n, idx) => {
      positions.set(n.id, { x, y: startY + idx * rowStep });
    });
  };

  placeColumn(sourceNodes, 122);
  if (agentNode) {
    positions.set(agentNode.id, { x: width / 2, y: height / 2 });
  }
  placeColumn(sinkNodes, width - 122);

  const nodeW = 196;
  const nodeH = 56;

  const activeFocusId = hoveredId ?? selectedNodeId;
  const hasToxic = edges.some((e) => e.toxic);

  return (
    <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4 shadow-lg shadow-black/20">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitFork className="h-4 w-4 text-cyan-400" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Interactive Blast-Radius Graph
          </h2>
          {hasToxic && (
            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-rose-300">
              Toxic Attack Path Active
            </span>
          )}
        </div>
        <div className="flex items-center gap-3 text-[11px] text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-rose-500" /> Toxic / Critical
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-400" /> Elevated
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400" /> Least-Privilege
          </span>
          {selectedNodeId && (
            <button
              type="button"
              onClick={() => onSelectNode(null, [])}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
            >
              Clear Filter
            </button>
          )}
        </div>
      </div>

      {/* Column Headers */}
      <div className="mb-1 grid grid-cols-3 px-2 text-center text-[10px] font-semibold uppercase tracking-widest text-slate-500">
        <span>1. Untrusted Inputs ({sourceNodes.length})</span>
        <span>2. AI Agent Context</span>
        <span>3. Tools &amp; Data Sinks ({sinkNodes.length})</span>
      </div>

      <div className="relative overflow-x-auto rounded-lg border border-slate-800/80 bg-slate-950/90">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-auto w-full min-w-[620px] select-none"
          role="img"
          aria-label="Blast-radius graph mapping untrusted inputs through the AI agent to privileged tools and data sinks"
        >
          <defs>
            <pattern id="sg-grid" width="24" height="24" patternUnits="userSpaceOnUse">
              <path
                d="M 24 0 L 0 0 0 24"
                fill="none"
                stroke="#0f172a"
                strokeWidth="1"
              />
            </pattern>
            <marker
              id="arrow-toxic"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
            </marker>
            <marker
              id="arrow-safe"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
            </marker>
            <marker
              id="arrow-warn"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f97316" />
            </marker>
          </defs>

          <rect width={width} height={height} fill="url(#sg-grid)" />

          {/* Empty source placeholder message if no untrusted sources */}
          {sourceNodes.length === 0 && (
            <g transform={`translate(122, ${height / 2})`}>
              <rect
                x={-88}
                y={-22}
                width={176}
                height={44}
                rx={8}
                fill="#0f172a"
                stroke="#1e293b"
                strokeDasharray="4 4"
              />
              <text
                textAnchor="middle"
                dy="4"
                className="fill-slate-500 text-[11px] font-medium"
              >
                No Untrusted Inputs
              </text>
            </g>
          )}

          {/* Edges */}
          {edges.map((edge) => {
            const p1 = positions.get(edge.from);
            const p2 = positions.get(edge.to);
            if (!p1 || !p2) return null;

            const x1 = p1.x + nodeW / 2 - 4;
            const y1 = p1.y;
            const x2 = p2.x - nodeW / 2 + 4;
            const y2 = p2.y;
            const dx = (x2 - x1) * 0.5;
            const pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;

            const isConnected =
              !activeFocusId ||
              edge.from === activeFocusId ||
              edge.to === activeFocusId ||
              activeFocusId === agentNode?.id;

            const strokeColor = edge.toxic
              ? '#f43f5e'
              : edge.severity === 'high'
                ? '#f97316'
                : edge.severity === 'medium'
                  ? '#f59e0b'
                  : '#10b981';

            const markerEnd = edge.toxic
              ? 'url(#arrow-toxic)'
              : edge.severity === 'high' || edge.severity === 'medium'
                ? 'url(#arrow-warn)'
                : 'url(#arrow-safe)';

            return (
              <g key={edge.id} opacity={isConnected ? 1 : 0.22}>
                <path
                  d={pathD}
                  fill="none"
                  stroke={strokeColor}
                  strokeWidth={edge.toxic ? 2.4 : 1.6}
                  markerEnd={markerEnd}
                  className={edge.toxic ? 'animate-dash-flow' : ''}
                />
                <title>{edge.label}</title>
              </g>
            );
          })}

          {/* Nodes */}
          {nodes.map((node) => {
            const pos = positions.get(node.id);
            if (!pos) return null;
            const style = RISK_STYLES[node.riskLevel];
            const isSelected = selectedNodeId === node.id;
            const dimmed =
              Boolean(activeFocusId) &&
              activeFocusId !== node.id &&
              !edges.some(
                (e) =>
                  (e.from === activeFocusId && e.to === node.id) ||
                  (e.to === activeFocusId && e.from === node.id)
              );

            const fillHex =
              node.role === 'agent'
                ? '#0f172a'
                : node.riskLevel === 'critical'
                  ? '#2a0b16'
                  : node.riskLevel === 'high'
                    ? '#29150b'
                    : node.riskLevel === 'safe'
                      ? '#07221b'
                      : '#141b2d';

            return (
              <g
                key={node.id}
                transform={`translate(${pos.x - nodeW / 2}, ${pos.y - nodeH / 2})`}
                onClick={() =>
                  onSelectNode(
                    isSelected ? null : node.id,
                    isSelected ? [] : node.relatedFindingIds
                  )
                }
                onMouseEnter={() => setHoveredId(node.id)}
                onMouseLeave={() => setHoveredId(null)}
                opacity={dimmed ? 0.35 : 1}
                className="cursor-pointer"
              >
                <rect
                  width={nodeW}
                  height={nodeH}
                  rx={10}
                  fill={fillHex}
                  stroke={isSelected ? '#22d3ee' : style.stroke}
                  strokeWidth={isSelected ? 2.2 : 1.4}
                />
                {/* Icon badge circle */}
                <circle
                  cx={22}
                  cy={nodeH / 2}
                  r={12}
                  fill="#020617"
                  stroke={style.stroke}
                  strokeWidth={1}
                />
                <foreignObject x={13} y={nodeH / 2 - 9} width={18} height={18}>
                  <div className="flex h-full w-full items-center justify-center text-slate-200">
                    {node.role === 'untrusted-source' ? (
                      <Globe className="h-3.5 w-3.5 text-rose-300" />
                    ) : node.role === 'agent' ? (
                      <Cpu className="h-3.5 w-3.5 text-cyan-300" />
                    ) : node.role === 'read-only-tool' ? (
                      <ShieldCheck className="h-3.5 w-3.5 text-emerald-300" />
                    ) : (
                      <Terminal className="h-3.5 w-3.5 text-orange-300" />
                    )}
                  </div>
                </foreignObject>

                {/* Text labels */}
                <text
                  x={42}
                  y={23}
                  className="fill-slate-100 text-[12px] font-semibold"
                >
                  {node.label.length > 19 ? `${node.label.slice(0, 18)}…` : node.label}
                </text>
                <text
                  x={42}
                  y={39}
                  className="fill-slate-400 text-[10px]"
                >
                  {node.subtitle.length > 24 ? `${node.subtitle.slice(0, 23)}…` : node.subtitle}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <p className="mt-2 text-[11px] text-slate-500">
        Click any node in the graph to filter related findings below. Animated dashed crimson arrows indicate indirect prompt-injection to privileged-sink blast-radius chains.
      </p>
    </div>
  );
};
