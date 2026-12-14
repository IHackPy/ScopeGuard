import React, { useState } from 'react';
import { GitFork, Globe, Terminal, ShieldCheck, Cpu } from 'lucide-react';
import type { GraphEdge, GraphNode } from '../engine/scopeguardAuditor';

interface BlastRadiusGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string | null, relatedFindingIds: string[]) => void;
}

const RISK_STROKE: Record<GraphNode['riskLevel'], string> = {
  critical: '#f43f5e',
  high: '#fb923c',
  medium: '#fbbf24',
  low: '#38bdf8',
  safe: '#14b8a6',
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
      <div className="flex h-44 items-center justify-center rounded-xl border border-white/[0.08] bg-[#111114] text-xs text-zinc-500">
        No MCP servers, agent tools, or endpoints discovered in input.
      </div>
    );
  }

  const width = 760;
  const maxColCount = Math.max(sourceNodes.length || 1, sinkNodes.length || 1, 1);
  const rowStep = 74;
  const height = Math.max(210, maxColCount * rowStep + 40);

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

  placeColumn(sourceNodes, 126);
  if (agentNode) {
    positions.set(agentNode.id, { x: width / 2, y: height / 2 });
  }
  placeColumn(sinkNodes, width - 126);

  const nodeW = 200;
  const nodeH = 54;
  const activeFocusId = hoveredId ?? selectedNodeId;
  const hasToxic = edges.some((e) => e.toxic);

  return (
    <div className="rounded-xl border border-white/[0.08] bg-[#111114] p-3.5">
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitFork className="h-3.5 w-3.5 text-teal-400" />
          <h2 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-300">
            Blast-Radius Topology
          </h2>
          {hasToxic && (
            <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-rose-300">
              Toxic Chain Active
            </span>
          )}
        </div>
        <div className="flex items-center gap-3 text-[11px] text-zinc-500">
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-rose-500" /> Toxic
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-amber-400" /> Elevated
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-teal-400" /> Safe
          </span>
          {selectedNodeId && (
            <button
              type="button"
              onClick={() => onSelectNode(null, [])}
              className="rounded border border-white/[0.1] bg-zinc-900 px-2 py-0.5 text-[10px] text-zinc-300 hover:text-teal-300"
            >
              Clear Filter
            </button>
          )}
        </div>
      </div>

      <div className="mb-1.5 grid grid-cols-3 px-2 text-center text-[10px] font-medium uppercase tracking-widest text-zinc-500">
        <span>Untrusted Inputs ({sourceNodes.length})</span>
        <span>Agent Runtime</span>
        <span>Tools &amp; Sinks ({sinkNodes.length})</span>
      </div>

      <div className="relative overflow-x-auto rounded-lg border border-white/[0.06] bg-[#060608]">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-auto max-h-[245px] w-full min-w-[560px] select-none"
          role="img"
          aria-label="Blast-radius graph mapping untrusted inputs through the AI agent to privileged tools and data sinks"
        >
          <defs>
            <pattern id="sg-grid" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#18181b" strokeWidth="1" />
            </pattern>
            <marker id="arrow-toxic" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
            </marker>
            <marker id="arrow-safe" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#14b8a6" />
            </marker>
            <marker id="arrow-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#fb923c" />
            </marker>
          </defs>

          <rect width={width} height={height} fill="url(#sg-grid)" />

          {sourceNodes.length === 0 && (
            <g transform={`translate(126, ${height / 2})`}>
              <rect x={-86} y={-20} width={172} height={40} rx={8} fill="#111114" stroke="#27272a" strokeDasharray="4 4" />
              <text textAnchor="middle" dy="4" className="fill-zinc-500 text-[11px]">
                No Untrusted Inputs
              </text>
            </g>
          )}

          {edges.map((edge) => {
            const p1 = positions.get(edge.from);
            const p2 = positions.get(edge.to);
            if (!p1 || !p2) return null;

            const x1 = p1.x + nodeW / 2 - 2;
            const y1 = p1.y;
            const x2 = p2.x - nodeW / 2 + 2;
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
                ? '#fb923c'
                : edge.severity === 'medium'
                  ? '#fbbf24'
                  : '#14b8a6';

            const markerEnd = edge.toxic
              ? 'url(#arrow-toxic)'
              : edge.severity === 'high' || edge.severity === 'medium'
                ? 'url(#arrow-warn)'
                : 'url(#arrow-safe)';

            return (
              <g key={edge.id} opacity={isConnected ? 1 : 0.2}>
                <path
                  d={pathD}
                  fill="none"
                  stroke={strokeColor}
                  strokeWidth={edge.toxic ? 2.2 : 1.5}
                  markerEnd={markerEnd}
                  className={edge.toxic ? 'animate-dash-flow' : ''}
                />
                <title>{edge.label}</title>
              </g>
            );
          })}

          {nodes.map((node) => {
            const pos = positions.get(node.id);
            if (!pos) return null;
            const stroke = RISK_STROKE[node.riskLevel];
            const isSelected = selectedNodeId === node.id;
            const dimmed =
              Boolean(activeFocusId) &&
              activeFocusId !== node.id &&
              !edges.some(
                (e) =>
                  (e.from === activeFocusId && e.to === node.id) ||
                  (e.to === activeFocusId && e.from === node.id)
              );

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
                opacity={dimmed ? 0.3 : 1}
                className="cursor-pointer"
              >
                <rect
                  width={nodeW}
                  height={nodeH}
                  rx={8}
                  fill="#141418"
                  stroke={isSelected ? '#14b8a6' : stroke}
                  strokeOpacity={isSelected ? 1 : 0.65}
                  strokeWidth={isSelected ? 2 : 1.25}
                />
                <circle cx={22} cy={nodeH / 2} r={11} fill="#09090b" stroke={stroke} strokeOpacity={0.7} strokeWidth={1} />
                <foreignObject x={13} y={nodeH / 2 - 9} width={18} height={18}>
                  <div className="flex h-full w-full items-center justify-center">
                    {node.role === 'untrusted-source' ? (
                      <Globe className="h-3 w-3 text-rose-400" />
                    ) : node.role === 'agent' ? (
                      <Cpu className="h-3 w-3 text-teal-400" />
                    ) : node.role === 'read-only-tool' ? (
                      <ShieldCheck className="h-3 w-3 text-teal-400" />
                    ) : (
                      <Terminal className="h-3 w-3 text-orange-400" />
                    )}
                  </div>
                </foreignObject>
                <text x={42} y={23} className="fill-zinc-100 text-[12px] font-medium">
                  {node.label.length > 19 ? `${node.label.slice(0, 18)}…` : node.label}
                </text>
                <text x={42} y={38} className="fill-zinc-500 text-[10px]">
                  {node.subtitle.length > 24 ? `${node.subtitle.slice(0, 23)}…` : node.subtitle}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};
