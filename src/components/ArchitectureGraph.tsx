import React, { useState } from 'react';
import { Network } from 'lucide-react';
import type { ArchFlow, ArchNode, TrustZone } from '../engine/architectureAuditor';

interface ArchitectureGraphProps {
  nodes: ArchNode[];
  flows: ArchFlow[];
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string | null, relatedIds: string[]) => void;
}

const ZONE_ORDER: TrustZone[] = ['public', 'dmz', 'agent-plane', 'data-plane', 'observability'];

const ZONE_META: Record<TrustZone, { title: string; stroke: string }> = {
  public: { title: 'Public / External', stroke: '#f43f5e' },
  dmz: { title: 'Edge / DMZ', stroke: '#38bdf8' },
  'agent-plane': { title: 'App & Agent Plane', stroke: '#a1a1aa' },
  'data-plane': { title: 'Data & SaaS Sinks', stroke: '#fb923c' },
  observability: { title: 'Identity & Governance', stroke: '#14b8a6' },
};

const NODE_STROKE: Record<ArchNode['riskLevel'], string> = {
  critical: '#f43f5e',
  high: '#fb923c',
  medium: '#fbbf24',
  low: '#38bdf8',
  safe: '#14b8a6',
};

export const ArchitectureGraph: React.FC<ArchitectureGraphProps> = ({
  nodes,
  flows,
  selectedNodeId,
  onSelectNode,
}) => {
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  if (nodes.length === 0) {
    return (
      <div className="flex h-60 items-center justify-center rounded-xl border border-white/[0.08] bg-[#111114] text-xs text-zinc-500">
        No architecture nodes or trust zones parsed yet.
      </div>
    );
  }

  const activeZones = ZONE_ORDER.filter((z) => nodes.some((n) => n.trustZone === z));
  const colWidth = 192;
  const paddingX = 20;
  const width = Math.max(760, activeZones.length * colWidth + paddingX * 2);
  const maxRows = Math.max(...activeZones.map((z) => nodes.filter((n) => n.trustZone === z).length), 1);
  const rowStep = 68;
  const height = Math.max(320, maxRows * rowStep + 68);

  const positions = new Map<string, { x: number; y: number }>();
  const zoneBoxes: Array<{ zone: TrustZone; x: number; y: number; w: number; h: number }> = [];

  activeZones.forEach((zone, colIdx) => {
    const zoneNodes = nodes.filter((n) => n.trustZone === zone);
    const zoneX = paddingX + colIdx * colWidth;
    const centerX = zoneX + colWidth / 2;
    zoneBoxes.push({
      zone,
      x: zoneX + 6,
      y: 12,
      w: colWidth - 12,
      h: height - 24,
    });

    const totalH = (zoneNodes.length - 1) * rowStep;
    const startY = (height + 24) / 2 - totalH / 2;
    zoneNodes.forEach((n, rowIdx) => {
      positions.set(n.id, { x: centerX, y: startY + rowIdx * rowStep });
    });
  });

  const nodeW = 160;
  const nodeH = 48;
  const focusId = hoveredId ?? selectedNodeId;

  return (
    <div className="rounded-xl border border-white/[0.08] bg-[#111114] p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Network className="h-4 w-4 text-teal-400" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
            Trust-Boundary Data Flow Topology
          </h2>
        </div>
        <div className="flex items-center gap-3 text-[11px] text-zinc-500">
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-rose-500" /> Unguarded
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-amber-400" /> Unspecified TLS
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-teal-400" /> Protected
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

      <div className="relative overflow-x-auto rounded-lg border border-white/[0.06] bg-[#060608]">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-auto w-full min-w-[680px] select-none"
          role="img"
          aria-label="Trust-boundary data flow diagram showing components across security zones"
        >
          <defs>
            <pattern id="arch-grid" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#18181b" strokeWidth="1" />
            </pattern>
            <marker id="dfd-crit" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
            </marker>
            <marker id="dfd-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#fbbf24" />
            </marker>
            <marker id="dfd-safe" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#14b8a6" />
            </marker>
          </defs>

          <rect width={width} height={height} fill="url(#arch-grid)" />

          {zoneBoxes.map((zb) => {
            const meta = ZONE_META[zb.zone];
            return (
              <g key={zb.zone}>
                <rect
                  x={zb.x}
                  y={zb.y}
                  width={zb.w}
                  height={zb.h}
                  rx={10}
                  fill="#0c0c0f"
                  fillOpacity={0.75}
                  stroke={meta.stroke}
                  strokeOpacity={0.28}
                  strokeDasharray="4 4"
                />
                <text
                  x={zb.x + zb.w / 2}
                  y={zb.y + 18}
                  textAnchor="middle"
                  className="fill-zinc-400 text-[10px] font-semibold uppercase tracking-wider"
                >
                  {meta.title}
                </text>
              </g>
            );
          })}

          {flows.map((fl) => {
            const p1 = positions.get(fl.from);
            const p2 = positions.get(fl.to);
            if (!p1 || !p2) return null;

            const sameCol = Math.abs(p1.x - p2.x) < 10;
            const x1 = sameCol ? p1.x : p1.x < p2.x ? p1.x + nodeW / 2 : p1.x - nodeW / 2;
            const y1 = sameCol ? (p1.y < p2.y ? p1.y + nodeH / 2 : p1.y - nodeH / 2) : p1.y;
            const x2 = sameCol ? p2.x : p1.x < p2.x ? p2.x - nodeW / 2 : p2.x + nodeW / 2;
            const y2 = sameCol ? (p1.y < p2.y ? p2.y - nodeH / 2 : p2.y + nodeH / 2) : p2.y;

            const dx = (x2 - x1) * 0.45;
            const d = sameCol
              ? `M ${x1} ${y1} C ${x1 + 36} ${(y1 + y2) / 2}, ${x2 + 36} ${(y1 + y2) / 2}, ${x2} ${y2}`
              : `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;

            const stroke =
              fl.status === 'critical' ? '#f43f5e' : fl.status === 'warning' ? '#fbbf24' : '#14b8a6';
            const marker =
              fl.status === 'critical'
                ? 'url(#dfd-crit)'
                : fl.status === 'warning'
                  ? 'url(#dfd-warn)'
                  : 'url(#dfd-safe)';

            const active = !focusId || fl.from === focusId || fl.to === focusId;

            return (
              <g key={fl.id} opacity={active ? 1 : 0.2}>
                <path
                  d={d}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={fl.status === 'critical' ? 2.1 : 1.5}
                  markerEnd={marker}
                  className={fl.status === 'critical' ? 'animate-dash-flow' : ''}
                />
                <title>
                  {`${fl.fromLabel} -> ${fl.toLabel} (${fl.label})${fl.strideRisks.length ? ` [STRIDE: ${fl.strideRisks.join(',')}]` : ''}`}
                </title>
              </g>
            );
          })}

          {nodes.map((node) => {
            const pos = positions.get(node.id);
            if (!pos) return null;
            const isSelected = selectedNodeId === node.id;
            const stroke = isSelected ? '#14b8a6' : NODE_STROKE[node.riskLevel];
            const dimmed =
              Boolean(focusId) &&
              focusId !== node.id &&
              !flows.some((fl) => (fl.from === focusId && fl.to === node.id) || (fl.to === focusId && fl.from === node.id));

            return (
              <g
                key={node.id}
                transform={`translate(${pos.x - nodeW / 2}, ${pos.y - nodeH / 2})`}
                onClick={() =>
                  onSelectNode(isSelected ? null : node.id, isSelected ? [] : node.relatedFindingIds)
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
                  stroke={stroke}
                  strokeOpacity={isSelected ? 1 : 0.7}
                  strokeWidth={isSelected ? 2 : 1.25}
                />
                <text x={nodeW / 2} y={20} textAnchor="middle" className="fill-zinc-100 text-[11.5px] font-medium">
                  {node.label.length > 21 ? `${node.label.slice(0, 20)}…` : node.label}
                </text>
                <text x={nodeW / 2} y={36} textAnchor="middle" className="fill-zinc-500 text-[9.5px] uppercase tracking-wide">
                  {node.kind}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <p className="mt-2 text-[11px] text-zinc-500">
        Click any component to filter findings for that node.
      </p>
    </div>
  );
};
