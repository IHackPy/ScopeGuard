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

const ZONE_META: Record<TrustZone, { title: string; stroke: string; fill: string }> = {
  public: { title: 'Public / Untrusted', stroke: '#f43f5e', fill: 'rgba(136,19,55,0.12)' },
  dmz: { title: 'DMZ / Edge', stroke: '#38bdf8', fill: 'rgba(12,74,110,0.12)' },
  'agent-plane': { title: 'Agent & Model Plane', stroke: '#a855f7', fill: 'rgba(88,28,135,0.12)' },
  'data-plane': { title: 'Data & Sinks', stroke: '#f97316', fill: 'rgba(124,45,18,0.12)' },
  observability: { title: 'Policy & SIEM', stroke: '#10b981', fill: 'rgba(6,78,59,0.12)' },
};

const NODE_STROKE: Record<ArchNode['riskLevel'], string> = {
  critical: '#f43f5e',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#38bdf8',
  safe: '#10b981',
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
      <div className="flex h-52 items-center justify-center rounded-xl border border-slate-800 bg-slate-900/50 text-xs text-slate-500">
        No architecture nodes or trust zones parsed yet.
      </div>
    );
  }

  const activeZones = ZONE_ORDER.filter((z) => nodes.some((n) => n.trustZone === z));
  const colWidth = 186;
  const paddingX = 24;
  const width = Math.max(760, activeZones.length * colWidth + paddingX * 2);
  const maxRows = Math.max(...activeZones.map((z) => nodes.filter((n) => n.trustZone === z).length), 1);
  const rowStep = 74;
  const height = Math.max(250, maxRows * rowStep + 78);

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

  const nodeW = 152;
  const nodeH = 48;
  const focusId = hoveredId ?? selectedNodeId;

  return (
    <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4 shadow-lg shadow-black/20">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Network className="h-4 w-4 text-cyan-400" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Trust-Boundary Data Flow Diagram (DFD)
          </h2>
        </div>
        <div className="flex items-center gap-3 text-[11px] text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-rose-500" /> Unguarded Flow
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-400" /> Missing TLS
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400" /> Protected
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

      <div className="relative overflow-x-auto rounded-lg border border-slate-800/80 bg-slate-950/90">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-auto w-full min-w-[660px] select-none"
          role="img"
          aria-label="Trust-boundary data flow diagram showing components across security zones"
        >
          <defs>
            <marker id="dfd-crit" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
            </marker>
            <marker id="dfd-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b" />
            </marker>
            <marker id="dfd-safe" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
            </marker>
          </defs>

          {/* Trust Zone Containers */}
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
                  fill={meta.fill}
                  stroke={meta.stroke}
                  strokeOpacity={0.35}
                  strokeDasharray="5 4"
                />
                <text
                  x={zb.x + zb.w / 2}
                  y={zb.y + 18}
                  textAnchor="middle"
                  className="fill-slate-300 text-[10px] font-bold uppercase tracking-wider"
                >
                  {meta.title}
                </text>
              </g>
            );
          })}

          {/* Flows */}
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
              ? `M ${x1} ${y1} C ${x1 + 32} ${(y1 + y2) / 2}, ${x2 + 32} ${(y1 + y2) / 2}, ${x2} ${y2}`
              : `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;

            const stroke =
              fl.status === 'critical' ? '#f43f5e' : fl.status === 'warning' ? '#f59e0b' : '#10b981';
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
                  strokeWidth={fl.status === 'critical' ? 2.2 : 1.6}
                  markerEnd={marker}
                  className={fl.status === 'critical' ? 'animate-dash-flow' : ''}
                />
                <title>
                  {`${fl.fromLabel} -> ${fl.toLabel} (${fl.label})${fl.strideRisks.length ? ` [STRIDE: ${fl.strideRisks.join(',')}]` : ''}`}
                </title>
              </g>
            );
          })}

          {/* Nodes */}
          {nodes.map((node) => {
            const pos = positions.get(node.id);
            if (!pos) return null;
            const isSelected = selectedNodeId === node.id;
            const stroke = isSelected ? '#22d3ee' : NODE_STROKE[node.riskLevel];
            const fill =
              node.riskLevel === 'critical'
                ? '#2a0b16'
                : node.riskLevel === 'high'
                  ? '#29150b'
                  : node.riskLevel === 'safe'
                    ? '#07221b'
                    : '#0f172a';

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
                opacity={dimmed ? 0.35 : 1}
                className="cursor-pointer"
              >
                <rect
                  width={nodeW}
                  height={nodeH}
                  rx={8}
                  fill={fill}
                  stroke={stroke}
                  strokeWidth={isSelected ? 2.2 : 1.4}
                />
                <text x={nodeW / 2} y={20} textAnchor="middle" className="fill-slate-100 text-[11px] font-semibold">
                  {node.label.length > 20 ? `${node.label.slice(0, 19)}…` : node.label}
                </text>
                <text x={nodeW / 2} y={36} textAnchor="middle" className="fill-slate-400 text-[9.5px] uppercase">
                  {node.kind}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <p className="mt-2 text-[11px] text-slate-500">
        Dashed trust boundaries separate security zones. Click any component to filter MAESTRO + STRIDE findings below.
      </p>
    </div>
  );
};
