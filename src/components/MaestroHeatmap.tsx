import React from 'react';
import { Layers, ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';
import {
  STRIDE_LABELS,
  type MaestroLayerId,
  type MaestroLayerStatus,
  type StrideCategory,
} from '../engine/architectureAuditor';

interface MaestroHeatmapProps {
  layers: MaestroLayerStatus[];
  strideCounts: Record<StrideCategory, number>;
  activeLayerFilter: MaestroLayerId | 'all';
  activeStrideFilter: StrideCategory | 'all';
  onSelectLayer: (layer: MaestroLayerId | 'all') => void;
  onSelectStride: (stride: StrideCategory | 'all') => void;
}

const LAYER_STYLES = {
  pass: {
    box: 'border-emerald-500/35 bg-emerald-950/20 hover:border-emerald-400/60',
    badge: 'bg-emerald-500/15 text-emerald-300',
    icon: <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />,
    label: 'PASS',
  },
  warning: {
    box: 'border-amber-500/45 bg-amber-950/25 hover:border-amber-400/70',
    badge: 'bg-amber-500/15 text-amber-300',
    icon: <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />,
    label: 'GAP',
  },
  critical: {
    box: 'border-rose-500/55 bg-rose-950/30 hover:border-rose-400/80',
    badge: 'bg-rose-500/20 text-rose-300',
    icon: <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />,
    label: 'CRIT',
  },
};

export const MaestroHeatmap: React.FC<MaestroHeatmapProps> = ({
  layers,
  strideCounts,
  activeLayerFilter,
  activeStrideFilter,
  onSelectLayer,
  onSelectStride,
}) => {
  return (
    <div className="space-y-4 rounded-xl border border-slate-800/90 bg-slate-900/70 p-4 shadow-lg shadow-black/20">
      {/* MAESTRO 7-Layer Matrix */}
      <div>
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-cyan-400" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              CSA MAESTRO 7-Layer Coverage Matrix
            </h2>
          </div>
          {activeLayerFilter !== 'all' && (
            <button
              type="button"
              onClick={() => onSelectLayer('all')}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
            >
              Show All Layers
            </button>
          )}
        </div>

        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-7">
          {layers.map((layer) => {
            const st = LAYER_STYLES[layer.status];
            const isSelected = activeLayerFilter === layer.id;
            return (
              <button
                key={layer.id}
                type="button"
                onClick={() => onSelectLayer(isSelected ? 'all' : layer.id)}
                title={`${layer.name}: ${layer.summary}`}
                className={`flex flex-col justify-between rounded-lg border p-2.5 text-left transition-all ${st.box} ${
                  isSelected ? 'ring-2 ring-cyan-400/80' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="font-mono text-[11px] font-bold text-slate-200">
                    {layer.id}
                  </span>
                  <span className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[9px] font-bold ${st.badge}`}>
                    {st.icon}
                    {layer.findingCount > 0 ? layer.findingCount : st.label}
                  </span>
                </div>
                <div className="mt-1.5 text-[11px] font-medium leading-tight text-slate-300">
                  {layer.shortName}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* STRIDE Trust-Boundary Breakdown */}
      <div className="border-t border-slate-800/80 pt-3">
        <div className="mb-2 flex items-center justify-between">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            STRIDE Flow Threat Breakdown (Click to Filter)
          </span>
          {activeStrideFilter !== 'all' && (
            <button
              type="button"
              onClick={() => onSelectStride('all')}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
            >
              Clear STRIDE
            </button>
          )}
        </div>
        <div className="grid grid-cols-3 gap-2 sm:grid-cols-6">
          {(Object.keys(STRIDE_LABELS) as StrideCategory[]).map((cat) => {
            const count = strideCounts[cat];
            const isActive = activeStrideFilter === cat;
            return (
              <button
                key={cat}
                type="button"
                onClick={() => onSelectStride(isActive ? 'all' : cat)}
                className={`flex items-center justify-between rounded-lg border px-2.5 py-1.5 text-left transition-all ${
                  isActive
                    ? 'border-cyan-500/70 bg-cyan-500/15 text-cyan-200'
                    : count > 0
                      ? 'border-slate-700 bg-slate-950/80 text-slate-200 hover:border-slate-600'
                      : 'border-slate-800/70 bg-slate-950/40 text-slate-500 hover:border-slate-700'
                }`}
              >
                <div className="min-w-0">
                  <div className="font-mono text-xs font-bold text-cyan-300">{cat}</div>
                  <div className="truncate text-[10px] text-slate-400">{STRIDE_LABELS[cat]}</div>
                </div>
                <span
                  className={`font-mono text-sm font-bold ${
                    count > 0 ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  {count}
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
};
