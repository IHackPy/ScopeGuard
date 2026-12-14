import React from 'react';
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

export const MaestroHeatmap: React.FC<MaestroHeatmapProps> = ({
  layers,
  strideCounts,
  activeLayerFilter,
  activeStrideFilter,
  onSelectLayer,
  onSelectStride,
}) => {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#111114] px-3.5 py-2.5">
      <div className="flex flex-wrap items-center gap-1">
        <span className="mr-1 text-[10px] font-medium uppercase tracking-wider text-zinc-500">
          MAESTRO
        </span>
        {layers.map((layer) => {
          const isSelected = activeLayerFilter === layer.id;
          const dotColor =
            layer.status === 'critical'
              ? 'bg-rose-500'
              : layer.status === 'warning'
                ? 'bg-amber-400'
                : 'bg-teal-400';
          return (
            <button
              key={layer.id}
              type="button"
              onClick={() => onSelectLayer(isSelected ? 'all' : layer.id)}
              title={`${layer.name}: ${layer.summary}`}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] transition-colors ${
                isSelected
                  ? 'border-teal-400/60 bg-teal-500/15 text-teal-200'
                  : 'border-white/[0.07] bg-zinc-950/70 text-zinc-300 hover:border-white/[0.16]'
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${dotColor}`} />
              <span>
                {layer.id}
                {layer.findingCount > 0 ? `:${layer.findingCount}` : ''}
              </span>
            </button>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center gap-1">
        <span className="mr-1 text-[10px] font-medium uppercase tracking-wider text-zinc-500">
          STRIDE
        </span>
        {(Object.keys(STRIDE_LABELS) as StrideCategory[]).map((cat) => {
          const count = strideCounts[cat];
          const isActive = activeStrideFilter === cat;
          return (
            <button
              key={cat}
              type="button"
              onClick={() => onSelectStride(isActive ? 'all' : cat)}
              title={`${STRIDE_LABELS[cat]} (${count})`}
              className={`rounded-md border px-1.5 py-0.5 font-mono text-[11px] transition-colors ${
                isActive
                  ? 'border-teal-400/60 bg-teal-500/15 text-teal-200'
                  : count > 0
                    ? 'border-white/[0.09] bg-zinc-900 text-zinc-200 hover:border-white/[0.18]'
                    : 'border-white/[0.05] bg-zinc-950/50 text-zinc-600'
              }`}
            >
              {cat}
              {count > 0 ? `:${count}` : ''}
            </button>
          );
        })}
      </div>
    </div>
  );
};
