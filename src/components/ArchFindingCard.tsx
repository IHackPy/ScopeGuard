import React, { useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, Info, Wrench } from 'lucide-react';
import type { ArchFinding } from '../engine/architectureAuditor';
import type { Severity } from '../engine/scopeguardAuditor';

interface ArchFindingCardProps {
  finding: ArchFinding;
}

const SEV_STYLES: Record<Severity, { dot: string; label: string; text: string }> = {
  critical: { dot: 'bg-rose-500', label: 'CRIT', text: 'text-rose-400' },
  high: { dot: 'bg-orange-400', label: 'HIGH', text: 'text-orange-400' },
  medium: { dot: 'bg-amber-400', label: 'MED', text: 'text-amber-300' },
  low: { dot: 'bg-sky-400', label: 'LOW', text: 'text-sky-400' },
};

export const ArchFindingCard: React.FC<ArchFindingCardProps> = ({ finding }) => {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);
  const st = SEV_STYLES[finding.severity];

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(finding.referenceSnippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setExpanded(true);
    }
  };

  return (
    <article className="rounded-lg border border-white/[0.07] bg-[#111114] transition-colors hover:border-white/[0.14]">
      <div
        role="button"
        tabIndex={0}
        onClick={() => setExpanded((p) => !p)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setExpanded((p) => !p);
          }
        }}
        className="flex cursor-pointer items-center justify-between gap-3 px-3.5 py-2.5"
      >
        <div className="flex min-w-0 items-center gap-2.5">
          {expanded ? (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-zinc-600" />
          )}
          <span className={`h-2 w-2 shrink-0 rounded-full ${st.dot}`} />
          <span className={`w-9 shrink-0 font-mono text-[10px] font-semibold ${st.text}`}>
            {st.label}
          </span>
          <span className="truncate text-[13px] font-medium text-zinc-100">{finding.title}</span>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <span className="hidden rounded bg-zinc-800/90 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300 sm:inline-block">
            {finding.maestroLayer}
          </span>
          {finding.strideTags.slice(0, 2).map((tag) => (
            <span
              key={tag}
              className="hidden rounded bg-zinc-800/70 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 md:inline-block"
            >
              {tag}
            </span>
          ))}
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded-md border border-white/[0.08] bg-zinc-900 px-2 py-1 text-[11px] font-medium text-teal-300 transition-colors hover:border-teal-500/40 hover:bg-teal-500/10"
          >
            {copied ? <Check className="h-3 w-3 text-teal-400" /> : <Copy className="h-3 w-3" />}
            {copied ? 'Copied' : 'Copy Fix'}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="space-y-2.5 border-t border-white/[0.06] bg-[#0c0c0f] px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-zinc-400">
            <span className="text-zinc-200">{finding.affectedTarget}</span>
            <span className="text-zinc-600">•</span>
            <span>{finding.evidence}</span>
          </div>
          <p className="leading-relaxed text-zinc-300">{finding.attackScenario}</p>
          {finding.developerContext && (
            <div className="flex items-start gap-2 rounded-md border border-white/[0.07] bg-zinc-900/70 px-3 py-2 text-[11px] text-zinc-300">
              <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zinc-400" />
              <span>
                <strong className="text-zinc-200">Context Check:</strong> {finding.developerContext}
              </span>
            </div>
          )}
          <div className="flex items-start gap-2 rounded-md border border-teal-500/20 bg-teal-500/[0.06] px-3 py-2 text-teal-200">
            <Wrench className="mt-0.5 h-3.5 w-3.5 shrink-0 text-teal-400" />
            <span>{finding.remediationSummary}</span>
          </div>
          <pre className="overflow-x-auto rounded-md border border-white/[0.06] bg-[#060608] p-3 font-mono text-[11px] text-teal-300">
            {finding.referenceSnippet}
          </pre>
        </div>
      )}
    </article>
  );
};
