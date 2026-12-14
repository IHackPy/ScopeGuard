import React, { useState } from 'react';
import { Check, ChevronDown, ChevronUp, Copy, ShieldAlert, Wrench } from 'lucide-react';
import type { ArchFinding } from '../engine/architectureAuditor';
import type { Severity } from '../engine/scopeguardAuditor';

interface ArchFindingCardProps {
  finding: ArchFinding;
}

const SEV_STYLES: Record<Severity, { border: string; pill: string; icon: string; label: string }> = {
  critical: {
    border: 'border-l-rose-500 border-slate-800/90',
    pill: 'border-rose-500/50 bg-rose-500/15 text-rose-300',
    icon: 'text-rose-400',
    label: 'CRITICAL',
  },
  high: {
    border: 'border-l-orange-500 border-slate-800/90',
    pill: 'border-orange-500/50 bg-orange-500/15 text-orange-300',
    icon: 'text-orange-400',
    label: 'HIGH',
  },
  medium: {
    border: 'border-l-amber-400 border-slate-800/90',
    pill: 'border-amber-500/50 bg-amber-500/15 text-amber-300',
    icon: 'text-amber-300',
    label: 'MEDIUM',
  },
  low: {
    border: 'border-l-sky-400 border-slate-800/90',
    pill: 'border-sky-500/50 bg-sky-500/15 text-sky-300',
    icon: 'text-sky-300',
    label: 'LOW',
  },
};

export const ArchFindingCard: React.FC<ArchFindingCardProps> = ({ finding }) => {
  const [copied, setCopied] = useState(false);
  const [showRef, setShowRef] = useState(false);
  const st = SEV_STYLES[finding.severity];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(finding.referenceSnippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setShowRef(true);
    }
  };

  return (
    <article
      className={`rounded-xl border border-l-4 bg-slate-900/75 p-4 shadow-md shadow-black/20 transition-colors hover:bg-slate-900 ${st.border}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-bold ${st.pill}`}>
              <ShieldAlert className={`h-3 w-3 ${st.icon}`} />
              {st.label}
            </span>
            <span className="rounded border border-violet-500/40 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-violet-200">
              MAESTRO {finding.maestroLayer}
            </span>
            {finding.strideTags.map((tag) => (
              <span
                key={tag}
                className="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-amber-300"
              >
                STRIDE:{tag}
              </span>
            ))}
            {finding.owaspTags.map((tag) => (
              <span
                key={tag}
                className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300"
              >
                {tag}
              </span>
            ))}
          </div>

          <h3 className="text-sm font-semibold text-slate-100">{finding.title}</h3>
        </div>

        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-300 transition-colors hover:border-emerald-400 hover:bg-emerald-500/20"
        >
          {copied ? (
            <>
              <Check className="h-3.5 w-3.5 text-emerald-400" />
              Copied Control
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5" />
              Copy Control Pattern
            </>
          )}
        </button>
      </div>

      <div className="mt-3 rounded-lg border border-slate-800/80 bg-slate-950/80 px-3 py-2 text-xs">
        <div className="flex flex-wrap items-center gap-2 text-slate-400">
          <span className="font-semibold text-slate-300">Scope:</span>
          <code className="rounded bg-slate-900 px-1.5 py-0.5 text-cyan-300">
            {finding.affectedTarget}
          </code>
          <span className="text-slate-600">|</span>
          <span className="font-mono text-[11px] text-violet-300">{finding.maestroLayerName}</span>
        </div>
        <p className="mt-1.5 font-mono text-[11px] text-rose-200/90">{finding.evidence}</p>
      </div>

      <div className="mt-3 space-y-2 text-xs leading-relaxed">
        <div>
          <span className="text-[10px] font-semibold uppercase tracking-wider text-rose-300/90">
            Threat Scenario:{' '}
          </span>
          <span className="text-slate-300">{finding.attackScenario}</span>
        </div>
        <div className="flex items-start gap-1.5 text-emerald-200/90">
          <Wrench className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span>
            <strong className="font-semibold text-emerald-300">Recommended Control: </strong>
            {finding.remediationSummary}
          </span>
        </div>
      </div>

      <div className="mt-3 border-t border-slate-800/70 pt-2">
        <button
          type="button"
          onClick={() => setShowRef((p) => !p)}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-400 hover:text-cyan-300"
        >
          {showRef ? (
            <>
              <ChevronUp className="h-3.5 w-3.5" /> Hide Reference Pattern
            </>
          ) : (
            <>
              <ChevronDown className="h-3.5 w-3.5" /> Preview Reference Control Pattern
            </>
          )}
        </button>
        {showRef && (
          <pre className="mt-2 overflow-x-auto rounded-lg border border-emerald-500/25 bg-slate-950 p-3 font-mono text-[11.5px] leading-relaxed text-emerald-300">
            {finding.referenceSnippet}
          </pre>
        )}
      </div>
    </article>
  );
};
