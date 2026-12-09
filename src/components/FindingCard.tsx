import React, { useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import type { AuditFinding, Severity } from '../engine/scopeguardAuditor';

interface FindingCardProps {
  finding: AuditFinding;
}

const SEVERITY_STYLES: Record<
  Severity,
  { border: string; pill: string; iconColor: string; label: string }
> = {
  critical: {
    border: 'border-l-rose-500 border-slate-800/90',
    pill: 'border-rose-500/50 bg-rose-500/15 text-rose-300',
    iconColor: 'text-rose-400',
    label: 'CRITICAL',
  },
  high: {
    border: 'border-l-orange-500 border-slate-800/90',
    pill: 'border-orange-500/50 bg-orange-500/15 text-orange-300',
    iconColor: 'text-orange-400',
    label: 'HIGH',
  },
  medium: {
    border: 'border-l-amber-400 border-slate-800/90',
    pill: 'border-amber-500/50 bg-amber-500/15 text-amber-300',
    iconColor: 'text-amber-300',
    label: 'MEDIUM',
  },
  low: {
    border: 'border-l-sky-400 border-slate-800/90',
    pill: 'border-sky-500/50 bg-sky-500/15 text-sky-300',
    iconColor: 'text-sky-300',
    label: 'LOW',
  },
};

export const FindingCard: React.FC<FindingCardProps> = ({ finding }) => {
  const [copied, setCopied] = useState(false);
  const [showSnippet, setShowSnippet] = useState(false);
  const style = SEVERITY_STYLES[finding.severity];
  const snippetJson = JSON.stringify(finding.hardenedSnippet, null, 2);

  const handleCopyHardened = async () => {
    try {
      await navigator.clipboard.writeText(snippetJson);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Fallback if clipboard API blocked
      setShowSnippet(true);
    }
  };

  return (
    <article
      className={`rounded-xl border border-l-4 bg-slate-900/75 p-4 shadow-md shadow-black/20 transition-colors hover:bg-slate-900 ${style.border}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-bold tracking-wider ${style.pill}`}
            >
              <ShieldAlert className={`h-3 w-3 ${style.iconColor}`} />
              {style.label}
            </span>
            <span className="font-mono text-[11px] text-slate-500">{finding.ruleId}</span>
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
          onClick={handleCopyHardened}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-300 transition-colors hover:border-emerald-400 hover:bg-emerald-500/20"
        >
          {copied ? (
            <>
              <Check className="h-3.5 w-3.5 text-emerald-400" />
              Copied Snippet
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5" />
              Copy Hardened Config
            </>
          )}
        </button>
      </div>

      {/* Component & Evidence */}
      <div className="mt-3 rounded-lg border border-slate-800/80 bg-slate-950/80 px-3 py-2 text-xs">
        <div className="flex flex-wrap items-center gap-2 text-slate-400">
          <span className="font-semibold text-slate-300">Target:</span>
          <code className="rounded bg-slate-900 px-1.5 py-0.5 text-cyan-300">
            {finding.affectedComponent}
          </code>
          <span className="text-slate-600">|</span>
          <span className="font-mono text-[11px] text-slate-500">{finding.jsonPath}</span>
        </div>
        <p className="mt-1.5 font-mono text-[11px] text-rose-200/90">{finding.evidence}</p>
      </div>

      {/* Plain-English Attack Scenario */}
      <div className="mt-3 space-y-2 text-xs leading-relaxed">
        <div>
          <span className="font-semibold uppercase tracking-wider text-rose-300/90 text-[10px]">
            Attack Scenario:{' '}
          </span>
          <span className="text-slate-300">{finding.attackScenario}</span>
        </div>
        <div className="flex items-start gap-1.5 text-emerald-200/90">
          <Wrench className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span>
            <strong className="font-semibold text-emerald-300">Remediation: </strong>
            {finding.remediationSummary}
          </span>
        </div>
      </div>

      {/* Collapsible Hardened Snippet Preview */}
      <div className="mt-3 border-t border-slate-800/70 pt-2">
        <button
          type="button"
          onClick={() => setShowSnippet((prev) => !prev)}
          className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-400 hover:text-cyan-300"
        >
          {showSnippet ? (
            <>
              <ChevronUp className="h-3.5 w-3.5" /> Hide Hardened JSON Snippet
            </>
          ) : (
            <>
              <ChevronDown className="h-3.5 w-3.5" /> Preview Hardened JSON Snippet
            </>
          )}
        </button>

        {showSnippet && (
          <pre className="mt-2 overflow-x-auto rounded-lg border border-emerald-500/25 bg-slate-950 p-3 font-mono text-[11.5px] leading-relaxed text-emerald-300">
            {snippetJson}
          </pre>
        )}
      </div>
    </article>
  );
};
