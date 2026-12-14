import React from 'react';
import { ShieldAlert, ShieldCheck, Shield, AlertTriangle } from 'lucide-react';
import type { AuditSummary, Severity } from '../engine/scopeguardAuditor';
import type { ArchVerdict } from '../engine/architectureAuditor';

interface RiskGaugeProps {
  summary: AuditSummary;
  activeSeverityFilter: Severity | 'all';
  onToggleSeverityFilter: (sev: Severity | 'all') => void;
  alertMessage?: string;
  safeMessage?: string;
  verdict?: ArchVerdict;
}

const SEVERITY_META: Array<{
  key: Severity;
  label: string;
  activeClass: string;
  dotClass: string;
  countClass: string;
}> = [
  {
    key: 'critical',
    label: 'Critical',
    activeClass: 'border-rose-500/50 bg-rose-500/10 text-zinc-100',
    dotClass: 'bg-rose-500',
    countClass: 'text-rose-400',
  },
  {
    key: 'high',
    label: 'High',
    activeClass: 'border-orange-500/50 bg-orange-500/10 text-zinc-100',
    dotClass: 'bg-orange-400',
    countClass: 'text-orange-400',
  },
  {
    key: 'medium',
    label: 'Medium',
    activeClass: 'border-amber-500/50 bg-amber-500/10 text-zinc-100',
    dotClass: 'bg-amber-400',
    countClass: 'text-amber-300',
  },
  {
    key: 'low',
    label: 'Low',
    activeClass: 'border-sky-500/50 bg-sky-500/10 text-zinc-100',
    dotClass: 'bg-sky-400',
    countClass: 'text-sky-400',
  },
];

export const RiskGauge: React.FC<RiskGaugeProps> = ({
  summary,
  activeSeverityFilter,
  onToggleSeverityFilter,
  alertMessage,
  safeMessage,
  verdict,
}) => {
  const { riskScore, posture, counts } = summary;
  const radius = 29;
  const circumference = 2 * Math.PI * radius;
  const progressOffset = circumference - (riskScore / 100) * circumference;

  const tone =
    riskScore >= 85
      ? {
          stroke: '#f43f5e',
          text: 'text-rose-400',
          badge: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
          icon: <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />,
        }
      : riskScore >= 60
        ? {
            stroke: '#fb923c',
            text: 'text-orange-400',
            badge: 'border-orange-500/30 bg-orange-500/10 text-orange-300',
            icon: <AlertTriangle className="h-3.5 w-3.5 text-orange-400" />,
          }
        : riskScore >= 30
          ? {
              stroke: '#fbbf24',
              text: 'text-amber-300',
              badge: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
              icon: <Shield className="h-3.5 w-3.5 text-amber-300" />,
            }
          : {
              stroke: '#14b8a6',
              text: 'text-teal-400',
              badge: 'border-teal-500/30 bg-teal-500/10 text-teal-300',
              icon: <ShieldCheck className="h-3.5 w-3.5 text-teal-400" />,
            };

  const verdictLabel = verdict
    ? verdict.status === 'SAFE'
      ? 'Safe to Deploy'
      : verdict.status === 'CONDITIONALLY_SAFE'
        ? 'Hardening Required'
        : 'Unsafe — Blockers Found'
    : posture;

  return (
    <div className="rounded-xl border border-white/[0.08] bg-[#111114] px-4 py-3.5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="relative flex h-16 w-16 shrink-0 items-center justify-center">
            <svg className="h-16 w-16 -rotate-90" viewBox="0 0 72 72">
              <circle cx="36" cy="36" r={radius} fill="none" stroke="#27272a" strokeWidth="5.5" />
              <circle
                cx="36"
                cy="36"
                r={radius}
                fill="none"
                stroke={tone.stroke}
                strokeWidth="5.5"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={progressOffset}
                className="transition-all duration-500 ease-out"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className={`font-mono text-lg font-semibold tabular-nums leading-none ${tone.text}`}>
                {riskScore}
              </span>
              <span className="mt-0.5 text-[9px] text-zinc-500">/ 100</span>
            </div>
          </div>

          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                Security Posture
              </span>
              <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${tone.badge}`}>
                {tone.icon}
                {verdictLabel}
              </span>
            </div>
            <p className="text-xs text-zinc-400">
              {verdict
                ? verdict.status === 'SAFE'
                  ? 'All 7 MAESTRO layers and cross-boundary flows verified.'
                  : `${verdict.blockers.length} required fix${verdict.blockers.length === 1 ? '' : 'es'} · ${verdict.recommendations.length} hardening item${verdict.recommendations.length === 1 ? '' : 's'}`
                : summary.toxicChainCount > 0
                  ? (alertMessage ?? `${summary.toxicChainCount} toxic source-to-sink path${summary.toxicChainCount > 1 ? 's' : ''} detected`)
                  : (safeMessage ?? 'No toxic source-to-sink chains detected')}
            </p>
          </div>
        </div>

        {/* Clean Severity Counters */}
        <div className="grid grid-cols-4 gap-1.5">
          {SEVERITY_META.map((item) => {
            const isActive = activeSeverityFilter === item.key;
            const count = counts[item.key];
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onToggleSeverityFilter(isActive ? 'all' : item.key)}
                title={`Filter ${item.label} findings`}
                className={`flex flex-col items-start rounded-lg border px-2.5 py-1.5 text-left transition-colors ${
                  isActive
                    ? item.activeClass
                    : 'border-white/[0.06] bg-zinc-950/60 hover:border-white/[0.14] hover:bg-zinc-900/80'
                }`}
              >
                <div className="flex w-full items-center justify-between gap-2">
                  <span className={`h-1.5 w-1.5 rounded-full ${item.dotClass}`} />
                  <span className={`font-mono text-sm font-semibold tabular-nums ${count > 0 ? item.countClass : 'text-zinc-600'}`}>
                    {count}
                  </span>
                </div>
                <span className="mt-0.5 text-[10px] font-medium text-zinc-500">{item.label}</span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
};
