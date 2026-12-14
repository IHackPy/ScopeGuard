import React from 'react';
import { ShieldAlert, ShieldCheck, Shield, AlertTriangle } from 'lucide-react';
import type { AuditSummary, Severity } from '../engine/scopeguardAuditor';

interface RiskGaugeProps {
  summary: AuditSummary;
  activeSeverityFilter: Severity | 'all';
  onToggleSeverityFilter: (sev: Severity | 'all') => void;
  alertMessage?: string;
  safeMessage?: string;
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
    activeClass: 'border-rose-500/70 bg-rose-500/15 text-rose-200',
    dotClass: 'bg-rose-500',
    countClass: 'text-rose-400',
  },
  {
    key: 'high',
    label: 'High',
    activeClass: 'border-orange-500/70 bg-orange-500/15 text-orange-200',
    dotClass: 'bg-orange-500',
    countClass: 'text-orange-400',
  },
  {
    key: 'medium',
    label: 'Medium',
    activeClass: 'border-amber-500/70 bg-amber-500/15 text-amber-200',
    dotClass: 'bg-amber-400',
    countClass: 'text-amber-300',
  },
  {
    key: 'low',
    label: 'Low',
    activeClass: 'border-sky-500/70 bg-sky-500/15 text-sky-200',
    dotClass: 'bg-sky-400',
    countClass: 'text-sky-300',
  },
];

export const RiskGauge: React.FC<RiskGaugeProps> = ({
  summary,
  activeSeverityFilter,
  onToggleSeverityFilter,
  alertMessage,
  safeMessage,
}) => {
  const { riskScore, posture, counts } = summary;
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const progressOffset = circumference - (riskScore / 100) * circumference;

  const tone =
    riskScore >= 85
      ? {
          stroke: '#f43f5e',
          text: 'text-rose-400',
          badge: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
          icon: <ShieldAlert className="h-4 w-4 text-rose-400" />,
        }
      : riskScore >= 60
        ? {
            stroke: '#f97316',
            text: 'text-orange-400',
            badge: 'border-orange-500/40 bg-orange-500/10 text-orange-300',
            icon: <AlertTriangle className="h-4 w-4 text-orange-400" />,
          }
        : riskScore >= 30
          ? {
              stroke: '#f59e0b',
              text: 'text-amber-300',
              badge: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
              icon: <Shield className="h-4 w-4 text-amber-300" />,
            }
          : {
              stroke: '#10b981',
              text: 'text-emerald-400',
              badge: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
              icon: <ShieldCheck className="h-4 w-4 text-emerald-400" />,
            };

  return (
    <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4 shadow-lg shadow-black/20">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        {/* Radial Score */}
        <div className="flex items-center gap-4">
          <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
            <svg className="h-24 w-24 -rotate-90" viewBox="0 0 96 96">
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke="#1e293b"
                strokeWidth="8"
              />
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke={tone.stroke}
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={progressOffset}
                className="transition-all duration-500 ease-out"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className={`font-mono text-2xl font-bold tracking-tight ${tone.text}`}>
                {riskScore}
              </span>
              <span className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                / 100
              </span>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              ScopeGuard Risk Score
            </div>
            <div className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${tone.badge}`}>
              {tone.icon}
              <span>{posture}</span>
            </div>
            <p className="text-xs text-slate-400">
              {summary.toxicChainCount > 0 ? (
                <span className="text-rose-300">
                  {alertMessage ?? `${summary.toxicChainCount} toxic source-to-sink path${summary.toxicChainCount > 1 ? 's' : ''} detected`}
                </span>
              ) : (
                <span className="text-emerald-300">
                  {safeMessage ?? 'No toxic source-to-sink chains detected'}
                </span>
              )}
            </p>
          </div>
        </div>

        {/* Severity Counters */}
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {SEVERITY_META.map((item) => {
            const isActive = activeSeverityFilter === item.key;
            const count = counts[item.key];
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onToggleSeverityFilter(isActive ? 'all' : item.key)}
                title={`Filter ${item.label} findings`}
                className={`flex min-w-[78px] flex-col items-start rounded-lg border px-3 py-2 text-left transition-all ${
                  isActive
                    ? item.activeClass
                    : 'border-slate-800 bg-slate-950/70 hover:border-slate-700 hover:bg-slate-900'
                }`}
              >
                <div className="flex w-full items-center justify-between gap-2">
                  <span className={`h-2 w-2 rounded-full ${item.dotClass}`} />
                  <span className={`font-mono text-lg font-bold ${item.countClass}`}>
                    {count}
                  </span>
                </div>
                <span className="mt-1 text-[11px] font-medium text-slate-400">
                  {item.label}
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
};
