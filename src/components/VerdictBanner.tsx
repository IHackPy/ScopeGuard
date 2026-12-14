import React from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert, Wrench } from 'lucide-react';
import type { ArchVerdict } from '../engine/architectureAuditor';

interface VerdictBannerProps {
  verdict: ArchVerdict;
}

const VERDICT_STYLES = {
  SAFE: {
    rail: 'border-l-teal-500',
    badge: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
    icon: <CheckCircle2 className="h-4 w-4 text-teal-400" />,
  },
  CONDITIONALLY_SAFE: {
    rail: 'border-l-amber-400',
    badge: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    icon: <AlertTriangle className="h-4 w-4 text-amber-400" />,
  },
  UNSAFE: {
    rail: 'border-l-rose-500',
    badge: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    icon: <ShieldAlert className="h-4 w-4 text-rose-400" />,
  },
};

export const VerdictBanner: React.FC<VerdictBannerProps> = ({ verdict }) => {
  const st = VERDICT_STYLES[verdict.status];

  return (
    <div className={`rounded-xl border border-l-4 border-white/[0.08] bg-[#111114] p-4 ${st.rail}`}>
      <div className="flex items-start gap-3">
        <div className="mt-0.5 shrink-0">{st.icon}</div>
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${st.badge}`}>
              {verdict.status.replace('_', ' ')}
            </span>
            <h2 className="text-sm font-semibold text-zinc-100">{verdict.headline}</h2>
          </div>
          <p className="mt-1 text-xs leading-relaxed text-zinc-400">{verdict.summary}</p>
        </div>
      </div>

      {(verdict.blockers.length > 0 || verdict.recommendations.length > 0) && (
        <div className="mt-4 grid grid-cols-1 gap-3 border-t border-white/[0.06] pt-3.5 md:grid-cols-2">
          {verdict.blockers.length > 0 && (
            <div className="rounded-lg border border-white/[0.06] bg-[#0a0a0d] p-3">
              <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-rose-300">
                <ShieldAlert className="h-3.5 w-3.5" />
                Required Changes ({verdict.blockers.length})
              </div>
              <ul className="space-y-2 text-xs text-zinc-300">
                {verdict.blockers.slice(0, 5).map((b, i) => (
                  <li key={i} className="leading-snug">
                    <span className="font-mono text-[10px] font-semibold text-rose-400">
                      [{b.severity.toUpperCase()}]
                    </span>{' '}
                    {b.action}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {verdict.recommendations.length > 0 && (
            <div className="rounded-lg border border-white/[0.06] bg-[#0a0a0d] p-3">
              <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-amber-300">
                <Wrench className="h-3.5 w-3.5" />
                Recommended Hardening ({verdict.recommendations.length})
              </div>
              <ul className="space-y-2 text-xs text-zinc-300">
                {verdict.recommendations.slice(0, 5).map((r, i) => (
                  <li key={i} className="leading-snug">
                    <span className="font-mono text-[10px] font-semibold text-amber-300">
                      [{r.severity.toUpperCase()}]
                    </span>{' '}
                    {r.action}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
