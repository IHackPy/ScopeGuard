import React from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert, Wrench } from 'lucide-react';
import type { ArchVerdict } from '../engine/architectureAuditor';

interface VerdictBannerProps {
  verdict: ArchVerdict;
}

const VERDICT_STYLES = {
  SAFE: {
    container: 'border-emerald-500/45 bg-emerald-950/25',
    badge: 'border-emerald-500/50 bg-emerald-500/20 text-emerald-200',
    icon: <CheckCircle2 className="h-5 w-5 text-emerald-400" />,
    titleColor: 'text-emerald-200',
  },
  CONDITIONALLY_SAFE: {
    container: 'border-amber-500/45 bg-amber-950/25',
    badge: 'border-amber-500/50 bg-amber-500/20 text-amber-200',
    icon: <AlertTriangle className="h-5 w-5 text-amber-400" />,
    titleColor: 'text-amber-200',
  },
  UNSAFE: {
    container: 'border-rose-500/55 bg-rose-950/30',
    badge: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
    icon: <ShieldAlert className="h-5 w-5 text-rose-400" />,
    titleColor: 'text-rose-200',
  },
};

export const VerdictBanner: React.FC<VerdictBannerProps> = ({ verdict }) => {
  const st = VERDICT_STYLES[verdict.status];

  return (
    <div className={`rounded-xl border p-4 shadow-lg shadow-black/20 ${st.container}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex items-start gap-3">
          <div className="mt-0.5 shrink-0">{st.icon}</div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${st.badge}`}>
                VERDICT: {verdict.status.replace('_', ' ')}
              </span>
              <h2 className={`text-sm font-bold ${st.titleColor}`}>{verdict.headline}</h2>
            </div>
            <p className="mt-1 text-xs leading-relaxed text-slate-300">{verdict.summary}</p>
          </div>
        </div>
      </div>

      {(verdict.blockers.length > 0 || verdict.recommendations.length > 0) && (
        <div className="mt-3 grid grid-cols-1 gap-3 border-t border-slate-800/70 pt-3 md:grid-cols-2">
          {verdict.blockers.length > 0 && (
            <div className="rounded-lg border border-rose-500/30 bg-slate-950/70 p-3">
              <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-rose-300">
                <ShieldAlert className="h-3.5 w-3.5" />
                Required Team Changes ({verdict.blockers.length})
              </div>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {verdict.blockers.slice(0, 5).map((b, i) => (
                  <li key={i} className="leading-snug">
                    <span className="font-semibold text-rose-200">[{b.severity.toUpperCase()}]</span>{' '}
                    <span className="text-slate-200">{b.action}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {verdict.recommendations.length > 0 && (
            <div className="rounded-lg border border-amber-500/30 bg-slate-950/70 p-3">
              <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-amber-300">
                <Wrench className="h-3.5 w-3.5" />
                Hardening Recommendations ({verdict.recommendations.length})
              </div>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {verdict.recommendations.slice(0, 5).map((r, i) => (
                  <li key={i} className="leading-snug">
                    <span className="font-semibold text-amber-200">[{r.severity.toUpperCase()}]</span>{' '}
                    <span className="text-slate-200">{r.action}</span>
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
