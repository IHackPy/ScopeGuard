import { useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  FileCode2,
  Lock,
  Shield,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import { CONFIG_PRESETS } from './data/presets';
import { auditConfiguration, type Severity } from './engine/scopeguardAuditor';
import { generateGrcMarkdown } from './utils/grcExport';
import { CodeEditor } from './components/CodeEditor';
import { RiskGauge } from './components/RiskGauge';
import { BlastRadiusGraph } from './components/BlastRadiusGraph';
import { FindingCard } from './components/FindingCard';

const PRESET_BADGE_STYLES = {
  danger: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  warning: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  safe: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
};

export function App() {
  const [rawInput, setRawInput] = useState<string>(CONFIG_PRESETS[0].content);
  const [activePresetId, setActivePresetId] = useState<string | null>(CONFIG_PRESETS[0].id);
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [nodeFindingFilter, setNodeFindingFilter] = useState<string[]>([]);
  const [copiedFull, setCopiedFull] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const auditResult = useMemo(() => auditConfiguration(rawInput), [rawInput]);

  const handleSelectPreset = (presetId: string) => {
    const preset = CONFIG_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setRawInput(preset.content);
    setActivePresetId(preset.id);
    setUploadedFileName(null);
    setUploadError(null);
    setSeverityFilter('all');
    setSelectedNodeId(null);
    setNodeFindingFilter([]);
  };

  const handleEditorChange = (nextVal: string) => {
    setRawInput(nextVal);
    setActivePresetId(null);
    setUploadError(null);
    setSelectedNodeId(null);
    setNodeFindingFilter([]);
  };

  const handleFileUpload = (file: File) => {
    const MAX_FILE_BYTES = 512 * 1024;
    if (file.size > MAX_FILE_BYTES) {
      setUploadError(`File "${file.name}" exceeds the 512 KB client-side analysis limit.`);
      return;
    }
    const safeName = file.name.replace(/[\u0000-\u001f\u007f<>:"/\\|?*]/g, '_').slice(0, 120);
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setRawInput(reader.result);
        setActivePresetId(null);
        setUploadedFileName(safeName);
        setUploadError(null);
        setSeverityFilter('all');
        setSelectedNodeId(null);
        setNodeFindingFilter([]);
      }
    };
    reader.onerror = () => {
      setUploadError('Unable to read the selected file locally.');
    };
    reader.readAsText(file);
  };

  const handleCopyFullHardened = async () => {
    try {
      await navigator.clipboard.writeText(auditResult.hardenedConfigJson);
      setCopiedFull(true);
      setTimeout(() => setCopiedFull(false), 2000);
    } catch {
      // Clipboard blocked
    }
  };

  const handleExportGrc = () => {
    const markdown = generateGrcMarkdown(auditResult);
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scopeguard-grc-review-${auditResult.analyzedAtIso.slice(0, 10)}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const filteredFindings = useMemo(() => {
    return auditResult.findings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) {
        return false;
      }
      if (selectedNodeId && nodeFindingFilter.length > 0 && !nodeFindingFilter.includes(f.id)) {
        return false;
      }
      return true;
    });
  }, [auditResult.findings, severityFilter, selectedNodeId, nodeFindingFilter]);

  return (
    <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100">
      {/* Top Command-Center Header */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/40 bg-gradient-to-br from-cyan-500/20 to-emerald-500/10 shadow-[0_0_20px_-4px_rgba(34,211,238,0.4)]">
              <Shield className="h-5 w-5 text-cyan-400" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white sm:text-lg">
                  ScopeGuard
                </h1>
                <span className="rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-cyan-300">
                  ScopeGuard by CyberFeed
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Zero-Trust AI Agent &amp; MCP Permission Auditor
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="hidden items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-[11px] font-medium text-emerald-300 lg:inline-flex">
              <Lock className="h-3 w-3" />
              100% Client-Side • Air-Gap Safe
            </div>

            <button
              type="button"
              onClick={handleCopyFullHardened}
              disabled={!auditResult.valid}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-emerald-500/50 hover:text-emerald-300 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {copiedFull ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                  Hardened JSON Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5 text-emerald-400" />
                  Copy Hardened Config
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleExportGrc}
              disabled={!auditResult.valid}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 shadow-sm transition-colors hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Download className="h-3.5 w-3.5" />
              Export GRC Review (.md)
            </button>
          </div>
        </div>
      </header>

      {/* Main Split Command Center */}
      <main className="mx-auto grid w-full max-w-[1600px] flex-1 grid-cols-1 gap-5 p-4 sm:p-6 lg:grid-cols-12">
        {/* LEFT PANEL: Config Input, Presets, File Upload & Syntax Editor */}
        <section className="flex flex-col gap-3 lg:col-span-5">
          {/* Presets Bar */}
          <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-3.5 shadow-lg shadow-black/20">
            <div className="mb-2.5 flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
                One-Click Audit Presets
              </div>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/90 px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/60 hover:text-cyan-300"
              >
                <Upload className="h-3.5 w-3.5" />
                Upload .json / .yaml
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.yaml,.yml,application/json,text/yaml"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) handleFileUpload(f);
                  e.target.value = '';
                }}
              />
            </div>

            <div className="grid grid-cols-1 gap-2">
              {CONFIG_PRESETS.map((preset) => {
                const isSelected = activePresetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleSelectPreset(preset.id)}
                    className={`group flex items-start justify-between gap-2 rounded-lg border p-2.5 text-left transition-all ${
                      isSelected
                        ? 'border-cyan-500/60 bg-cyan-500/10 ring-1 ring-cyan-500/20'
                        : 'border-slate-800 bg-slate-950/60 hover:border-slate-700 hover:bg-slate-900'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-100 group-hover:text-cyan-200">
                        {preset.label}
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-slate-400">
                        {preset.description}
                      </div>
                    </div>
                    <span
                      className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold ${PRESET_BADGE_STYLES[preset.badgeTone]}`}
                    >
                      {preset.badge}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Editor Header & Syntax-Highlighted Editor */}
          <div
            className="flex min-h-[460px] flex-1 flex-col rounded-xl border border-slate-800/90 bg-slate-900/70 p-3.5 shadow-lg shadow-black/20"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const f = e.dataTransfer.files?.[0];
              if (f) handleFileUpload(f);
            }}
          >
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <FileCode2 className="h-4 w-4 text-cyan-400" />
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                  Configuration Inspector
                </span>
                {uploadedFileName && (
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                    {uploadedFileName}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2">
                <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-300">
                  {auditResult.format}
                </span>
                <span className="rounded border border-slate-700/80 bg-slate-800/70 px-2 py-0.5 text-[10px] text-slate-300">
                  {auditResult.artifactLabel}
                </span>
              </div>
            </div>

            {(uploadError || (!auditResult.valid && auditResult.parseError)) && (
              <div className="mb-2.5 flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                <span>{uploadError ?? auditResult.parseError}</span>
              </div>
            )}

            <div className="min-h-[380px] flex-1">
              <CodeEditor
                value={rawInput}
                onChange={handleEditorChange}
                format={auditResult.format}
                hasError={!auditResult.valid}
              />
            </div>

            <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
              <span>Supports mcp.json, Claude/Cursor/Antigravity, Rovo/Jira YAML &amp; OpenAPI</span>
              <span>Drag &amp; drop file supported</span>
            </div>
          </div>
        </section>

        {/* RIGHT PANEL: Risk Score, Blast-Radius Graph & Actionable Findings */}
        <section className="flex flex-col gap-4 lg:col-span-7">
          <RiskGauge
            summary={auditResult.summary}
            activeSeverityFilter={severityFilter}
            onToggleSeverityFilter={setSeverityFilter}
          />

          <BlastRadiusGraph
            nodes={auditResult.graph.nodes}
            edges={auditResult.graph.edges}
            selectedNodeId={selectedNodeId}
            onSelectNode={(nodeId, relatedIds) => {
              setSelectedNodeId(nodeId);
              setNodeFindingFilter(relatedIds);
            }}
          />

          {/* Findings List */}
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                  Actionable Security Findings ({filteredFindings.length}
                  {filteredFindings.length !== auditResult.findings.length
                    ? ` of ${auditResult.findings.length}`
                    : ''}
                  )
                </h2>
                {(severityFilter !== 'all' || selectedNodeId) && (
                  <button
                    type="button"
                    onClick={() => {
                      setSeverityFilter('all');
                      setSelectedNodeId(null);
                      setNodeFindingFilter([]);
                    }}
                    className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
                  >
                    Reset Filters
                  </button>
                )}
              </div>

              <span className="text-[11px] text-slate-500">
                OWASP Agentic Top 10 (2026) • OWASP LLM (2026) • MCP Spec (2026-07-28)
              </span>
            </div>

            {auditResult.valid && auditResult.findings.length === 0 ? (
              <div className="flex flex-col items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-8 text-center">
                <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-full border border-emerald-500/40 bg-emerald-500/15">
                  <ShieldCheck className="h-6 w-6 text-emerald-400" />
                </div>
                <h3 className="text-sm font-semibold text-emerald-200">
                  Zero-Trust Least-Privilege Baseline Verified
                </h3>
                <p className="mt-1 max-w-md text-xs leading-relaxed text-slate-400">
                  No toxic tool chains, wildcard scopes, unpinned supply-chain commands, cleartext endpoints, or hardcoded credentials were found. Ready for GRC sign-off.
                </p>
              </div>
            ) : filteredFindings.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-center text-xs text-slate-400">
                No findings match the current severity or graph node filter.
              </div>
            ) : (
              <div className="space-y-3">
                {filteredFindings.map((finding) => (
                  <FindingCard key={finding.id} finding={finding} />
                ))}
              </div>
            )}
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/90 bg-slate-950/95">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs text-slate-400 sm:px-6">
          <div className="flex items-center gap-2">
            <Shield className="h-3.5 w-3.5 text-cyan-400" />
            <span className="font-medium text-slate-200">
              ScopeGuard by CyberFeed — 100% Client-Side Privacy
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-500">
            <span>Zero telemetry • Zero backend • Deterministic static evaluation in browser memory</span>
            <span className="text-slate-700">|</span>
            <a
              href="https://github.com/IHackPy/ScopeGuard"
              target="_blank"
              rel="noopener noreferrer"
              className="text-cyan-400/90 underline-offset-2 hover:text-cyan-300 hover:underline"
            >
              GitHub
            </a>
            <a
              href="https://ihackpy.github.io/CyberFeed/"
              target="_blank"
              rel="noopener noreferrer"
              className="text-cyan-400/90 underline-offset-2 hover:text-cyan-300 hover:underline"
            >
              CyberFeed
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}

export default App;
