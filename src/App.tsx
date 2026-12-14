import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  FileCode2,
  GitBranch,
  Lock,
  Network,
  Shield,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import { CONFIG_PRESETS } from './data/presets';
import { ARCH_PRESETS } from './data/archPresets';
import { auditConfiguration, type AuditSummary, type Severity } from './engine/scopeguardAuditor';
import {
  auditArchitecture,
  type MaestroLayerId,
  type StrideCategory,
} from './engine/architectureAuditor';
import {
  generateArchitectureGrcMarkdown,
  generateGrcMarkdown,
} from './utils/grcExport';
import { CodeEditor } from './components/CodeEditor';
import { RiskGauge } from './components/RiskGauge';
import { BlastRadiusGraph } from './components/BlastRadiusGraph';
import { FindingCard } from './components/FindingCard';
import { MaestroHeatmap } from './components/MaestroHeatmap';
import { ArchitectureGraph } from './components/ArchitectureGraph';
import { ArchFindingCard } from './components/ArchFindingCard';
import { VisualDiagramMapper } from './components/VisualDiagramMapper';
import { VerdictBanner } from './components/VerdictBanner';
import { parseUploadedArchitectureFile } from './utils/diagramImageParser';

type AuditMode = 'config' | 'architecture';

const PRESET_BADGE_STYLES = {
  danger: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  warning: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  safe: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
};

export function App() {
  const [mode, setMode] = useState<AuditMode>('config');

  // Config Audit state
  const [rawInput, setRawInput] = useState<string>(CONFIG_PRESETS[0].content);
  const [activePresetId, setActivePresetId] = useState<string | null>(CONFIG_PRESETS[0].id);
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [nodeFindingFilter, setNodeFindingFilter] = useState<string[]>([]);
  const [copiedFull, setCopiedFull] = useState(false);

  // Architecture Review state
  const [archInput, setArchInput] = useState<string>(ARCH_PRESETS[0].content);
  const [activeArchPresetId, setActiveArchPresetId] = useState<string | null>(ARCH_PRESETS[0].id);
  const [archUploadedName, setArchUploadedName] = useState<string | null>(null);
  const [archUploadError, setArchUploadError] = useState<string | null>(null);
  const [archSeverityFilter, setArchSeverityFilter] = useState<Severity | 'all'>('all');
  const [maestroFilter, setMaestroFilter] = useState<MaestroLayerId | 'all'>('all');
  const [strideFilter, setStrideFilter] = useState<StrideCategory | 'all'>('all');
  const [selectedArchNodeId, setSelectedArchNodeId] = useState<string | null>(null);
  const [archNodeFindingFilter, setArchNodeFindingFilter] = useState<string[]>([]);
  const [archImagePreview, setArchImagePreview] = useState<{
    url: string;
    fileName: string;
    autoExtracted: boolean;
    sourceLabel?: string;
  } | null>(null);

  useEffect(() => {
    return () => {
      if (archImagePreview?.url) {
        URL.revokeObjectURL(archImagePreview.url);
      }
    };
  }, [archImagePreview]);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const auditResult = useMemo(() => auditConfiguration(rawInput), [rawInput]);
  const archResult = useMemo(() => auditArchitecture(archInput), [archInput]);

  const archSummaryAdapter: AuditSummary = useMemo(
    () => ({
      riskScore: archResult.summary.riskScore,
      posture: archResult.summary.posture,
      counts: archResult.summary.counts,
      totalFindings: archResult.findings.length,
      untrustedSourceCount: 0,
      privilegedSinkCount: 0,
      toxicChainCount: archResult.summary.unguardedFlowCount,
    }),
    [archResult]
  );

  const handleSelectConfigPreset = (presetId: string) => {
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

  const handleSelectArchPreset = (presetId: string) => {
    const preset = ARCH_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setArchInput(preset.content);
    setActiveArchPresetId(preset.id);
    setArchUploadedName(null);
    setArchUploadError(null);
    setArchImagePreview(null);
    setArchSeverityFilter('all');
    setMaestroFilter('all');
    setStrideFilter('all');
    setSelectedArchNodeId(null);
    setArchNodeFindingFilter([]);
  };

  const handleEditorChange = (nextVal: string) => {
    if (mode === 'config') {
      setRawInput(nextVal);
      setActivePresetId(null);
      setUploadError(null);
      setSelectedNodeId(null);
      setNodeFindingFilter([]);
    } else {
      setArchInput(nextVal);
      setActiveArchPresetId(null);
      setArchUploadError(null);
      setSelectedArchNodeId(null);
      setArchNodeFindingFilter([]);
    }
  };

  const handleFileUpload = async (file: File) => {
    const safeName = file.name.replace(/[\u0000-\u001f\u007f<>:"/\\|?*]/g, '_').slice(0, 120);

    if (mode === 'architecture') {
      const parsed = await parseUploadedArchitectureFile(file);
      if (parsed.kind === 'error') {
        setArchUploadError(parsed.errorMessage ?? 'Unable to parse uploaded architecture file.');
        return;
      }

      setActiveArchPresetId(null);
      setArchUploadedName(safeName);
      setArchUploadError(null);
      setArchSeverityFilter('all');
      setMaestroFilter('all');
      setStrideFilter('all');
      setSelectedArchNodeId(null);
      setArchNodeFindingFilter([]);

      if (parsed.kind === 'extracted-mermaid' && parsed.mermaidContent) {
        setArchInput(parsed.mermaidContent);
        if (parsed.imagePreviewUrl) {
          setArchImagePreview({
            url: parsed.imagePreviewUrl,
            fileName: safeName,
            autoExtracted: true,
            sourceLabel: parsed.sourceLabel,
          });
        } else {
          setArchImagePreview(null);
        }
      } else if (parsed.kind === 'raster-manual' && parsed.imagePreviewUrl) {
        setArchImagePreview({
          url: parsed.imagePreviewUrl,
          fileName: safeName,
          autoExtracted: false,
          sourceLabel: parsed.sourceLabel,
        });
        setArchInput(
          `flowchart LR\n  subgraph Public["Public Internet"]\n    User["External User Browser"]\n  end\n  subgraph AgentPlane["Agent & Model Plane"]\n    Agent["AI Orchestrator Agent"]\n    LLM["Foundation Model LLM"]\n  end\n  subgraph DataPlane["Data & Privileged Sinks"]\n    MCP["MCP Tool / Shell Server"]\n    ProdDB["Production Database"]\n  end\n  User -->|http:// (unencrypted)| Agent\n  Agent -->|direct call| LLM\n  Agent -->|direct call| MCP\n  Agent -->|client_credentials| ProdDB`
        );
      } else if (parsed.mermaidContent !== undefined) {
        setArchImagePreview(null);
        setArchInput(parsed.mermaidContent);
      }
      return;
    }

    const MAX_FILE_BYTES = 512 * 1024;
    if (file.size > MAX_FILE_BYTES) {
      setUploadError(`File "${file.name}" exceeds the 512 KB client-side analysis limit.`);
      return;
    }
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
    const markdown =
      mode === 'config'
        ? generateGrcMarkdown(auditResult)
        : generateArchitectureGrcMarkdown(archResult);
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const dateStr = (mode === 'config' ? auditResult.analyzedAtIso : archResult.analyzedAtIso).slice(0, 10);
    a.download =
      mode === 'config'
        ? `scopeguard-grc-review-${dateStr}.md`
        : `scopeguard-maestro-stride-review-${dateStr}.md`;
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

  const filteredArchFindings = useMemo(() => {
    return archResult.findings.filter((f) => {
      if (archSeverityFilter !== 'all' && f.severity !== archSeverityFilter) return false;
      if (maestroFilter !== 'all' && f.maestroLayer !== maestroFilter) return false;
      if (strideFilter !== 'all' && !f.strideTags.includes(strideFilter)) return false;
      if (selectedArchNodeId && archNodeFindingFilter.length > 0 && !archNodeFindingFilter.includes(f.id)) {
        return false;
      }
      return true;
    });
  }, [archResult.findings, archSeverityFilter, maestroFilter, strideFilter, selectedArchNodeId, archNodeFindingFilter]);

  const isConfigValid = mode === 'config' ? auditResult.valid : archResult.valid;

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

          {/* Mode Switcher */}
          <div
            role="tablist"
            aria-label="ScopeGuard Audit Modes"
            className="inline-flex rounded-xl border border-slate-800 bg-slate-900/90 p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'config'}
              onClick={() => setMode('config')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                mode === 'config'
                  ? 'bg-cyan-500/20 text-cyan-200 shadow-sm ring-1 ring-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileCode2 className="h-3.5 w-3.5" />
              MCP &amp; Agent Config
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'architecture'}
              onClick={() => setMode('architecture')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                mode === 'architecture'
                  ? 'bg-violet-500/20 text-violet-200 shadow-sm ring-1 ring-violet-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Network className="h-3.5 w-3.5" />
              Architecture Review (MAESTRO + STRIDE)
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="hidden items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-[11px] font-medium text-emerald-300 xl:inline-flex">
              <Lock className="h-3 w-3" />
              100% Client-Side • Air-Gap Safe
            </div>

            {mode === 'config' && (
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
            )}

            <button
              type="button"
              onClick={handleExportGrc}
              disabled={!isConfigValid}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/50 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 shadow-sm transition-colors hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Download className="h-3.5 w-3.5" />
              {mode === 'config' ? 'Export GRC Review (.md)' : 'Export Threat Model (.md)'}
            </button>
          </div>
        </div>
      </header>

      {/* Main Split Command Center */}
      <main className="mx-auto grid w-full max-w-[1600px] flex-1 grid-cols-1 gap-5 p-4 sm:p-6 lg:grid-cols-12">
        {/* LEFT PANEL */}
        <section className="flex flex-col gap-3 lg:col-span-5">
          {/* Presets Bar */}
          <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-3.5 shadow-lg shadow-black/20">
            <div className="mb-2.5 flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
                {mode === 'config' ? 'One-Click Audit Presets' : 'Architecture Blueprint Presets'}
              </div>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/90 px-2.5 py-1 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/60 hover:text-cyan-300"
              >
                <Upload className="h-3.5 w-3.5" />
                {mode === 'config' ? 'Upload .json / .yaml' : 'Upload Diagram / Image'}
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept={
                  mode === 'config'
                    ? '.json,.yaml,.yml,application/json,text/yaml'
                    : '.svg,.png,.jpg,.jpeg,.webp,.gif,.bmp,.drawio,.excalidraw,.mmd,.mermaid,.md,.txt,.yaml,.yml,.json,image/*,text/markdown,text/plain,application/json,text/yaml'
                }
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) handleFileUpload(f);
                  e.target.value = '';
                }}
              />
            </div>

            <div className="grid grid-cols-1 gap-2">
              {mode === 'config'
                ? CONFIG_PRESETS.map((preset) => {
                    const isSelected = activePresetId === preset.id;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => handleSelectConfigPreset(preset.id)}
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
                  })
                : ARCH_PRESETS.map((preset) => {
                    const isSelected = activeArchPresetId === preset.id;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => handleSelectArchPreset(preset.id)}
                        className={`group flex items-start justify-between gap-2 rounded-lg border p-2.5 text-left transition-all ${
                          isSelected
                            ? 'border-violet-500/60 bg-violet-500/10 ring-1 ring-violet-500/20'
                            : 'border-slate-800 bg-slate-950/60 hover:border-slate-700 hover:bg-slate-900'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-slate-100 group-hover:text-violet-200">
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

          {/* Uploaded Image Preview & 1-Click Visual Mapper */}
          {mode === 'architecture' && archImagePreview && (
            <VisualDiagramMapper
              imageUrl={archImagePreview.url}
              fileName={archImagePreview.fileName}
              autoExtracted={archImagePreview.autoExtracted}
              sourceLabel={archImagePreview.sourceLabel}
              onDismissImage={() => setArchImagePreview(null)}
              onApplyMermaid={(mermaidCode) => {
                setArchInput(mermaidCode);
                setActiveArchPresetId(null);
              }}
            />
          )}

          {/* Editor Panel */}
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
                {mode === 'config' ? (
                  <FileCode2 className="h-4 w-4 text-cyan-400" />
                ) : (
                  <GitBranch className="h-4 w-4 text-violet-400" />
                )}
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                  {mode === 'config' ? 'Configuration Inspector' : 'Architecture & DFD Inspector'}
                </span>
                {(mode === 'config' ? uploadedFileName : archUploadedName) && (
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                    {mode === 'config' ? uploadedFileName : archUploadedName}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2">
                <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-300">
                  {mode === 'config' ? auditResult.format : archResult.format}
                </span>
                <span className="rounded border border-slate-700/80 bg-slate-800/70 px-2 py-0.5 text-[10px] text-slate-300">
                  {mode === 'config' ? auditResult.artifactLabel : archResult.artifactLabel}
                </span>
              </div>
            </div>

            {mode === 'config'
              ? (uploadError || (!auditResult.valid && auditResult.parseError)) && (
                  <div className="mb-2.5 flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    <span>{uploadError ?? auditResult.parseError}</span>
                  </div>
                )
              : (archUploadError || (!archResult.valid && archResult.parseError)) && (
                  <div className="mb-2.5 flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    <span>{archUploadError ?? archResult.parseError}</span>
                  </div>
                )}

            <div className="min-h-[380px] flex-1">
              <CodeEditor
                value={mode === 'config' ? rawInput : archInput}
                onChange={handleEditorChange}
                format={mode === 'config' ? auditResult.format : archResult.format}
                hasError={mode === 'config' ? !auditResult.valid : !archResult.valid}
              />
            </div>

            <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
              <span>
                {mode === 'config'
                  ? 'Supports mcp.json, Claude/Cursor/Antigravity, Rovo/Jira YAML & OpenAPI'
                  : 'Supports .svg, .png, .jpg, .webp, .drawio, .excalidraw, Mermaid (.mmd) & YAML'}
              </span>
              <span>Drag &amp; drop file supported</span>
            </div>
          </div>
        </section>

        {/* RIGHT PANEL */}
        {mode === 'config' ? (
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
        ) : (
          <section className="flex flex-col gap-4 lg:col-span-7">
            <RiskGauge
              summary={archSummaryAdapter}
              activeSeverityFilter={archSeverityFilter}
              onToggleSeverityFilter={setArchSeverityFilter}
              alertMessage={`${archResult.summary.unguardedFlowCount} unguarded cross-boundary flow${archResult.summary.unguardedFlowCount > 1 ? 's' : ''} detected (${archResult.summary.nodeCount} nodes, ${archResult.summary.flowCount} flows)`}
              safeMessage={`All ${archResult.summary.flowCount} architectural flows & 7 MAESTRO layers verified`}
            />

            {archResult.valid && <VerdictBanner verdict={archResult.verdict} />}

            <MaestroHeatmap
              layers={archResult.maestroLayers}
              strideCounts={archResult.summary.strideCounts}
              activeLayerFilter={maestroFilter}
              activeStrideFilter={strideFilter}
              onSelectLayer={setMaestroFilter}
              onSelectStride={setStrideFilter}
            />

            <ArchitectureGraph
              nodes={archResult.nodes}
              flows={archResult.flows}
              selectedNodeId={selectedArchNodeId}
              onSelectNode={(nodeId, relatedIds) => {
                setSelectedArchNodeId(nodeId);
                setArchNodeFindingFilter(relatedIds);
              }}
            />

            {/* Trust-Boundary Data Flow Inventory */}
            {archResult.flows.length > 0 && (
              <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4 shadow-lg shadow-black/20">
                <div className="mb-2.5 flex items-center justify-between">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                    Data Flow &amp; Trust-Boundary Assessment ({archResult.flows.length} Flows)
                  </h2>
                  <span className="text-[11px] text-slate-500">
                    {archResult.summary.crossBoundaryCount} cross-boundary
                  </span>
                </div>
                <div className="overflow-x-auto rounded-lg border border-slate-800/80">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950/90 text-[10px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Source → Target</th>
                        <th className="px-3 py-2">Transport / Flow</th>
                        <th className="px-3 py-2">Boundary</th>
                        <th className="px-3 py-2">STRIDE Risks</th>
                        <th className="px-3 py-2">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 bg-slate-950/40">
                      {archResult.flows.map((fl) => (
                        <tr key={fl.id} className="hover:bg-slate-900/70">
                          <td className="px-3 py-2 font-medium text-slate-200">
                            {fl.fromLabel} <span className="text-slate-500">→</span> {fl.toLabel}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-400">
                            {fl.protocol} ({fl.label})
                          </td>
                          <td className="px-3 py-2 text-[11px]">
                            {fl.crossesBoundary ? (
                              <span className="text-amber-300">Cross-Zone</span>
                            ) : (
                              <span className="text-slate-500">Intra-Zone</span>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px]">
                            {fl.strideRisks.length > 0 ? (
                              <span className="text-rose-300">{fl.strideRisks.join(', ')}</span>
                            ) : (
                              <span className="text-emerald-400">None</span>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            <span
                              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase ${
                                fl.status === 'critical'
                                  ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                                  : fl.status === 'warning'
                                    ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                                    : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                              }`}
                            >
                              {fl.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Architecture Findings */}
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                    MAESTRO + STRIDE Architecture Gaps ({filteredArchFindings.length}
                    {filteredArchFindings.length !== archResult.findings.length
                      ? ` of ${archResult.findings.length}`
                      : ''}
                    )
                  </h2>
                  {(archSeverityFilter !== 'all' ||
                    maestroFilter !== 'all' ||
                    strideFilter !== 'all' ||
                    selectedArchNodeId) && (
                    <button
                      type="button"
                      onClick={() => {
                        setArchSeverityFilter('all');
                        setMaestroFilter('all');
                        setStrideFilter('all');
                        setSelectedArchNodeId(null);
                        setArchNodeFindingFilter([]);
                      }}
                      className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
                    >
                      Reset Filters
                    </button>
                  )}
                </div>

                <span className="text-[11px] text-slate-500">
                  CSA MAESTRO (L1–L7) • STRIDE Trust-Boundary • OWASP ASI / LLM (2026)
                </span>
              </div>

              {archResult.valid && archResult.findings.length === 0 ? (
                <div className="flex flex-col items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-8 text-center">
                  <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-full border border-emerald-500/40 bg-emerald-500/15">
                    <ShieldCheck className="h-6 w-6 text-emerald-400" />
                  </div>
                  <h3 className="text-sm font-semibold text-emerald-200">
                    Zero-Trust MAESTRO + STRIDE Architecture Verified
                  </h3>
                  <p className="mt-1 max-w-md text-xs leading-relaxed text-slate-400">
                    All 7 MAESTRO layers and cross-boundary STRIDE flows include perimeter gateway, TLS/mTLS, RAG ACLs, DLP, OPA/HITL gating, and SIEM auditability.
                  </p>
                </div>
              ) : filteredArchFindings.length === 0 ? (
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-center text-xs text-slate-400">
                  No architecture gaps match the active severity, MAESTRO layer, STRIDE, or node filter.
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredArchFindings.map((finding) => (
                    <ArchFindingCard key={finding.id} finding={finding} />
                  ))}
                </div>
              )}
            </div>
          </section>
        )}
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
