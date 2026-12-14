import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  FileCode2,
  Lock,
  Network,
  Shield,
  ShieldCheck,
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
type ConfigSubTab = 'findings' | 'hardened';
type ArchSubTab = 'findings' | 'topology' | 'action-plan';

export function App() {
  const [mode, setMode] = useState<AuditMode>('config');
  const [configSubTab, setConfigSubTab] = useState<ConfigSubTab>('findings');
  const [archSubTab, setArchSubTab] = useState<ArchSubTab>('findings');

  // Config Audit state
  const [rawInput, setRawInput] = useState<string>(CONFIG_PRESETS[0].content);
  const [activePresetId, setActivePresetId] = useState<string>(CONFIG_PRESETS[0].id);
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [nodeFindingFilter, setNodeFindingFilter] = useState<string[]>([]);
  const [copiedFull, setCopiedFull] = useState(false);

  // Architecture Review state
  const [archInput, setArchInput] = useState<string>(ARCH_PRESETS[0].content);
  const [activeArchPresetId, setActiveArchPresetId] = useState<string>(ARCH_PRESETS[0].id);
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
      setActivePresetId('custom');
      setUploadError(null);
      setSelectedNodeId(null);
      setNodeFindingFilter([]);
    } else {
      setArchInput(nextVal);
      setActiveArchPresetId('custom');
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

      setActiveArchPresetId('custom');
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
      setUploadError(`File "${file.name}" exceeds the 512 KB client-side limit.`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setRawInput(reader.result);
        setActivePresetId('custom');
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
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (selectedNodeId && nodeFindingFilter.length > 0 && !nodeFindingFilter.includes(f.id)) return false;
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
    <div className="flex min-h-screen flex-col bg-[#09090b] text-zinc-100">
      {/* Crisp Single-Row Header */}
      <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-[#09090b]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1600px] items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-teal-500/30 bg-teal-500/10">
              <Shield className="h-4 w-4 text-teal-400" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-semibold tracking-tight text-white sm:text-[15px]">
                  ScopeGuard
                </h1>
                <span className="hidden rounded border border-white/[0.08] bg-zinc-900 px-2 py-0.5 text-[10px] font-medium text-zinc-400 sm:inline-block">
                  ScopeGuard by CyberFeed
                </span>
              </div>
              <p className="hidden truncate text-[11px] text-zinc-500 md:block">
                Zero-Trust AI Agent &amp; MCP Permission Auditor
              </p>
            </div>
          </div>

          {/* Segmented Mode Switcher */}
          <div
            role="tablist"
            aria-label="ScopeGuard Audit Modes"
            className="inline-flex shrink-0 rounded-lg border border-white/[0.08] bg-[#111114] p-0.5"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'config'}
              onClick={() => setMode('config')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                mode === 'config'
                  ? 'bg-zinc-800 text-white shadow-sm'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <FileCode2 className="h-3.5 w-3.5 text-teal-400" />
              <span>Config Audit</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'architecture'}
              onClick={() => setMode('architecture')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                mode === 'architecture'
                  ? 'bg-zinc-800 text-white shadow-sm'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Network className="h-3.5 w-3.5 text-teal-400" />
              <span>Architecture Review</span>
            </button>
          </div>

          {/* Right Actions */}
          <div className="flex shrink-0 items-center gap-2">
            <span className="hidden items-center gap-1.5 text-[11px] text-zinc-500 xl:inline-flex">
              <Lock className="h-3 w-3 text-teal-400" />
              100% Local
            </span>

            {mode === 'config' && (
              <button
                type="button"
                onClick={handleCopyFullHardened}
                disabled={!auditResult.valid}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#111114] px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-teal-500/40 hover:text-teal-300 disabled:opacity-40"
              >
                {copiedFull ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-teal-400" />
                    <span className="hidden sm:inline">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5 text-teal-400" />
                    <span className="hidden sm:inline">Copy Hardened Config</span>
                  </>
                )}
              </button>
            )}

            <button
              type="button"
              onClick={handleExportGrc}
              disabled={!isConfigValid}
              className="inline-flex items-center gap-1.5 rounded-lg bg-teal-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-teal-400 disabled:opacity-40"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{mode === 'config' ? 'Export GRC (.md)' : 'Export Report (.md)'}</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Split Workspace */}
      <main className="mx-auto grid w-full max-w-[1600px] flex-1 grid-cols-1 gap-4 p-4 sm:px-6 lg:grid-cols-12">
        {/* LEFT PANEL: Source Input (5 cols) */}
        <section className="flex min-w-0 flex-col gap-3 lg:col-span-5">
          {/* Sample Selector + Upload Toolbar */}
          <div className="flex items-center gap-2 rounded-xl border border-white/[0.08] bg-[#111114] p-2">
            <select
              aria-label={mode === 'config' ? 'Select configuration sample' : 'Select architecture sample'}
              value={mode === 'config' ? activePresetId : activeArchPresetId}
              onChange={(e) =>
                mode === 'config'
                  ? handleSelectConfigPreset(e.target.value)
                  : handleSelectArchPreset(e.target.value)
              }
              className="min-w-0 flex-1 rounded-lg border border-white/[0.08] bg-[#09090b] px-2.5 py-1.5 text-xs font-medium text-zinc-200 outline-none focus:border-teal-500/60"
            >
              {mode === 'config'
                ? CONFIG_PRESETS.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label} ({p.badge})
                    </option>
                  ))
                : ARCH_PRESETS.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label} ({p.badge})
                    </option>
                  ))}
              {(mode === 'config' ? activePresetId === 'custom' : activeArchPresetId === 'custom') && (
                <option value="custom">Custom / Uploaded Input</option>
              )}
            </select>

            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-white/[0.1] bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-teal-500/50 hover:text-teal-300"
            >
              <Upload className="h-3.5 w-3.5" />
              Upload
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

          {mode === 'architecture' && archImagePreview && (
            <VisualDiagramMapper
              imageUrl={archImagePreview.url}
              fileName={archImagePreview.fileName}
              autoExtracted={archImagePreview.autoExtracted}
              sourceLabel={archImagePreview.sourceLabel}
              onDismissImage={() => setArchImagePreview(null)}
              onApplyMermaid={(mermaidCode) => {
                setArchInput(mermaidCode);
                setActiveArchPresetId('custom');
              }}
            />
          )}

          {/* Code / Diagram Editor */}
          <div
            className="flex min-h-[500px] flex-1 flex-col rounded-xl border border-white/[0.08] bg-[#111114] p-3"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const f = e.dataTransfer.files?.[0];
              if (f) handleFileUpload(f);
            }}
          >
            <div className="mb-2 flex items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2">
                <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                  {mode === 'config' ? 'Config Input' : 'Diagram / Spec Input'}
                </span>
                {(mode === 'config' ? uploadedFileName : archUploadedName) && (
                  <span className="truncate rounded bg-zinc-800 px-2 py-0.5 font-mono text-[10px] text-teal-300">
                    {mode === 'config' ? uploadedFileName : archUploadedName}
                  </span>
                )}
              </div>
              <span className="rounded border border-white/[0.08] bg-[#09090b] px-2 py-0.5 font-mono text-[10px] uppercase text-zinc-400">
                {mode === 'config' ? auditResult.format : archResult.format}
              </span>
            </div>

            {mode === 'config'
              ? (uploadError || (!auditResult.valid && auditResult.parseError)) && (
                  <div className="mb-2 flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                    <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                    <span>{uploadError ?? auditResult.parseError}</span>
                  </div>
                )
              : (archUploadError || (!archResult.valid && archResult.parseError)) && (
                  <div className="mb-2 flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                    <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                    <span>{archUploadError ?? archResult.parseError}</span>
                  </div>
                )}

            <div className="min-h-[420px] flex-1">
              <CodeEditor
                value={mode === 'config' ? rawInput : archInput}
                onChange={handleEditorChange}
                format={mode === 'config' ? auditResult.format : archResult.format}
                hasError={mode === 'config' ? !auditResult.valid : !archResult.valid}
              />
            </div>

            <div className="mt-2 text-[11px] text-zinc-500">
              {mode === 'config'
                ? 'Paste or drop mcp.json, agent YAML, or OpenAPI specs.'
                : 'Paste or drop Mermaid (.mmd), Markdown, YAML/JSON, .svg, .drawio, .excalidraw, or .png/.jpg.'}
            </div>
          </div>
        </section>

        {/* RIGHT PANEL: Executive Audit Workspace (7 cols) */}
        {mode === 'config' ? (
          <section className="flex min-w-0 flex-col gap-3 lg:col-span-7">
            <RiskGauge
              summary={auditResult.summary}
              activeSeverityFilter={severityFilter}
              onToggleSeverityFilter={setSeverityFilter}
            />

            {/* Config Sub-Tabs */}
            <div className="flex items-center justify-between border-b border-white/[0.08] pb-1.5">
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setConfigSubTab('findings')}
                  className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                    configSubTab === 'findings'
                      ? 'bg-zinc-800 text-white'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Overview &amp; Findings ({filteredFindings.length})
                </button>
                <button
                  type="button"
                  onClick={() => setConfigSubTab('hardened')}
                  className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                    configSubTab === 'hardened'
                      ? 'bg-zinc-800 text-white'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Hardened Baseline JSON
                </button>
              </div>
              {(severityFilter !== 'all' || selectedNodeId) && (
                <button
                  type="button"
                  onClick={() => {
                    setSeverityFilter('all');
                    setSelectedNodeId(null);
                    setNodeFindingFilter([]);
                  }}
                  className="rounded border border-white/[0.1] bg-zinc-900 px-2 py-0.5 text-[10px] text-zinc-300 hover:text-teal-300"
                >
                  Reset Filters
                </button>
              )}
            </div>

            {configSubTab === 'findings' ? (
              <>
                <BlastRadiusGraph
                  nodes={auditResult.graph.nodes}
                  edges={auditResult.graph.edges}
                  selectedNodeId={selectedNodeId}
                  onSelectNode={(nodeId, relatedIds) => {
                    setSelectedNodeId(nodeId);
                    setNodeFindingFilter(relatedIds);
                  }}
                />

                {auditResult.valid && auditResult.findings.length === 0 ? (
                  <div className="flex items-center gap-3 rounded-xl border border-teal-500/25 bg-teal-500/[0.06] p-4">
                    <ShieldCheck className="h-5 w-5 shrink-0 text-teal-400" />
                    <div>
                      <div className="text-xs font-semibold text-teal-200">
                        Zero-Trust Least-Privilege Baseline Verified
                      </div>
                      <div className="text-[11px] text-zinc-400">
                        No toxic tool chains, wildcard scopes, unpinned packages, or exposed secrets detected.
                      </div>
                    </div>
                  </div>
                ) : filteredFindings.length === 0 ? (
                  <div className="rounded-xl border border-white/[0.07] bg-[#111114] p-4 text-center text-xs text-zinc-400">
                    No findings match the active filter.
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {filteredFindings.map((finding) => (
                      <FindingCard key={finding.id} finding={finding} />
                    ))}
                  </div>
                )}
              </>
            ) : (
              <div className="rounded-xl border border-white/[0.08] bg-[#111114] p-4">
                <div className="mb-3 flex items-center justify-between">
                  <span className="text-xs font-semibold text-zinc-200">
                    Auto-Generated Least-Privilege Configuration
                  </span>
                  <button
                    type="button"
                    onClick={handleCopyFullHardened}
                    className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-zinc-900 px-2.5 py-1 text-xs font-medium text-teal-300 hover:border-teal-500/40"
                  >
                    {copiedFull ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedFull ? 'Copied' : 'Copy JSON'}
                  </button>
                </div>
                <pre className="max-h-[540px] overflow-auto rounded-lg border border-white/[0.06] bg-[#060608] p-4 font-mono text-xs leading-relaxed text-teal-300">
                  {auditResult.hardenedConfigJson}
                </pre>
              </div>
            )}
          </section>
        ) : (
          <section className="flex min-w-0 flex-col gap-3 lg:col-span-7">
            <RiskGauge
              summary={archSummaryAdapter}
              activeSeverityFilter={archSeverityFilter}
              onToggleSeverityFilter={setArchSeverityFilter}
              verdict={archResult.valid ? archResult.verdict : undefined}
            />

            <MaestroHeatmap
              layers={archResult.maestroLayers}
              strideCounts={archResult.summary.strideCounts}
              activeLayerFilter={maestroFilter}
              activeStrideFilter={strideFilter}
              onSelectLayer={setMaestroFilter}
              onSelectStride={setStrideFilter}
            />

            {/* Spacious 3-Tab Workspace */}
            <div className="flex items-center justify-between border-b border-white/[0.08] pb-1.5">
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setArchSubTab('findings')}
                  className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                    archSubTab === 'findings'
                      ? 'bg-zinc-800 text-white'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Findings ({filteredArchFindings.length})
                </button>
                <button
                  type="button"
                  onClick={() => setArchSubTab('topology')}
                  className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                    archSubTab === 'topology'
                      ? 'bg-zinc-800 text-white'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Topology Map ({archResult.nodes.length})
                </button>
                <button
                  type="button"
                  onClick={() => setArchSubTab('action-plan')}
                  className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                    archSubTab === 'action-plan'
                      ? 'bg-zinc-800 text-white'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Verdict &amp; Flows ({archResult.flows.length})
                </button>
              </div>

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
                  className="rounded border border-white/[0.1] bg-zinc-900 px-2 py-0.5 text-[10px] text-zinc-300 hover:text-teal-300"
                >
                  Reset Filters
                </button>
              )}
            </div>

            {archSubTab === 'findings' ? (
              <>
                {archResult.valid && archResult.findings.length === 0 ? (
                  <div className="flex items-center gap-3 rounded-xl border border-teal-500/25 bg-teal-500/[0.06] p-4">
                    <ShieldCheck className="h-5 w-5 shrink-0 text-teal-400" />
                    <div>
                      <div className="text-xs font-semibold text-teal-200">
                        Safe to Deploy — MAESTRO + STRIDE Baseline Verified
                      </div>
                      <div className="text-[11px] text-zinc-400">
                        All 7 MAESTRO layers and cross-boundary flows passed deterministic checks.
                      </div>
                    </div>
                  </div>
                ) : filteredArchFindings.length === 0 ? (
                  <div className="rounded-xl border border-white/[0.07] bg-[#111114] p-4 text-center text-xs text-zinc-400">
                    No architecture gaps match the active filter.
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {filteredArchFindings.map((finding) => (
                      <ArchFindingCard key={finding.id} finding={finding} />
                    ))}
                  </div>
                )}
              </>
            ) : archSubTab === 'topology' ? (
              <div className="space-y-3">
                <ArchitectureGraph
                  nodes={archResult.nodes}
                  flows={archResult.flows}
                  selectedNodeId={selectedArchNodeId}
                  onSelectNode={(nodeId, relatedIds) => {
                    setSelectedArchNodeId(nodeId);
                    setArchNodeFindingFilter(relatedIds);
                  }}
                />
                {selectedArchNodeId && filteredArchFindings.length > 0 && (
                  <div className="space-y-1.5">
                    {filteredArchFindings.map((finding) => (
                      <ArchFindingCard key={finding.id} finding={finding} />
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                {archResult.valid && <VerdictBanner verdict={archResult.verdict} />}

                {archResult.flows.length > 0 && (
                  <div className="overflow-x-auto rounded-xl border border-white/[0.08] bg-[#111114]">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-white/[0.07] bg-[#0a0a0d] text-[10px] uppercase tracking-wider text-zinc-500">
                        <tr>
                          <th className="px-3.5 py-2.5">Source → Target</th>
                          <th className="px-3.5 py-2.5">Transport</th>
                          <th className="px-3.5 py-2.5">STRIDE</th>
                          <th className="px-3.5 py-2.5">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/[0.05]">
                        {archResult.flows.map((fl) => (
                          <tr key={fl.id} className="hover:bg-zinc-900/50">
                            <td className="px-3.5 py-2.5 font-medium text-zinc-200">
                              {fl.fromLabel} <span className="text-zinc-600">→</span> {fl.toLabel}
                            </td>
                            <td className="px-3.5 py-2.5 font-mono text-[11px] text-zinc-400">
                              {fl.protocol}
                            </td>
                            <td className="px-3.5 py-2.5 font-mono text-[11px]">
                              {fl.strideRisks.length > 0 ? (
                                <span className="text-rose-400">{fl.strideRisks.join(', ')}</span>
                              ) : (
                                <span className="text-teal-400">None</span>
                              )}
                            </td>
                            <td className="px-3.5 py-2.5">
                              <span
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                                  fl.status === 'critical'
                                    ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                                    : fl.status === 'warning'
                                      ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                                      : 'border-teal-500/30 bg-teal-500/10 text-teal-300'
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
                )}
              </div>
            )}
          </section>
        )}
      </main>

      {/* Clean Minimal Footer */}
      <footer className="border-t border-white/[0.07] bg-[#09090b]">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-[11px] text-zinc-500 sm:px-6">
          <span className="font-medium text-zinc-400">
            ScopeGuard by CyberFeed — 100% Client-Side Privacy
          </span>
          <div className="flex items-center gap-3">
            <span>Zero telemetry · Air-gap safe</span>
            <a
              href="https://github.com/IHackPy/ScopeGuard"
              target="_blank"
              rel="noopener noreferrer"
              className="text-teal-400/90 hover:text-teal-300 hover:underline"
            >
              GitHub
            </a>
            <a
              href="https://ihackpy.github.io/CyberFeed/"
              target="_blank"
              rel="noopener noreferrer"
              className="text-teal-400/90 hover:text-teal-300 hover:underline"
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
