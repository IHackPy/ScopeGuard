import type { AuditResult } from '../engine/scopeguardAuditor';
import {
  STRIDE_LABELS,
  type ArchAuditResult,
  type StrideCategory,
} from '../engine/architectureAuditor';

/**
 * Escapes untrusted input before embedding into Markdown prose or tables
 * to prevent Markdown link injection, table breakout, or HTML/XSS rendering
 * when pasted into Jira, GitHub, or GRC portals.
 */
function sanitizeMarkdownText(input: string): string {
  return input
    .replace(/[\r\n]+/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/([\\`*_{}[\]()#+\-!|])/g, '\\$1');
}

function getSafeFence(content: string): string {
  const matches = content.match(/`+/g);
  const maxRun = matches ? Math.max(...matches.map((m) => m.length)) : 0;
  return '`'.repeat(Math.max(3, maxRun + 1));
}

export function generateGrcMarkdown(result: AuditResult): string {
  const dateStr = result.analyzedAtIso.slice(0, 10);
  const { summary, findings } = result;

  const lines: string[] = [
    `# ScopeGuard Security Assessment & GRC Review (${dateStr})`,
    ``,
    `> Generated locally by **ScopeGuard by CyberFeed** (100% Client-Side Zero-Trust AI Agent & MCP Auditor)  `,
    `> Assessment Date: \`${result.analyzedAtIso}\`  `,
    `> Artifact Detected: **${sanitizeMarkdownText(result.artifactLabel)}** (\`${result.format.toUpperCase()}\`)`,
    ``,
    `---`,
    ``,
    `## 1. Executive Risk Summary`,
    ``,
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| **ScopeGuard Risk Score** | **${summary.riskScore} / 100** |`,
    `| **Security Posture** | **${summary.posture}** |`,
    `| **Critical Findings** | ${summary.counts.critical} |`,
    `| **High Findings** | ${summary.counts.high} |`,
    `| **Medium Findings** | ${summary.counts.medium} |`,
    `| **Low Findings** | ${summary.counts.low} |`,
    `| **Untrusted Input Sources** | ${summary.untrustedSourceCount} |`,
    `| **Privileged Sinks** | ${summary.privilegedSinkCount} |`,
    `| **Toxic Attack Chains** | ${summary.toxicChainCount} |`,
    ``,
    `---`,
    ``,
    `## 2. Detailed Findings & OWASP Compliance Mapping`,
    ``,
  ];

  if (findings.length === 0) {
    lines.push(
      `No security policy violations were detected against OWASP Top 10 for Agentic Applications (2026), OWASP Top 10 for LLMs (2026), or MCP Security Best Practices (2026-07-28).`,
      ``
    );
  } else {
    findings.forEach((f, idx) => {
      lines.push(
        `### ${idx + 1}. [${f.severity.toUpperCase()}] ${sanitizeMarkdownText(f.title)}`,
        `- **Rule ID:** ${sanitizeMarkdownText(f.ruleId)}`,
        `- **OWASP / Standard Tags:** ${f.owaspTags.map((t) => sanitizeMarkdownText(t)).join(', ')}`,
        `- **Affected Component:** ${sanitizeMarkdownText(f.affectedComponent)} (${sanitizeMarkdownText(f.jsonPath)})`,
        `- **Evidence:** ${sanitizeMarkdownText(f.evidence)}`,
        `- **Attack Scenario:** ${sanitizeMarkdownText(f.attackScenario)}`,
        `- **Recommended Remediation:** ${sanitizeMarkdownText(f.remediationSummary)}`,
        ``
      );
    });
  }

  const fence = getSafeFence(result.hardenedConfigJson);
  lines.push(
    `---`,
    ``,
    `## 3. Recommended Hardened Least-Privilege Configuration`,
    ``,
    `${fence}json`,
    result.hardenedConfigJson,
    fence,
    ``,
    `---`,
    ``,
    `*Prepared for AppSec / GRC Ticket Attachment — ScopeGuard by CyberFeed*`,
    ``
  );

  return lines.join('\n');
}

export function generateArchitectureGrcMarkdown(result: ArchAuditResult): string {
  const dateStr = result.analyzedAtIso.slice(0, 10);
  const { summary, verdict, maestroLayers, flows, findings } = result;

  const lines: string[] = [
    `# ScopeGuard MAESTRO + STRIDE Architecture Threat Model (${dateStr})`,
    ``,
    `> Generated locally by **ScopeGuard by CyberFeed** (100% Client-Side AI Architecture & Threat Model Reviewer)  `,
    `> Assessment Date: \`${result.analyzedAtIso}\`  `,
    `> Artifact Detected: **${sanitizeMarkdownText(result.artifactLabel)}** (\`${result.format.toUpperCase()}\`)`,
    ``,
    `---`,
    ``,
    `## 1. Architecture Verdict & Required Team Actions`,
    ``,
    `- **Verdict:** **${verdict.status.replace('_', ' ')}** — ${sanitizeMarkdownText(verdict.headline)}`,
    `- **Summary:** ${sanitizeMarkdownText(verdict.summary)}`,
    ``,
    ...(verdict.blockers.length > 0
      ? [
          `### Required Engineering Changes (Must-Fix)`,
          ...verdict.blockers.map(
            (b, i) => `${i + 1}. **[${b.severity.toUpperCase()}]** ${sanitizeMarkdownText(b.action)}`
          ),
          ``,
        ]
      : []),
    ...(verdict.recommendations.length > 0
      ? [
          `### Recommended Hardening`,
          ...verdict.recommendations.map(
            (r, i) => `${i + 1}. **[${r.severity.toUpperCase()}]** ${sanitizeMarkdownText(r.action)}`
          ),
          ``,
        ]
      : []),
    `---`,
    ``,
    `## 2. Executive Architecture Risk Summary`,
    ``,
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| **Architecture Risk Score** | **${summary.riskScore} / 100** |`,
    `| **Security Posture** | **${summary.posture}** |`,
    `| **Components / Flows** | ${summary.nodeCount} components / ${summary.flowCount} flows (${summary.crossBoundaryCount} cross-boundary) |`,
    `| **Unguarded Flows** | ${summary.unguardedFlowCount} |`,
    `| **Critical / High / Medium / Low** | ${summary.counts.critical} / ${summary.counts.high} / ${summary.counts.medium} / ${summary.counts.low} |`,
    ``,
    `---`,
    ``,
    `## 2. CSA MAESTRO 7-Layer Readiness`,
    ``,
    `| Layer | Status | Findings | Summary |`,
    `| :--- | :--- | :--- | :--- |`,
    ...maestroLayers.map(
      (l) =>
        `| **${sanitizeMarkdownText(l.name)}** | ${l.status.toUpperCase()} | ${l.findingCount} | ${sanitizeMarkdownText(l.summary)} |`
    ),
    ``,
    `---`,
    ``,
    `## 3. STRIDE Threat Breakdown`,
    ``,
    `| STRIDE Category | Findings |`,
    `| :--- | :--- |`,
    ...(Object.keys(STRIDE_LABELS) as StrideCategory[]).map(
      (c) => `| **${c} (${STRIDE_LABELS[c]})** | ${summary.strideCounts[c]} |`
    ),
    ``,
    `---`,
    ``,
    `## 4. Trust-Boundary Data Flows`,
    ``,
    `| Source | Target | Transport | Cross-Boundary | Status | STRIDE Risks |`,
    `| :--- | :--- | :--- | :--- | :--- | :--- |`,
    ...flows.map(
      (fl) =>
        `| ${sanitizeMarkdownText(fl.fromLabel)} | ${sanitizeMarkdownText(fl.toLabel)} | ${sanitizeMarkdownText(fl.protocol)} | ${fl.crossesBoundary ? 'Yes' : 'No'} | ${fl.status.toUpperCase()} | ${fl.strideRisks.join(', ') || 'None'} |`
    ),
    ``,
    `---`,
    ``,
    `## 5. Architecture Gaps & Recommended Controls`,
    ``,
  ];

  if (findings.length === 0) {
    lines.push(
      `All 7 MAESTRO layers and cross-boundary STRIDE flows passed deterministic checks.`,
      ``
    );
  } else {
    findings.forEach((f, idx) => {
      const fence = getSafeFence(f.referenceSnippet);
      lines.push(
        `### ${idx + 1}. [${f.severity.toUpperCase()}] ${sanitizeMarkdownText(f.title)}`,
        `- **MAESTRO Layer:** ${sanitizeMarkdownText(f.maestroLayerName)}`,
        `- **STRIDE:** ${f.strideTags.join(', ')} | **OWASP:** ${f.owaspTags.join(', ')}`,
        `- **Scope:** ${sanitizeMarkdownText(f.affectedTarget)}`,
        `- **Evidence:** ${sanitizeMarkdownText(f.evidence)}`,
        `- **Threat Scenario:** ${sanitizeMarkdownText(f.attackScenario)}`,
        `- **Recommended Control:** ${sanitizeMarkdownText(f.remediationSummary)}`,
        ``,
        `${fence}`,
        f.referenceSnippet,
        fence,
        ``
      );
    });
  }

  lines.push(`---`, ``, `*Prepared for Architecture Review Board (ARB) / Jira — ScopeGuard by CyberFeed*`, ``);
  return lines.join('\n');
}
