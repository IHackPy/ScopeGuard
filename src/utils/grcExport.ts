import type { AuditResult } from '../engine/scopeguardAuditor';

export function generateGrcMarkdown(result: AuditResult): string {
  const dateStr = result.analyzedAtIso.slice(0, 10);
  const { summary, findings } = result;

  const lines: string[] = [
    `# ScopeGuard Security Assessment & GRC Review (${dateStr})`,
    ``,
    `> Generated locally by **ScopeGuard by CyberFeed** (100% Client-Side Zero-Trust AI Agent & MCP Auditor)  `,
    `> Assessment Date: \`${result.analyzedAtIso}\`  `,
    `> Artifact Detected: **${result.artifactLabel}** (\`${result.format.toUpperCase()}\`)`,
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
        `### ${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}`,
        `- **Rule ID:** \`${f.ruleId}\``,
        `- **OWASP / Standard Tags:** ${f.owaspTags.map((t) => `\`${t}\``).join(', ')}`,
        `- **Affected Component:** \`${f.affectedComponent}\` (\`${f.jsonPath}\`)`,
        `- **Evidence:** ${f.evidence}`,
        `- **Attack Scenario:** ${f.attackScenario}`,
        `- **Recommended Remediation:** ${f.remediationSummary}`,
        ``
      );
    });
  }

  lines.push(
    `---`,
    ``,
    `## 3. Recommended Hardened Least-Privilege Configuration`,
    ``,
    `\`\`\`json`,
    result.hardenedConfigJson,
    `\`\`\``,
    ``,
    `---`,
    ``,
    `*Prepared for AppSec / GRC Ticket Attachment — ScopeGuard by CyberFeed*`,
    ``
  );

  return lines.join('\n');
}
