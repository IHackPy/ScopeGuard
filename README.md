# 🛡️ ScopeGuard *by CyberFeed*

**Zero-Trust AI Agent, MCP & Architecture Threat-Modeling Auditor — 100% Client-Side**

🌐 **Live Web App:** [https://ihackpy.github.io/ScopeGuard/](https://ihackpy.github.io/ScopeGuard/) · 📜 **License:** [Apache-2.0](LICENSE)

ScopeGuard is a zero-backend static security auditing and architecture review platform built for **AppSec engineers**, **AI/platform developers**, and **GRC assessors**. Paste or upload **MCP configurations (`mcp.json`)**, **AI Agent manifests**, **OpenAPI tool definitions**, or **system architecture diagrams** to quantify risk, visualize blast radius and trust boundaries, and export ready-to-use remediations—without sensitive enterprise configs, tokens, or diagrams ever leaving your browser.

---

## 🎯 What ScopeGuard Solves

Modern AI systems fail at the **permission and architecture boundary**, long before traditional source-code scanners look at them:

- **MCP & Agent Config Exposure:** Untrusted web/SaaS readers wired alongside shell or filesystem tools, wildcard OAuth scopes, unpinned supply-chain runners, cleartext endpoints, inline API keys, and destructive actions missing Human-in-the-Loop (HITL) approval.
- **AI Architecture & Data-Flow Gaps:** Unprotected foundation models, RAG/vector stores missing tenant isolation or poisoning defenses, missing API gateway/WAF boundaries, unauthenticated multi-agent handoffs, and absent SIEM/audit traceability.

---

## ⚡ Two Integrated Audit Modes

### 1. MCP & Agent Config Auditor
- Evaluates configurations against **OWASP Top 10 for Agentic Applications (2026)**, **OWASP Top 10 for LLMs (2026)**, **OWASP SSRF**, and **MCP Security Best Practices**.
- Produces a **0–100 Risk Score** (`Critical / High / Medium / Low`), an interactive **Blast-Radius Graph** (*Untrusted Inputs → AI Agent → Privileged Sinks*), plain-English attack scenarios, one-click **Hardened Config** JSON remediations, and downloadable **GRC Review (`.md`)** reports.

### 2. Architecture Threat Model (`MAESTRO + STRIDE`)
- Evaluates system architectures across all **7 CSA MAESTRO Layers** (*Foundation Models, Data/RAG, Agent Frameworks, Deployment & Infrastructure, Observability & HITL, Security & Compliance, Agent Ecosystem*) combined with **per-flow STRIDE trust-boundary analysis**.
- Renders an interactive **MAESTRO Readiness Heatmap**, **STRIDE Flow Breakdown**, **Trust-Boundary Data Flow Diagram**, flow assessment table, reference control patterns, and exportable **Architecture Threat Model (`.md`)** reports.

---

## 🏗️ How ScopeGuard Helps Build a Cyber-Secure AI Ecosystem

| Team / Role | Value Delivered |
| :--- | :--- |
| **AppSec & Security Engineering** | Shifts AI agent security left by catching toxic tool combinations, excessive privileges, and cross-boundary flow gaps before production rollout. |
| **AI & Platform Engineering** | Provides actionable least-privilege baselines and hardened architecture control patterns ready to copy directly into projects. |
| **GRC & Architecture Review Boards** | Standardizes agent sign-offs against OWASP, MCP, and CSA MAESTRO frameworks with downloadable Markdown review artifacts for Jira tickets. |
| **Privacy-Sensitive / Air-Gapped Teams** | Runs 100% locally in browser memory with zero backend, zero telemetry, and strict network isolation. |

---

## 📂 Supported Inputs & Built-In Presets

- **Config Audit Mode:** `mcp.json`, Claude / Cursor / Antigravity / Zed configs, Atlassian Rovo / Jira YAML manifests, and OpenAPI / Swagger specifications (JSON or YAML).
- **Architecture Review Mode:** Mermaid diagrams (`.mmd` / `.mermaid`), Markdown design docs (`.md`), Architecture YAML/JSON, Docker Compose, `.svg` / `.drawio` / `.excalidraw` diagrams, and image uploads (`.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.bmp`) with a built-in **Visual Diagram Mapper**.
- **Built-In Presets:** Includes vulnerable, over-scoped enterprise, and hardened least-privilege baseline presets across both modes for instant evaluation and demos.

---

## 🔒 Privacy & Local Execution

- **100% Client-Side:** All parsing, analysis, and visualization run locally in the browser—configurations and diagrams are never transmitted to any server.
- **Zero Hosting Cost:** Pure static application deployed via GitHub Pages.

---

## 🚀 Local Development

```bash
git clone https://github.com/IHackPy/ScopeGuard.git
cd ScopeGuard
npm install
npm run dev
```

Build for production:
```bash
npm run build
```

---

## 📄 License

ScopeGuard is open-source software licensed under the **[Apache License, Version 2.0](LICENSE)** (see [`NOTICE`](NOTICE)).

Built as part of the **[CyberFeed](https://ihackpy.github.io/CyberFeed/)** open security initiative.
