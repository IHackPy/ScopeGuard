# 🛡️ ScopeGuard *by CyberFeed*

**Zero-Trust AI Agent & MCP Permission Auditor — 100% Client-Side & Air-Gap Safe**

🌐 **Live Web App:** [https://ihackpy.github.io/ScopeGuard/](https://ihackpy.github.io/ScopeGuard/) · 📜 **License:** [Apache-2.0](LICENSE)

ScopeGuard is a deterministic, zero-backend static security analysis tool for **Model Context Protocol (`mcp.json`) configurations**, **AI Agent manifests**, and **OpenAPI tool specifications**. It enables security engineers, platform developers, and GRC teams to visualize an agent's blast radius, detect toxic tool combinations and excessive permissions, and generate least-privilege remediations—without sensitive enterprise configs or tokens ever leaving the browser.

---

## 🎯 The Problem & What Solution ScopeGuard Provides

Traditional SAST/DAST scanners inspect application source code, not the **runtime capability manifests** that wire LLMs to shells, filesystems, SaaS APIs, and external web content. As engineering teams adopt MCP servers and autonomous agents, a single misconfigured `mcp.json` or agent manifest can introduce:

- **Indirect Prompt Injection → RCE / Exfiltration:** Pairing untrusted external readers (web fetch, Jira/Slack/email readers) with high-impact sinks (shell wrappers, filesystem writes, `git push`, deploy webhooks).
- **Over-Scoped Identity & Root Mounts:** Wildcard OAuth scopes (`*`, `admin`, `write:all`), shared service accounts (`client_credentials`), and `/` or `C:\` filesystem mounts.
- **Unpinned Agentic Supply Chain Execution:** Auto-accepting mutable `@latest` packages via `npx -y`, `dlx`, `uvx`, `pipx`, or privileged Docker containers.
- **Cleartext Transport, SSRF & Missing Guardrails:** Unencrypted `http://` / `ws://` endpoints, cloud metadata SSRF targets (`169.254.169.254`), deprecated Dynamic Client Registration (`DCR`), hardcoded API tokens, and destructive actions lacking Human-in-the-Loop (HITL) approval.

**ScopeGuard solves this with an instant, zero-trust audit workflow:**
1. **Parse Locally (JSON & YAML):** Paste or upload `mcp.json`, Claude/Cursor/Antigravity/Zed configs, Atlassian Rovo/Jira YAML manifests, or OpenAPI 3.x specs.
2. **Quantify Risk (`0–100`):** Computes a deterministic **ScopeGuard Risk Score** with **Critical / High / Medium / Low** severity counters.
3. **Visualize Blast Radius:** Renders an interactive SVG graph mapping **Untrusted Inputs → AI Agent Context → Privileged Tools & Data Sinks**, highlighting toxic prompt-injection attack paths.
4. **Remediate & Export in One Click:** Generates a least-privilege **Hardened Config** JSON snippet per finding or for the full config, plus a formatted **GRC Security Review (`.md`)** ready to attach to a Jira security ticket.

---

## 🏗️ How ScopeGuard Helps Teams Build a Cyber-Secure AI Ecosystem

| Team / Role | How ScopeGuard Helps |
| :--- | :--- |
| **AppSec & Security Engineering** | Shifts agent security left—catches toxic tool chains, shell wrappers, SSRF targets, and credential leaks before MCP configs reach developer laptops or CI/CD runners. |
| **AI & Platform Engineering** | Provides concrete least-privilege baselines (pinned package versions, `--read-only` sandbox mounts, user-delegated OAuth 2.1 PKCE, explicit HITL confirmation) via one-click **Copy Hardened Config**. |
| **GRC & Security Architecture** | Standardizes AI agent sign-off using **OWASP Agentic Top 10 (2026)**, **OWASP LLM Top 10 (2026)**, and **MCP Security Best Practices (2026-07-28)** with downloadable `.md` assessment artifacts. |
| **Regulated / Air-Gapped Orgs** | Enforces strict browser-level privacy (`connect-src 'none'` CSP, zero backend, zero telemetry), allowing audits on proprietary internal manifests without data-leakage risk. |

---

## 🔍 Detection Coverage & Standards Mapping

ScopeGuard's deterministic engine ([`src/engine/scopeguardAuditor.ts`](src/engine/scopeguardAuditor.ts)) evaluates configurations against **OWASP Top 10 for Agentic Applications (2026)**, **OWASP Top 10 for LLM Applications (2026)**, **OWASP Web Top 10 (`A10` SSRF)**, and **MCP Security Best Practices (2026-07-28)**:

| Category | Standard Tags | What ScopeGuard Detects |
| :--- | :--- | :--- |
| **Toxic Tool Combinations** | `ASI01`, `ASI02`, `LLM01` | Untrusted external readers (`fetch`, web search, email/Slack/Jira/Confluence readers) sharing context with high-impact sinks (shell, FS writes, `git push`, SQL, deploy/outbound webhooks). |
| **Identity & Privilege Abuse** | `ASI03`, `LLM03` | Wildcard scopes (`*`, `admin`, `write:all`, OpenAPI `scopes` objects), root/credential mounts (`/`, `C:`, `~/.ssh`, `~/.aws`, `docker.sock`, `..`), and shared `client_credentials` service accounts. |
| **Agentic Supply Chain Risks** | `ASI04`, `LLM04` | `npx -y`, `pnpx`, `bunx`, `yarn/pnpm dlx`, `uvx`, `pipx` running unpinned/`@latest` packages (including shell-wrapped invocations), plus privileged Docker flags (`--privileged`, `--net=host`, `:latest`). |
| **Execution, Transport & SSRF** | `ASI05`, `MCP-2026`, `OWASP-A10` | OS shell wrappers (`sh`, `bash`, `cmd.exe`, `powershell`), pipe-to-shell (`curl ... \| sh`), unencrypted `http://` / `ws://` endpoints, cloud metadata SSRF (`169.254.169.254`), and deprecated Dynamic Client Registration (`DCR`). |
| **Secrets & HITL Guardrails** | `LLM08`, `ASI09` | Hardcoded API keys/tokens (`ATATT`, `sk-`, `ghp_`, `glpat-`, `AKIA`, JWTs, PEM private keys, embedded DB URL credentials) in `env`/`headers`, and destructive actions lacking explicit `requiresConfirmation` / HITL gates (including `readOnly: true` spoofing checks). |

---

## 🛡️ Security & Zero-Trust Design of ScopeGuard

ScopeGuard itself is hardened against client-side injection, parser DoS, and bypass techniques:

- **100% Client-Side Enforcement:** Strict Content Security Policy in [`index.html`](index.html) (`connect-src 'none'`, `script-src 'self'`, `style-src 'self'`, `object-src 'none'`, `form-action 'none'`).
- **Zero DOM XSS:** Syntax highlighting in [`src/components/CodeEditor.tsx`](src/components/CodeEditor.tsx) uses pure React JSX tokenization—no `dangerouslySetInnerHTML`.
- **Parser & Prototype Pollution Safety:** Uses `js-yaml` with `yaml.CORE_SCHEMA`, enforces a `512 KB` payload cap, bounds traversal depth/node count against YAML alias/JSON bombs, strips `__proto__` / `constructor` / `prototype` keys, and normalizes zero-width evasion characters.
- **Sanitized GRC Exports:** [`src/utils/grcExport.ts`](src/utils/grcExport.ts) escapes untrusted HTML/Markdown syntax and dynamically extends fenced code blocks so malicious payloads cannot break out when pasted into Jira or GitHub.

---

## 📂 Supported Configuration Formats & Built-In Presets

- **Formats:** `mcp.json` (`mcpServers`, `servers`, `context_servers`, `mcp.servers`), Claude / Cursor / Antigravity / Zed configs, Atlassian Rovo / Jira YAML manifests, and OpenAPI 3.x / Swagger specifications.
- **Included One-Click Presets:**
  1. **Preset 1 — Vulnerable Dev Coding MCP:** Combines `web-fetch`, root `/` filesystem mount, `/bin/sh` git wrapper, `npx -y @latest`, cleartext HTTP SSE, DCR, and hardcoded bearer token.
  2. **Preset 2 — Over-Scoped Enterprise Jira/Confluence Agent (YAML):** Wildcard scopes (`*`, `write:all`), shared `client_credentials` service account, hardcoded `ATATT...` token, cleartext webhooks, and unguarded destructive actions.
  3. **Preset 3 — Hardened Least-Privilege Baseline:** Pinned package versions, `--read-only` scoped workspace path, HTTPS + CIMD (`dynamicClientRegistration: false`), `${ENV_VAR}` secret references, and mandatory HITL approval (`0 / 100` Risk Score).

---

## 🚀 Local Development & Static Deployment

### Prerequisites
- **Node.js 20+** and **npm**

### Run Locally
```bash
git clone https://github.com/IHackPy/ScopeGuard.git
cd ScopeGuard
npm install
npm run dev
```

### Build & Preview Production Bundle
```bash
npm run build
npm run preview
```

### Free Zero-Backend Deployment (GitHub Pages)
Pushes to `main` automatically trigger [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml), building `./dist` and deploying the static bundle to GitHub Pages at **$0 hosting cost**.

---

## 📄 License

ScopeGuard is open-source software licensed under the **[Apache License, Version 2.0](LICENSE)** (see [`NOTICE`](NOTICE)).

Built as part of the **[CyberFeed](https://ihackpy.github.io/CyberFeed/)** open security initiative.
