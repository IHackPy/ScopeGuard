# 🛡️ ScopeGuard *by CyberFeed*

**Zero-Trust Permission & Blast-Radius Auditor for MCP Servers and AI Agents**

ScopeGuard is a 100% client-side static analysis tool built for security engineers, AppSec teams, and GRC assessors. Paste any `mcp.json`, AI agent manifest, or OpenAPI tool definition to detect toxic tool combinations, over-privileged OAuth scopes, supply-chain risks, and missing human-in-the-loop (HITL) guardrails—without your configuration ever leaving your browser.

---

### 🔍 What ScopeGuard Detects
Mapped directly to the **OWASP Top 10 for Agentic Applications (2026)**, **OWASP Top 10 for LLMs (2026)**, and **MCP Security Best Practices**:

* **Toxic Tool Chains (`ASI01` / `ASI02`):** Identifies indirect prompt-injection exfiltration paths where untrusted input tools (web fetch, email/ticket readers) sit alongside high-privilege sinks (shell execution, file writes, `git push`).
* **Excessive Agency & Wildcard Scopes (`ASI03` / `LLM03`):** Flags `*` permissions, broad filesystem mounts, and over-scoped API tokens.
* **Agentic Supply Chain Exposure (`ASI04` / `LLM04`):** Catches unpinned `@latest` execution via `npx -y` or `uvx`.
* **Unsafe Transport & Execution (`ASI05`):** Detects raw shell wrappers and unencrypted `http://` endpoints.
* **Hardcoded Secrets & Missing HITL (`LLM08` / `ASI09`):** Flags inline secrets in `env` blocks and destructive actions lacking confirmation gates.

### 🔒 Privacy & Architecture
* **Zero Backend / Zero Cost:** Pure static TypeScript + React application hosted on GitHub Pages.
* **Air-Gap Safe:** All parsing and rule evaluation happen locally in browser memory.

---

Built as part of the **[CyberFeed](https://github.com/IHackPy/CyberFeed)** open security initiative.
