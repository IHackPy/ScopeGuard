export interface ArchPreset {
  id: string;
  label: string;
  badge: string;
  badgeTone: 'danger' | 'warning' | 'safe';
  description: string;
  content: string;
}

export const ARCH_PRESETS: ArchPreset[] = [
  {
    id: 'arch-vulnerable-rag-mcp',
    label: 'Arch 1: Vulnerable Enterprise RAG + MCP System',
    badge: 'CRITICAL',
    badgeTone: 'danger',
    description: 'Mermaid DFD with public bypass, RAG poisoning, unguarded shell/DB sinks & no SIEM/OPA',
    content: `flowchart LR
  subgraph Public["Public Internet"]
    User["External User Browser"]
    Web["Untrusted Web & Email Scraper"]
  end

  subgraph AgentPlane["Internal App VPC"]
    Agent["AI Orchestrator Agent"]
    LLM["Foundation Model LLM"]
  end

  subgraph DataPlane["Production Data & Tools"]
    VectorDB["Pinecone Vector DB"]
    MCP["MCP Shell & Filesystem Server (npx -y @latest)"]
    ProdDB["Production Postgres DB"]
  end

  User -->|http://chat.corp.internal| Agent
  Web -->|raw html & emails| VectorDB
  Agent -->|unfiltered prompt| LLM
  Agent -->|query| VectorDB
  Agent -->|direct exec| MCP
  Agent -->|client_credentials| ProdDB`,
  },
  {
    id: 'arch-multiagent-finops',
    label: 'Arch 2: Multi-Agent FinOps & SaaS YAML Spec',
    badge: 'HIGH/CRIT',
    badgeTone: 'warning',
    description: 'YAML multi-agent A2A without mTLS, missing DLP/loop budget, privileged infra & cleartext flow',
    content: `name: FinOps-Autonomous-Triage-Architecture
kind: architecture
controls:
  rateLimit: false
  hitl: false
components:
  - id: employee
    label: Corporate Employee
    trustZone: public
  - id: gateway
    label: API Gateway (OAuth 2.1)
    trustZone: dmz
  - id: planner
    label: Planner Agent
    trustZone: agent-plane
  - id: executor
    label: FinOps Executor Agent
    trustZone: agent-plane
  - id: llm
    label: External SaaS LLM
    trustZone: agent-plane
  - id: mcp_billing
    label: MCP Cloud Deploy & Transfer Server
    trustZone: data-plane
    command: "npx -y @finops/mcp-deploy@latest"
  - id: postgres
    label: Billing Postgres DB
    trustZone: data-plane
flows:
  - from: employee
    to: gateway
    protocol: https
    auth: oauth2.1
  - from: gateway
    to: planner
    protocol: https
  - from: planner
    to: executor
    protocol: http
    label: A2A task delegation
  - from: planner
    to: llm
    protocol: https
  - from: executor
    to: mcp_billing
    protocol: http
  - from: executor
    to: postgres
    protocol: tls
    label: shared_service_account`,
  },
  {
    id: 'arch-zero-trust-maestro',
    label: 'Arch 3: Hardened MAESTRO + STRIDE Reference',
    badge: 'HARDENED',
    badgeTone: 'safe',
    description: 'Zero-Trust Mermaid architecture with WAF/OAuth2.1, Guardrails, DLP, RAG ACL, OPA, HITL & SIEM',
    content: `flowchart LR
  subgraph Public["Public Internet"]
    User["Authenticated Enterprise User"]
    Web["External Docs Source"]
  end

  subgraph DMZ["DMZ Perimeter"]
    Gateway["API Gateway + WAF + RateLimit"]
    Sanitizer["Content Sanitizer + Provenance Filter"]
  end

  subgraph AgentPlane["Isolated Agent & Model Plane"]
    Guardrail["Prompt Firewall + DLP PII Redaction"]
    Agent["Sandboxed Agent (Max 8 Steps + Token Budget)"]
    LLM["Enterprise LLM Endpoint"]
  end

  subgraph DataPlane["Encrypted Least-Privilege Data & Sinks"]
    VectorDB["Encrypted Vector DB (Tenant Isolation + ACL Metadata Filter)"]
    MCP["Pinned Read-Only MCP Server (@1.4.2)"]
  end

  subgraph Governance["Observability & Policy Control Plane"]
    Policy["OPA Policy Engine + HITL Approval Gate"]
    SIEM["SIEM / OpenTelemetry Immutable Audit Log"]
  end

  User -->|HTTPS + OAuth 2.1 PKCE| Gateway
  Web -->|HTTPS| Sanitizer
  Sanitizer -->|mTLS + Signed Chunks| VectorDB
  Gateway -->|mTLS + OBO JWT| Guardrail
  Guardrail -->|TLS 1.3| Agent
  Agent -->|TLS 1.3| LLM
  Agent -->|mTLS + Tenant ACL| VectorDB
  Agent -->|mTLS| Policy
  Policy -->|mTLS + HITL Approved| MCP
  Agent -->|TLS + Signed Audit Events| SIEM`,
  },
  {
    id: 'arch-enterprise-aws-eks-mcp',
    label: 'Arch 4: Cloud K8s + OIDC Enterprise MCP',
    badge: 'REVIEW',
    badgeTone: 'warning',
    description: 'Edge Gateway/WAF/LB -> K8s MCP (:8080), x-ssl-cert bypass, IdP client_id check, Search & SaaS',
    content: `flowchart LR
  subgraph Public["External MCP Clients"]
    Client["Agent Client (Streamable HTTP)"]
  end

  subgraph DMZ["Edge & Load Balancer"]
    Gateway["API Gateway (HTTPS /mcp)"]
    ALB["Load Balancer + WAF (TLS ingress)"]
  end

  subgraph AgentPlane["Kubernetes Private Subnet"]
    App["Enterprise MCP Server (port 8080, Tools only read data; only write is audit row)"]
    Auth["Auth Filter (x-ssl-cert skip token checks, client_id registered cached daily at 02:00, JWKS fetched on first use)"]
    Audit["Audit Filter"]
  end

  subgraph DataPlane["Data Layer & External SaaS"]
    PG["PostgreSQL (records & audit rows)"]
    OS["Search Index (SigV4-signed requests)"]
    SF["External SaaS API (OAuth token cached)"]
  end

  subgraph Governance["Identity & Secrets"]
    Cognito["OIDC IdP (Cognito/Okta JWKS)"]
    Secrets["Secrets Manager (certs & creds)"]
  end

  Client -->|HTTPS| Gateway
  Gateway -->|TLS ingress| ALB
  ALB -->|HTTP port 8080| Auth
  Auth -->|x-ssl-cert skip token checks| Audit
  Cognito -->|JWKS fetched on first use| Auth
  Secrets -->|TLS| App
  Audit -->|accepted call| App
  App -->|audit rows & reads| PG
  App -->|SigV4-signed requests| OS
  App -->|OAuth token cached| SF`,
  },
];
