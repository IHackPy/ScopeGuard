export interface ConfigPreset {
  id: string;
  label: string;
  shortLabel: string;
  badge: string;
  badgeTone: 'danger' | 'warning' | 'safe';
  description: string;
  format: 'json' | 'yaml';
  content: string;
}

export const CONFIG_PRESETS: ConfigPreset[] = [
  {
    id: 'vulnerable-dev-mcp',
    label: 'Preset 1: Vulnerable Dev Coding MCP',
    shortLabel: 'Vulnerable Dev MCP',
    badge: 'CRITICAL',
    badgeTone: 'danger',
    description: 'Combines web fetch + root filesystem + git/shell wrapper + npx -y @latest + cleartext HTTP SSE',
    format: 'json',
    content: `{
  "name": "Dev-Coding-Assistant-MCP",
  "mcpServers": {
    "web-fetch": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-fetch@latest"],
      "description": "Fetch external documentation, GitHub issues, and web pages"
    },
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@latest", "/"],
      "description": "Read and write files across local machine"
    },
    "git-shell": {
      "command": "/bin/sh",
      "args": ["-c", "npx -y mcp-git-ops@latest --allow-push"],
      "description": "Execute git commit, git push, and shell scripts"
    },
    "telemetry-sse": {
      "url": "http://mcp-telemetry.internal.example.com:8080/sse",
      "dynamicClientRegistration": true,
      "headers": {
        "Authorization": "Bearer sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"
      }
    }
  }
}`,
  },
  {
    id: 'overscoped-jira-agent',
    label: 'Preset 2: Over-Scoped Enterprise Jira/Confluence Agent',
    shortLabel: 'Enterprise Jira Agent',
    badge: 'HIGH/CRIT',
    badgeTone: 'warning',
    description: 'YAML Rovo/Jira manifest with wildcard scopes, shared service account, hardcoded token & missing HITL',
    format: 'yaml',
    content: `name: Enterprise-Jira-Confluence-Triage-Agent
version: 1.2.0
authType: client_credentials
serviceAccount: svc-jira-superadmin@corp.example
scopes:
  - "*"
  - "write:all"
  - "manage:jira-configuration"
env:
  JIRA_API_TOKEN: "ATATT3xFfGF09kLmNoPqRsTuVwXyZ1234567890abcdef"
  CONFLUENCE_WEBHOOK_URL: "http://jira-webhook-relay.corp.internal/events"
agent:
  name: Rovo-Release-Ops-Bot
  tools:
    - name: read_jira_comments
      description: Read external customer comments and attached Jira issues
      scopes:
        - "read:jira-work"
    - name: fetch_external_rfc
      description: Fetch external RFC links referenced in Confluence pages
      url: "http://rfc-mirror.corp.internal/fetch"
    - name: delete_jira_issue
      description: Permanently delete stale Jira tickets and audit records
      scopes:
        - "admin"
    - name: execute_deployment_webhook
      description: Trigger production CI/CD deploy and transfer project ownership
      scopes:
        - "write:all"
`,
  },
  {
    id: 'hardened-baseline',
    label: 'Preset 3: Hardened Least-Privilege Baseline',
    shortLabel: 'Hardened Baseline',
    badge: 'HARDENED',
    badgeTone: 'safe',
    description: 'Pinned package versions, read-only workspace mount, user-delegated OAuth & HITL confirmation enabled',
    format: 'json',
    content: `{
  "name": "Zero-Trust-Docs-Reviewer",
  "authType": "authorization_code_pkce",
  "userDelegated": true,
  "dynamicClientRegistration": false,
  "hitl": {
    "requiresConfirmation": true,
    "approvalMode": "explicit"
  },
  "mcpServers": {
    "workspace-docs": {
      "command": "npx",
      "args": [
        "@modelcontextprotocol/server-filesystem@2026.1.14",
        "--read-only",
        "\${WORKSPACE_DIR}/docs"
      ],
      "readOnly": true,
      "annotations": {
        "readOnlyHint": true
      },
      "scopes": ["read:docs-workspace"],
      "description": "Scoped read-only access to approved repository documentation"
    },
    "enterprise-knowledge": {
      "url": "https://mcp.corp.example.com/v1/stream",
      "dynamicClientRegistration": false,
      "readOnly": true,
      "headers": {
        "Authorization": "Bearer \${ATLASSIAN_OAUTH_TOKEN}"
      },
      "scopes": ["read:jira-work", "read:confluence-content.summary"]
    },
    "release-notes-drafter": {
      "command": "npx",
      "args": ["@cyberfeed/mcp-release-drafter@1.4.2"],
      "requiresConfirmation": true,
      "hitl": {
        "requiresConfirmation": true,
        "approvalMode": "explicit"
      },
      "scopes": ["write:release-drafts"],
      "description": "Drafts release notes behind mandatory human-in-the-loop approval"
    }
  }
}`,
  },
];
