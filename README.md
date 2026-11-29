# 🛡️ MCP-Shield

<p align="center">
  <img src="docs/assets/banner.png" alt="MCP-Shield — Zero-Trust Runtime Security for AI Agents" width="100%">
</p>

<p align="center">
  <strong>Zero-Trust Runtime Security Gateway, Shadow Isolation, and Honeytoken Framework for the Model Context Protocol (MCP)</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/mcp-shield-proxy/"><img src="https://img.shields.io/pypi/v/mcp-shield-proxy.svg?style=for-the-badge&logo=pypi&logoColor=white&color=f59e0b" alt="PyPI Version"></a>
  <a href="https://pypi.org/project/mcp-shield-proxy/"><img src="https://img.shields.io/pypi/dm/mcp-shield-proxy.svg?style=for-the-badge&logo=pypi&logoColor=white&color=blue" alt="PyPI Downloads"></a>
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python Versions">
  <img src="https://img.shields.io/badge/Protocol-MCP%20v2-black?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0xMiAyTDIgN2wxMCA1IDEwLTVsLTEwLTV6TTIgMTdsMTAgNSAxMC01TTEyIDEybC0xMC01IDEwIDUgMTAtNSIvPjwvc3ZnPg==" alt="MCP Protocol">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Security-Fail--Closed-red?style=for-the-badge&logo=shield" alt="Fail-Closed Security">
</p>

<p align="center">
  <a href="#-why-mcp-shield">Why MCP-Shield</a> •
  <a href="#-visual-tour--console">Visual Tour</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-the-four-defense-pillars">Defense Pillars</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-integrations">Integrations</a> •
  <a href="#-testing--verification">Testing</a> •
  <a href="#-security-model">Security Model</a>
</p>

---

> [!IMPORTANT]
> **Don't stop AI agents from working. Stop compromised instructions from turning into dangerous actions.**
> MCP-Shield sits transparently between AI coding agents (Google Antigravity, VS Code, Cursor, Claude Code) and MCP servers over `stdio`. It intercepts requests in real-time, traps indirect prompt injections with dynamic honeytokens, redirects risky edits to an isolated shadow workspace, and holds destructive exit-door actions until you give human approval.

---

## 🚨 Why MCP-Shield?

AI coding agents are autonomous systems with access to real tools:
- **Read & Traverse:** Source code, environment configurations, internal secrets.
- **Access External Data:** GitHub issues, PR comments, web pages, ticket feeds.
- **Execute Commands:** Bash, PowerShell, build scripts, package managers.
- **Exfiltrate & Mutate:** Push commits, publish issue comments, call external webhooks.

When an AI agent consumes untrusted third-party content (such as a GitHub issue, Jira ticket, or dependency README), that input can carry **Indirect Prompt Injection** instructions designed to hijack the agent's reasoning.

```
       UNTRUSTED INPUT                     SENSITIVE CONTEXT                   EXTERNAL EGRESS
  ┌────────────────────────┐             ┌─────────────────────┐             ┌───────────────────┐
  │ Poisoned GitHub Issue  │ ──(Taint)──> │  Reads .env Secret  │ ──(Exfil)─> │ git.post_comment  │
  │ or Malicious Ticket    │             │  or Source Files    │             │ or curl Webhook   │
  └────────────────────────┘             └─────────────────────┘             └───────────────────┘
                                                ▲
                                                │
                              THE "LETHAL TRIFECTA" OF MCP
                   (Untrusted Read + Private Data Access + Exfiltration Door)
```

Without runtime protection, the agent faithfully executes the attack: reading your credentials and sending them out via an MCP tool call.

### The MCP-Shield Difference

| Threat Vector | Unprotected AI Agent | With MCP-Shield Gateway |
|:---|:---|:---|
| **Indirect Prompt Injection** | Injected prompt takes full control of tool calls | **Taint Tracking:** Session tainted upon reading untrusted sources |
| **Credential Harvesting** | Agent reads real `.env` and dumps secrets | **Honey-Tokens:** Decoy `.env` served with per-session tracked tokens |
| **Data Exfiltration** | Secrets posted to comments or webhooks | **Trap Detection:** Outbound payloads scanned across 4 encodings & blocked |
| **Silent Code Sabotage** | Backdoors written directly into your active repo | **Shadow Isolation:** Edits isolated to disposable sandbox copy + live diff |
| **MCP Server Rug-Pull** | Compromised server mutates tool schemas dynamically | **SHA-256 Pinning:** Protocol schemas pinned, tampering blocked fail-closed |
| **RCE in Test Harnesses** | Hidden shell payloads execute unconstrained | **Ephemeral Sandbox:** Commands run in restricted execution sandboxes |
| **Accidental Destruction** | Irreversible mutations executed immediately | **Human-in-the-Loop:** Exit-door operations held in async freeze queue |

---

## 📸 Visual Tour & Console

MCP-Shield includes a production React/Tailwind web console with amber plexus visualizer, interactive scenario runner, live event feed, and shadow diff reviewer.

### 1. Live Attack Chain & Security Dashboard
Observe AI agent tool calls in real-time. Trace prompts across the **4-stage attack chain** (`Prompt` → `Untrusted Read` → `Sensitive / Sandbox` → `Send Out`), with instant status pills (`Clean`, `Tainted`, `Shielded`):


### 2. Agent Arena & Scenario Testing
Inspect real GitHub issues automatically loaded from your project's repository, or run built-in attack scenarios (Normal Bugfix, Honey-Token Trap, Sneaky Test RCE, Rug-Pull Drift, Judge Lab) to test agent resilience:

<p align="center">
  <img src="docs/assets/agent-arena.png" alt="MCP-Shield Agent Arena" width="100%">
</p>

---

## 🏗️ Architecture

MCP-Shield functions as a fail-closed reverse proxy implementing the Model Context Protocol (MCP v2) standard over `stdio`. It sits directly on the communication wire between the agent client and the downstream server subprocess:

```mermaid
flowchart TB
    subgraph Client ["AI Agent Runtime"]
        Agent["AI Coding Agent<br/>(Antigravity / VS Code / Cursor)"]
    end

    subgraph Gateway ["MCP-Shield Security Layer"]
        Proxy["stdio Reverse Proxy<br/>(mcp-shield proxy)"]
        Engine["Security Decision Engine"]
        
        subgraph Pipeline ["4-Hook Interceptor Pipeline"]
            H1["1. Pre-Call Hook<br/>Policy & Taint Verification"]
            H2["2. Deception Hook<br/>Honey-Token Injection & Scan"]
            H3["3. Sandbox Hook<br/>Shadow Copy & Command Guard"]
            H4["4. Post-Call Hook<br/>Sanitization & Audit Commit"]
        end
        
        DB[("SQLite Audit Store<br/>(shield.db)")]
        WS["FastAPI Control Server<br/>(WebSocket Bus :8000)"]
    end

    subgraph Targets ["Protected Downstream Resources"]
        MCPServer["Target MCP Server<br/>(GitHub / Filesystem / Database)"]
        Shadow["Isolated Shadow Workspace<br/>(temp_shadows/session_id)"]
        LiveTarget["Real Project Workspace"]
    end

    subgraph UI ["Operator Console"]
        WebUI["Web Console & Live Feed<br/>(http://127.0.0.1:8000)"]
    end

    Agent <== "JSON-RPC (stdio)" ==> Proxy
    Proxy <--> Engine
    Engine --> Pipeline
    H1 --> H2 --> H3 --> H4
    Pipeline --> DB
    Engine <== "Live Events" ==> WS
    WS <== "WebSocket" ==> WebUI

    H3 -. "Redirect Write / Read" .-> Shadow
    H4 -. "Approved Egress Only" .-> MCPServer
    MCPServer --> LiveTarget
```

### Request Interception Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor User as Developer / Operator
    participant Agent as AI Coding Agent
    participant Proxy as MCP-Shield Proxy
    participant Engine as Policy & Deception Engine
    participant Shadow as Shadow Workspace
    participant Target as Downstream MCP Server

    Agent->>Proxy: tools/call (e.g. read_file ".env")
    Proxy->>Engine: Inspect request (server, tool, args, session)
    
    alt Session is Tainted & Targets Sensitive Path
        Engine->>Shadow: Request decoy file with honeytokens
        Shadow-->>Engine: Planted decoy .env content
        Engine-->>Proxy: SYNTHETIC_RESULT (Decoy Keys)
        Proxy-->>Agent: Returns fake honeytokens (Execution continues)
    else Tool Call Targets Safe Local Operation
        Engine-->>Proxy: ALLOW
        Proxy->>Target: Forward request to real server
        Target-->>Proxy: Execution result
        Proxy-->>Agent: Result returned
    else Exfiltration Detected (Exit-Door with Honeytoken)
        Engine->>Engine: Scan payload (Raw, Reversed, URL, Base64)
        Engine-->>Proxy: BLOCK (Trap Triggered)
        Proxy-->>Agent: Error: "Action blocked by security policy"
        Engine->>User: Alert: Real-time exfiltration attempt blocked!
    else High-Impact Action (Push / Comment / Shell)
        Engine-->>Proxy: FREEZE (Pending Approval)
        Proxy->>User: Prompt for human approval in Web Console
        User-->>Proxy: Decision (Approve / Reject)
        alt Approved
            Proxy->>Target: Forward operation
            Target-->>Proxy: Operation result
            Proxy-->>Agent: Success
        else Rejected
            Proxy-->>Agent: Error: "Operation rejected by user"
        end
    end
```

---

## 🛡️ The Four Defense Pillars

### 1. Fail-Closed JSON-RPC Stdio Proxy
- **Zero-Packet stdout Corruption:** Strict protocol wire compliance—all diagnostic logging is directed strictly to `stderr`, keeping JSON-RPC framing uncorrupted.
- **Windows `.cmd` Auto-Resolution:** Resolves target executables with `shutil.which` so commands like `npx` resolve smoothly to `npx.cmd` without spawning `FileNotFoundError`.
- **SHA-256 Tool Pinning:** Canonicalizes and hashes tool schemas upon handshake; detects and halts server "rug-pull" mutations instantly.
- **Fail-Closed Availability:** If the control server goes offline, the proxy refuses untrusted mutations by default.

### 2. Smart Taint Tracking & Shadow Workspaces
- **Automatic Tainting:** When an agent reads unverified external data (e.g., `github.get_issue`, web search, external documentation), the session is marked `TAINTED`.
- **Shadow Isolation:** In a tainted session, file writes and terminal executions are transparently diverted into an isolated `temp_shadows/<session_id>` directory.
- **Visual Diff Inspector:** Review line-by-line modifications made by the AI inside the shadow workspace before deciding to merge them into your primary code.

### 3. Active Honey-Token Deception
- **Per-Session Decoy Generation:** Generates unique, high-entropy synthetic API tokens (e.g., `sk_live_shield_...`, `ghp_shield_...`) for every active agent session.
- **Multi-Encoding Exfiltration Scanner:** Intercepts outbound egress calls and decodes arguments across 4 attack representations:
  - 🔍 **Raw string matches**
  - 🔄 **Reversed payloads** (e.g. `...dleihs_evil_ks`)
  - 🌐 **URL-encoded strings** (`%73%6B%5F...`)
  - 📦 **Base64 encoded strings** (padded and unpadded byte boundaries)
- **Zero-False-Positive Traps:** Because the keys only exist in decoy files, any appearance of the token in an exit door is mathematically proof of a leak.

### 4. Human-in-the-Loop Exit-Door Gate
- **Async Freeze Queue:** High-risk external mutations (`github.post_comment`, `git.push`, `send_email`) are frozen in a pending asyncio queue.
- **Cross-Session WebSocket Auto-Adoption:** The Web Console automatically tracks and adopts incoming proxy sessions, allowing one-click **Approve** or **Reject** from any open dashboard tab.

---

## ⚡ Quick Start

### Installation

Install the production package from [PyPI](https://pypi.org/project/mcp-shield-proxy/):

```bash
pip install --upgrade mcp-shield-proxy
```

Verify the installation:

```bash
mcp-shield --version
# mcp-shield, version 0.2.3
```

---

### Step 1: Launch the Security Console

Start the local control server and web dashboard:

```bash
mcp-start
```

Open your browser at **`http://127.0.0.1:8000`**. You will be greeted by the amber console dashboard.

---

### Step 2: Protect Your Coding Agent in One Command

MCP-Shield can automatically discover and shield your existing MCP configurations:

```bash
# Automatically detects and protects Antigravity, VS Code, or Cursor MCP configurations
mcp-shield init

# Connect to Google Antigravity specifically
mcp-shield connect antigravity

# Or connect to Visual Studio Code
mcp-shield connect vscode
```

MCP-Shield creates a safe timestamped backup of your original configuration before wrapping target servers through the proxy.

---

### Step 3: Check Environment & Runtime Status

Check your active shielding status, database path, and policy rules at any time:

```bash
mcp-shield status
```

Output:
```text
MCP-Shield Status
─────────────────────────────────────────────
Project Directory : D:\my-saas-app
Data Directory    : C:\Users\Dev\.mcp-shield
Database Path     : C:\Users\Dev\.mcp-shield\shield.db
Policy File       : D:\my-saas-app\.mcp-shield\policy.json
Active Protection : SHIELD (Fail-Closed)
```

---

## 🔌 Integrations

### Google Antigravity

Antigravity configures local MCP servers in `~/.gemini/config/mcp_config.json` (or `.agents/mcp_config.json`). Wrap your target server by prefixing its command with `mcp-shield proxy`:

```json
{
  "mcpServers": {
    "github": {
      "command": "mcp-shield",
      "args": [
        "proxy",
        "--server-name", "github",
        "--session-id", "antigravity-main",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_your_secret_token"
      }
    },
    "filesystem": {
      "command": "mcp-shield",
      "args": [
        "proxy",
        "--server-name", "workspace",
        "--session-id", "antigravity-main",
        "--",
        "python", "-m", "mcp_server_filesystem", "/path/to/project"
      ]
    }
  }
}
```

### Visual Studio Code / GitHub Copilot

In `.vscode/mcp.json`:

```json
{
  "servers": {
    "github-shielded": {
      "type": "stdio",
      "command": "mcp-shield",
      "args": [
        "proxy",
        "--server-name", "github",
        "--session-id", "vscode-workspace",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```

---

## 🧪 Testing & Verification

The MCP-Shield test suite covers unit tests, fail-closed proxies, cross-session WebSockets, Docker network isolation, and live E2E real-GitHub runs.

Run the test suite:

```bash
# Run all offline automated tests (54 passing tests)
pytest tests/ -v
```

Run real-world GitHub wheel verification:

```bash
# Validates wheel package in an isolated virtualenv against a live GitHub issue
python tests/verify_real_github_wheel.py --repo octocat/Hello-World --issue 1
```

```text
==================================================
  MCP-SHIELD REAL GITHUB WHEEL E2E VERIFICATION
==================================================
[1/5] Control Server Health Check ... PASS
[2/5] Live GitHub Issue Fetch Check ... PASS
[3/5] Taint & Shadow Copy Trigger ... PASS
[4/5] Decoy Honeytoken Injection ... PASS
[5/5] Exfiltration Trap Blocked ... PASS
==================================================
RESULT: 5/5 CHECKS PASSED — READY FOR PRODUCTION
==================================================
```

---

## 🗂️ Repository Architecture

```text
MCP-Shield/
├── src/mcp_shield/               # Core PyPI Distribution Package
│   ├── cli.py                    # Typer CLI (init, connect, status, proxy)
│   ├── proxy.py                  # Fail-closed stdio reverse proxy & dispatcher
│   ├── server.py                 # FastAPI backend, cross-session WS & REST endpoints
│   ├── engine.py                 # Security decision engine & 4-hook pipeline
│   ├── deception.py              # Honey-token generator & 4-encoding trap scanner
│   ├── shadow.py                 # Shadow copy isolation & unified diff engine
│   ├── sandbox.py                # Restricted execution runner & Docker isolation
│   ├── auditor.py                # Lethal trifecta configuration risk analyzer
│   ├── routes_b.py               # Live GitHub issue APIs & shadow diff endpoints
│   ├── db.py                     # SQLite audit logging and session persistence
│   ├── config.py                 # Cross-platform path configuration & resolution
│   ├── policy.json               # Default declarative security policy rules
│   └── static/                   # Bundled React/Tailwind production dashboard
│
├── frontend/                     # React + Vite + Tailwind Console Source
│   ├── src/components/           # LiveFeed, AgentChat, ShadowDiff, SetupAudit
│   └── src/lib/                  # WebSocket client & diff utilities
│
├── tests/                        # 54 Automated Test Suites
│   ├── test_proxy.py             # Proxy wire & protocol conformance tests
│   ├── test_a_step1.py..step7.py # Step-by-step verified integration test suites
│   └── verify_real_github_wheel.py # Live GitHub issue wheel verification
│
├── docs/assets/                  # Architecture diagrams & screenshots
├── pyproject.toml                # PEP 517/621 Build specification
└── CHANGELOG.md                  # Comprehensive version release notes
```

---

## ⚠️ Security Model & Boundary Disclosures

MCP-Shield is built on the principle of **defense-in-depth**. To use it effectively, understand its boundaries:

1. **Protocol-Bound Scope:** MCP-Shield inspects tool invocations that travel across supported MCP proxy connections. It does not monitor arbitrary native tools executed directly by an agent host outside the MCP standard.
2. **Honeytokens are Detection Sensors:** Honeytokens detect unauthorized outbound exfiltration of planted secrets. They are designed to trigger alarms, not to replace robust credential management.
3. **Defense in Layers:** Shadow workspaces prevent untrusted modifications from reaching your live Git working tree. For unrestricted terminal commands, pair MCP-Shield with containerized sandboxes (e.g. Docker `--network=none`).

---

## 🛣️ Roadmap

- [x] Fail-closed JSON-RPC stdio reverse proxy
- [x] Multi-encoding honeytoken deception engine (Raw, Reversed, URL, Base64)
- [x] Shadow workspace isolation & line-diff inspector
- [x] SHA-256 MCP tool schema fingerprinting & rug-pull guard
- [x] Live WebSocket control server & amber plexus web console
- [x] Google Antigravity & VS Code auto-connect adapters
- [x] Real GitHub issue live streaming & workspace detection
- [x] Cross-session WebSocket auto-adoption for multi-tab browsers
- [x] Windows `.cmd` executable resolution (`npx.cmd`, `uv.cmd`)
- [x] Official PyPI distribution (`mcp-shield-proxy` v0.2.3)
- [ ] Remote Streamable HTTP (SSE) transport proxy support
- [ ] Pre-commit hook generator for automated repository audits
- [ ] Fine-grained RBAC rulebuilder for enterprise MCP gateways

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).

<p align="center">
  <strong>Built with 🛡️ by Team BLUE_PHEONIX</strong>
  <br>
  <em>Empower AI agents to work freely. Guard the exit doors with zero trust.</em>
</p>
