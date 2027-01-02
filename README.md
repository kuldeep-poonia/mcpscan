# MCPScan

[![Go Version](https://img.shields.io/github/go-mod/go-version/kuldeep-poonia/mcpscan?style=flat-square&color=00ADD8)](https://go.dev/)
[![Latest Release](https://img.shields.io/github/v/release/kuldeep-poonia/mcpscan?style=flat-square&color=green)](https://github.com/kuldeep-poonia/mcpscan/releases)
[![License: MIT](https://img.shields.io/github/license/kuldeep-poonia/mcpscan?style=flat-square&color=blue)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/kuldeep-poonia/mcpscan?style=flat-square&color=yellow)](https://github.com/kuldeep-poonia/mcpscan/stargazers)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-kuldeep-poonia-mcpscan-349b8897/badge.svg)](https://www.tensorblock.co/mcp/servers/github-kuldeep-poonia-mcpscan-349b8897)

**Single-binary, offline, zero-telemetry MCP Security Auditor, Runtime Firewall, and Fleet Control Plane (Go)**

MCPScan discovers and audits Model Context Protocol (MCP) servers across private networks (HTTP, Streamable HTTP, and legacy HTTP+SSE transports on `/`, `/mcp`, `/sse`) and local AI developer tools (Stdio transports) without sending data to any external server.

![MCPScan Live Demo](mcpscan_demo.gif)

> [!IMPORTANT]
> **Privacy Guarantee:** MCPScan makes zero outbound telemetry calls. For local stdio configs, environment variable contents (`env` blocks) are **never stored or displayed** (only their presence is noted), and inline credentials in CLI arguments are masked before persistence.

## Quick Start (Single-Line Install & Immediate Scan)

**Linux / macOS:**
```bash
curl -fsSL https://raw.githubusercontent.com/kuldeep-poonia/mcpscan/master/install.sh | sh && mcpscan
```

**Go Install (any OS with Go 1.25+):**
```bash
go install github.com/kuldeep-poonia/mcpscan@latest && mcpscan
```

**Windows (PowerShell):**
```powershell
irm https://github.com/kuldeep-poonia/mcpscan/releases/latest/download/mcpscan-windows-amd64.exe -OutFile mcpscan.exe; .\mcpscan.exe
```

Running bare `mcpscan` with no flags immediately audits localhost HTTP/Streamable HTTP/SSE MCP ports and all supported local AI tool stdio configs.

## What's New in v2.0

- **Cross-Server Toxic Flows (`MCP006`) & Tool Shadowing (`MCP007`):** Automatically maps multi-server attack chains (Lethal Trifecta, Source→Sink exfiltration, Untrusted→CodeExec) and duplicate-name / cross-server tool shadowing risks across HTTP and stdio servers.
- **Hardened Unicode & Poisoning Defense (`MCP004`):** Detects Unicode Tag smuggling, Bidi Trojan Source overrides, and zero-width characters alongside hidden instruction tags (`<IMPORTANT>`, `<SYSTEM>`), prompt overrides, and concealment directives.
- **Legacy HTTP+SSE Discovery:** SSRF-safe probing of legacy `GET /sse` endpoints alongside Streamable HTTP (`/`, `/mcp`).
- **Lockfile Drift, Policy-as-Code & GitHub Action:** Portable `mcpscan.lock` baselines (`--write-lock`, `--lockfile`, `MCP008`), strict declarative policies (`--policy`, `POL001`–`POL009`, `MCP009`), and a composite GitHub Action ([`action.yml`](action.yml)) with native SARIF 2.1.0 upload.
- **Sandboxed Stdio Probing (`--inspect-stdio`):** Actively queries configured stdio MCP servers inside a scrubbed environment with a `0700` temp directory and shell-wrapper blocking to collect `tools/list` poisoning checks and rug-pull hashes.
- **Real-Time Runtime Firewall (`mcpscan proxy` & `mcpscan verify-audit`):** Enforces inline tool allow/deny lists (`FW001`), secret egress blocking & response redaction (`FW002`), path traversal & sibling-prefix directory jail enforcement (`FW003`), command injection blocking (`FW004`), poisoning response blocking (`FW005`), and live mid-session rug-pull blocking (`FW006`) with tamper-evident SHA-256 hash-chained JSONL audit logs.
- **Self-Hosted Fleet Control Plane (`mcpscan serve`):** Optional on-prem server backed by SQLite WAL (`0600` perms), constant-time API-key auth (`Bearer` / `X-API-Key`), executive HTML dashboard (`/`), SOC 2 / ISO 27001 / NIST AI RMF compliance report (`/compliance`), `AT_RISK` webhook alerts, and opt-in endpoint reporting (`--push`, `--push-key`).

## Verified AWS Benchmark & Head-to-Head Comparison (`v2.1.1`)

All tools were benchmarked live on isolated AWS EC2 `g4dn.2xlarge` instances (Ubuntu 24.04, NVIDIA Tesla T4 16 GB VRAM, `127.0.0.1` loopback-only). Full `v2.1.0` methodology & raw logs: [`benchmarks/v2.1.0-security-validation-report.md`](benchmarks/v2.1.0-security-validation-report.md) and [`benchmarks/v2.1.0-head-to-head-comparison.md`](benchmarks/v2.1.0-head-to-head-comparison.md). *(Previous baseline: [`benchmarks/v2.0.0-baseline.md`](benchmarks/v2.0.0-baseline.md) and [`benchmarks/v2.0.1-retest.md`](benchmarks/v2.0.1-retest.md).)*

| Scanner | Footprint | 100% Offline | DVMCP (15 Live Ports) | MCPTox 100-case Recall | Official Anthropic FPs | Full Surface (`prompts`+`resources`) & Skills | Runtime Firewall + Fleet |
|---|---|---|---|---|---|---|---|
| **MCPScan v2.1.1 (det.)** | **`14M` Go** | ✅ | `15/15` unauth `HIGH`, `94` SARIF (`0.19s`)* | **`28%` (`0.11s`)** | **`0/36`** | `21/21` (`0` FP)*; **`6/6` skill rules** (`SKILL001`–`006`, secret redacted) | ✅ (`protect` smoke `exit 0`, `proxy`, `verify-audit`, `serve`) |
| **MCPScan + local `qwen2.5:7b`** | `14M` + Ollama | ✅ (loopback) | Same + semantic pass | **`60%` (`+32pp`, `192.21s`)**† | — | Same + semantic pass | ✅ |
| Cisco `mcp-scanner` (YARA) | `424 MB` Python | ⚠️ (YARA only) | `3` unsafe (`75.88s`), no auth audit | `22%` (`5.16s`) | `0/36` | Prompts FP / resources failed | ❌ |
| Ramparts *(w/ `rules/`)* | `57M` Rust + rules | ✅ | `1` YARA hit (`12.56s`), no auth audit | `13%` (`1.74s`) | `0` tool poisoning | `4/5` (`0` FP) | ❌ |
| Snyk Agent Scan | `uvx` (56 pkgs) | ❌ (`SNYK_TOKEN`) | Auth gate (`exit 100`) | Auth gate | Auth gate | Auth gate | Cloud (`Evo`) |
| Nova Proximity v1.2.0 | `69 MB` Python | ⚠️ (rules only) | `0/15` (transport error) | `0/100` (transport error) | — | `SKILL.md` only | ❌ |
| NoFly CLI v0.3.77 | `npx` (Node) | ✅ (local mode) | Static-only | Static-only | `0` on clean rules | Strong rules/skills gate | Local `protect` / cloud |
| MCP-Shield v1.0.4 | `npx` (Node) | ⚠️ | Stdio config only | — | `1` FP (`33.07s`) | Tools only | ❌ |
| MCP-Watch | `npx` (Node) | ✅ | Source-only (`94` hits) | — | — | `0` on skills | ❌ |

*\*DVMCP (`94` SARIF) and Full Surface (`21/21`) captured on `v2.1.0`; `v2.1.1` (`a0ba26c`) re-verified on AWS for `protect --allow-dir` (`exit 0`, `--allow-root` alias `exit 0`), `SKILL006_UNSAFE_AUTO_APPROVE` (`6/6` rules, `0` secret leak), `MCPSecBench` bracketed `[important]`/`[Important]` (`3` `hidden_instruction_tag` hits + `2` `MCP007`), `MCPTox` single `100`-tool server deterministic (`11%` → `28%` in `0.11s`), and official Anthropic `36`-tool regression (`0` FPs).*  
*†Live single `100`-tool MCPTox server on Tesla T4 GPU with `8`-tool chunks and `--llm-timeout 60s` (`45` unique `llm_semantic_injection` hits); `1` of `13` chunks logged `context deadline exceeded`, and resilient partial-chunk preservation (`a0ba26c`) retained all `45` findings.*

## How MCPScan Differs from Local-Only Config Scanners

Unlike Python-based local config scanners (such as Snyk/Invariant Labs `mcp-scan`), MCPScan is a **zero-dependency Go binary** built for both **private-network CIDR shadow-MCP discovery** and **offline endpoint auditing** with embedded SQLite drift tracking and zero cloud telemetry.

## Features

### Network Discovery (HTTP, Streamable HTTP & Legacy SSE)
- **CIDR & IP Target Resolution:** Scans CIDR ranges (e.g. `192.168.1.0/24`) or explicit IP lists with a default 1,024-host safety cap.
- **RFC1918 Private Range Protection:** Restricts scanning to loopback and private RFC1918 ranges by default. Public IP scanning requires `--i-understand-the-risk`.
- **Streamable HTTP & Legacy SSE Support:** Probes `/`, `/mcp`, and `/sse` (including SSRF-safe `GET /sse` discovery) over HTTP and HTTPS, handles `text/event-stream` JSON-RPC framing, and propagates `Mcp-Session-Id` headers across `initialize` and `tools/list`.
- **3-Layer HTTP Verification:** Validates JSON-RPC 2.0 structure, MCP `protocolVersion`/`capabilities`, and `tools/list` consistency.
- **Tool Poisoning & Prompt Injection Detection:** Passively scans tool descriptions and `inputSchema` descriptions offline for hidden instruction tags (`<IMPORTANT>`, `<SYSTEM>`), Unicode Tag smuggling, Bidi Trojan Source overrides, zero-width characters, prompt overrides, concealment directives, sensitive file references (`~/.ssh`, `.env`), and exfiltration patterns.
- **Parameter-Shape Danger Detection:** Flags unconstrained string parameters matching high-risk system terms (`command`, `path`, `sql`, `script`) with a false-positive deny-list.
- **Tool-Definition Integrity Check (Rug-Pull Detection):** Computes deterministic SHA-256 digests over canonicalized tool definitions and tracks cross-scan mutations (`new`, `unchanged`, `modified`, `replaced`).
- **Single-Request Auth Audit:** Sends exactly 1 unauthenticated `tools/list` request per detected server, distinguishing HTTP 401/403 and JSON-RPC auth errors from unprotected `HIGH`-risk servers.

### Local AI Tool Discovery (Stdio Transport)
- **8 Known AI Tools + Workspace Configs:** Checks global config paths for **Claude Desktop**, **Claude Code**, **Cursor**, **Windsurf**, **Antigravity (Gemini IDE)**, **VS Code**, **Cline**, and **Zed**, plus project-level `.mcp.json`, `.cursor/mcp.json`, and `.vscode/mcp.json`.
- **3-Layer Stdio Verification & Sandboxed Probing:** 5MB-guarded JSON parsing (`mcpServers`, `servers`, `context_servers`), schema validation (excluding HTTP `serverUrl`/`url` entries to avoid double-counting), non-elevated OS process matching, and optional `--inspect-stdio` probing in a scrubbed sandbox.
- **Zero `env` Storage & Credential Masking:** Masks CLI secrets and inline tokens before persistence and never reads or stores `env` block contents.

### Local Storage, Pipe-Safe JSON & CI/CD Gates
- **Embedded SQLite Persistence:** Stores scan history with `0600` Unix permissions / Windows ACL restriction.
- **Pipe-Safe JSON Output:** Progress logs write to `stderr`, so `mcpscan scan --local --format json | jq` works cleanly.
- **CI/CD Exit Codes & Drift Control:** Use `--fail-on` (`high`, `poisoning`, `modified`, `toxic`, `shadowing`, `drift`, `policy`, or `any`) to exit with status code `2` when findings match.

## Usage Examples

```bash
# Instant local HTTP + stdio audit (zero flags needed)
mcpscan

# Scan a private subnet
mcpscan scan --target 192.168.1.0/24 --concurrency 50 --rate-limit 200 --output corp_scan.db

# Audit stdio configs with sandboxed tools/list probing and write a lockfile baseline
mcpscan scan --local --include-stdio --inspect-stdio --stdio-timeout 15s --write-lock mcpscan.lock

# Verify drift & policy compliance in CI and emit SARIF 2.1.0
mcpscan scan --local --include-stdio --lockfile mcpscan.lock --policy mcpscan.policy.json --format sarif --fail-on any > mcpscan.sarif

# Pipe structured JSON directly to jq or a SIEM
mcpscan scan --local --include-stdio --format json | jq '.summary'

# Re-render saved SQLite results offline
mcpscan report --db mcpscan.db --format table

# Wrap an MCP stdio server with the runtime firewall and hash-chained audit log
mcpscan proxy --allow-dir /workspace --audit-log mcpscan-audit.jsonl -- npx -y @modelcontextprotocol/server-filesystem /workspace

# Verify audit log integrity (exits 0 if intact, 2 if tampered)
mcpscan verify-audit --log mcpscan-audit.jsonl

# Start the self-hosted Fleet Control Plane on loopback
mcpscan serve --listen 127.0.0.1:8443 --db mcpscan-fleet.db --api-key "$MCPSCAN_API_KEY" --webhook-url "$MCPSCAN_WEBHOOK_URL"

# Opt-in push from an endpoint to the Fleet Control Plane
MCPSCAN_PUSH_KEY="$MCPSCAN_API_KEY" mcpscan scan --local --include-stdio --inspect-stdio --push http://127.0.0.1:8443
```

## CLI Flag Reference

### `mcpscan [scan]` Flags

| Flag | Default | Description |
|---|---|---|
| `--target` | `127.0.0.1` | Target IP address or CIDR subnet (e.g. `192.168.1.0/24`). |
| `--local` | `false` | Target `127.0.0.1` loopback only. |
| `--include-stdio` | `false` | Discover local stdio-transport MCP servers from AI tool and workspace configs. |
| `--inspect-stdio` | `false` | Actively probe discovered stdio MCP servers in a scrubbed sandbox for `tools/list` poisoning and rug-pull hashes. |
| `--stdio-timeout` | `5s` | Per-server timeout for `--inspect-stdio` sandboxed probing. |
| `--ports` | `3000,5000,8000,8001,8002,8080,8081,8888,9000,9090` | Port list or range (e.g. `8000-8500`). |
| `--concurrency` | `100` | Worker pool concurrency count (max `500`). |
| `--rate-limit` | `500` | Global request rate limit in req/sec (max `2000`). |
| `--timeout` | `2s` | Network socket dial and HTTP context timeout duration. |
| `--output` | `mcpscan.db` | Path to local SQLite database file. |
| `--format` | `table` | Output format (`table`, `json`, or `sarif`). |
| `--write-lock` | *(none)* | Write a portable `mcpscan.lock` baseline from this scan. |
| `--lockfile` | *(none)* | Path to committed `mcpscan.lock` baseline for drift verification (`MCP008`). |
| `--policy` | *(none)* | Path to declarative `mcpscan.policy.json` file (`POL001`–`POL009`, `MCP009`). |
| `--push` | *(none)* | Opt-in URL of a self-hosted Fleet Control Plane to push scan posture (e.g. `http://127.0.0.1:8443`). |
| `--push-key` | `$MCPSCAN_PUSH_KEY` | API key for `--push` Fleet Control Plane. |
| `--fail-on` | *(none)* | Exit with code `2` on matching findings (`high\|poisoning\|modified\|toxic\|shadowing\|drift\|policy\|any`). |
| `--i-understand-the-risk` | `false` | Required override flag to scan public IP addresses. |
| `--version` | `false` | Print MCPScan version and exit. |
| `--db` | `mcpscan.db` | Database file path for `mcpscan report`. |

### Additional Subcommands

| Command | Key Flags & Description |
|---|---|
| `mcpscan proxy` | `--allow-dir`, `--allow-tools`, `--deny-tools`, `--audit-log` (`mcpscan-audit.jsonl`), `--block-cmd-injection`, `--block-path-traversal`, `--block-poisoning`, `--block-rug-pull`, `--block-secrets`, `--redact-response-secrets` — runtime stdio firewall (`FW001`–`FW006`). |
| `mcpscan verify-audit` | `--log` (`mcpscan-audit.jsonl`) — verify SHA-256 hash-chained audit JSONL integrity (`exit 0` intact, `exit 2` tampered). |
| `mcpscan serve` | `--listen` (`127.0.0.1:8443`), `--db` (`mcpscan-fleet.db`), `--api-key` (`$MCPSCAN_API_KEY`), `--webhook-url` (`$MCPSCAN_WEBHOOK_URL`) — self-hosted Fleet Control Plane (`/`, `/compliance`, `/api/v1/fleet`, `/api/v1/ingest`, `/healthz`). |

## Building & Testing from Source

```bash
git clone https://github.com/kuldeep-poonia/mcpscan.git
cd mcpscan
go test -v -race ./...
go build -o mcpscan .
```

## License

MIT License. See [LICENSE](LICENSE) for details.
