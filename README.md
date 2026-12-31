# MCPScan

[![Go Version](https://img.shields.io/github/go-mod/go-version/kuldeep-poonia/mcpscan?style=flat-square&color=00ADD8)](https://go.dev/)
[![Latest Release](https://img.shields.io/github/v/release/kuldeep-poonia/mcpscan?style=flat-square&color=green)](https://github.com/kuldeep-poonia/mcpscan/releases)
[![License: MIT](https://img.shields.io/github/license/kuldeep-poonia/mcpscan?style=flat-square&color=blue)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/kuldeep-poonia/mcpscan?style=flat-square&color=yellow)](https://github.com/kuldeep-poonia/mcpscan/stargazers)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-kuldeep-poonia-mcpscan-349b8897/badge.svg)](https://www.tensorblock.co/mcp/servers/github-kuldeep-poonia-mcpscan-349b8897)

**Single-binary, offline, zero-telemetry Shadow MCP Server Discovery, Auth Audit, and Tool Poisoning Scanner (Go)**

MCPScan discovers and audits Model Context Protocol (MCP) servers across private networks (HTTP and Streamable HTTP transports on `/`, `/mcp`, `/sse`) and local AI developer tools (Stdio transports) without sending data to any external server.

![MCPScan Live Demo](mcpscan_demo.gif)

> [!IMPORTANT]
> **Privacy Guarantee:** MCPScan makes zero outbound telemetry calls. For local stdio configs, environment variable contents (`env` blocks) are **never stored or displayed** (only their presence is noted), and inline credentials in CLI arguments are masked before persistence.

## Quick Start (Single-Line Install & Immediate Scan)

**Linux / macOS:**
```bash
curl -fsSL https://raw.githubusercontent.com/kuldeep-poonia/mcpscan/master/install.sh | sh && mcpscan
```

**Go Install (any OS with Go 1.21+):**
```bash
go install github.com/kuldeep-poonia/mcpscan@latest && mcpscan
```

**Windows (PowerShell):**
```powershell
irm https://github.com/kuldeep-poonia/mcpscan/releases/latest/download/mcpscan-windows-amd64.exe -OutFile mcpscan.exe; .\mcpscan.exe
```

Running bare `mcpscan` with no flags immediately audits localhost HTTP/Streamable HTTP MCP ports and all supported local AI tool stdio configs.

## How MCPScan Differs from Local-Only Config Scanners

Unlike Python-based local config scanners (such as Snyk/Invariant Labs `mcp-scan`), MCPScan is a **zero-dependency Go binary** built for both **private-network CIDR shadow-MCP discovery** and **offline endpoint auditing** with embedded SQLite drift tracking and zero cloud telemetry.

## Features

### Network Discovery (HTTP & Streamable HTTP)
- **CIDR & IP Target Resolution:** Scans CIDR ranges (e.g. `192.168.1.0/24`) or explicit IP lists with a default 1,024-host safety cap.
- **RFC1918 Private Range Protection:** Restricts scanning to loopback and private RFC1918 ranges by default. Public IP scanning requires `--i-understand-the-risk`.
- **Streamable HTTP & SSE Support:** Probes `/`, `/mcp`, and `/sse` over HTTP and HTTPS, handles `text/event-stream` JSON-RPC framing, and propagates `Mcp-Session-Id` headers across `initialize` and `tools/list`.
- **3-Layer HTTP Verification:** Validates JSON-RPC 2.0 structure, MCP `protocolVersion`/`capabilities`, and `tools/list` consistency.
- **Tool Poisoning & Prompt Injection Detection:** Passively scans tool descriptions and `inputSchema` descriptions offline for hidden instruction tags (`<IMPORTANT>`, `<SYSTEM>`), prompt overrides, concealment directives, sensitive file references (`~/.ssh`, `.env`), and exfiltration patterns.
- **Parameter-Shape Danger Detection:** Flags unconstrained string parameters matching high-risk system terms (`command`, `path`, `sql`, `script`) with a false-positive deny-list.
- **Tool-Definition Integrity Check (Rug-Pull Detection):** Computes deterministic SHA-256 digests over canonicalized tool definitions and tracks cross-scan mutations (`new`, `unchanged`, `modified`, `replaced`).
- **Single-Request Auth Audit:** Sends exactly 1 unauthenticated `tools/list` request per detected server, distinguishing HTTP 401/403 and JSON-RPC auth errors from unprotected `HIGH`-risk servers.

### Local AI Tool Discovery (Stdio Transport)
- **8 Known AI Tools + Workspace Configs:** Checks global config paths for **Claude Desktop**, **Claude Code**, **Cursor**, **Windsurf**, **Antigravity (Gemini IDE)**, **VS Code**, **Cline**, and **Zed**, plus project-level `.mcp.json`, `.cursor/mcp.json`, and `.vscode/mcp.json`.
- **3-Layer Stdio Verification:** 5MB-guarded JSON parsing (`mcpServers`, `servers`, `context_servers`), schema validation (excluding HTTP `serverUrl`/`url` entries to avoid double-counting), and non-elevated OS process matching.
- **Zero `env` Storage & Credential Masking:** Masks CLI secrets and inline tokens before persistence and never reads or stores `env` block contents.

### Local Storage, Pipe-Safe JSON & CI/CD Gates
- **Embedded SQLite Persistence:** Stores scan history with `0600` Unix permissions / Windows ACL restriction.
- **Pipe-Safe JSON Output:** Progress logs write to `stderr`, so `mcpscan scan --local --format json | jq` works cleanly.
- **CI/CD Exit Codes:** Use `--fail-on high`, `--fail-on poisoning`, or `--fail-on modified` to exit with status code `2` when findings match.

## Usage Examples

```bash
# Instant local HTTP + stdio audit (zero flags needed)
mcpscan

# Scan a private subnet
mcpscan scan --target 192.168.1.0/24 --concurrency 50 --rate-limit 200 --output corp_scan.db

# Pipe structured JSON directly to jq or a SIEM
mcpscan scan --local --include-stdio --format json | jq '.summary'

# Export SARIF 2.1.0 for GitHub Code Scanning / Security tab
mcpscan scan --local --include-stdio --format sarif > mcpscan.sarif

# CI/CD gate failing on HIGH risk or tool poisoning
mcpscan scan --local --include-stdio --fail-on high

# Re-render saved SQLite results offline
mcpscan report --db mcpscan.db --format table
```

## CLI Flag Reference

| Flag | Default | Description |
|---|---|---|
| `--target` | `127.0.0.1` | Target IP address or CIDR subnet (e.g. `192.168.1.0/24`). |
| `--local` | `false` | Target `127.0.0.1` loopback only. |
| `--include-stdio` | `false` | Discover local stdio-transport MCP servers from AI tool and workspace configs. |
| `--ports` | `3000,5000,8000,8001,8002,8080,8081,8888,9000,9090` | Port list or range (e.g. `8000-8500`). |
| `--concurrency` | `100` | Worker pool concurrency count (max `500`). |
| `--rate-limit` | `500` | Global request rate limit in req/sec (max `2000`). |
| `--timeout` | `2s` | Network socket dial and HTTP context timeout duration. |
| `--output` | `mcpscan.db` | Path to local SQLite database file. |
| `--format` | `table` | Output format (`table`, `json`, or `sarif`). |
| `--fail-on` | *(none)* | Exit with code `2` on matching findings (`high`, `poisoning`, `modified`). |
| `--i-understand-the-risk` | `false` | Required override flag to scan public IP addresses. |
| `--db` | `mcpscan.db` | Database file path for `mcpscan report`. |

## Building & Testing from Source

```bash
git clone https://github.com/kuldeep-poonia/mcpscan.git
cd mcpscan
go test -v -race ./...
go build -o mcpscan main.go
```

## License

MIT License. See [LICENSE](LICENSE) for details.
