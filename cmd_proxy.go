package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/kuldeep-poonia/mcpscan/internal/proxy"
)

func runProxySubcommand(args []string) {
	proxyCmd := flag.NewFlagSet("proxy", flag.ExitOnError)
	allowTools := proxyCmd.String("allow-tools", "", "Comma-separated allowlist of permitted MCP tool names")
	denyTools := proxyCmd.String("deny-tools", "", "Comma-separated denylist of blocked MCP tool names")
	allowDir := proxyCmd.String("allow-dir", "", "Restrict absolute file path arguments to this root directory")
	allowRootAlias := proxyCmd.String("allow-root", "", "Alias for --allow-dir")
	auditLog := proxyCmd.String("audit-log", "mcpscan-audit.jsonl", "Path to tamper-evident SHA-256 hash-chained JSONL audit log")
	blockSecrets := proxyCmd.Bool("block-secrets", true, "Block credential/API-key egress in tool call arguments")
	redactResp := proxyCmd.Bool("redact-response-secrets", true, "Redact credential patterns from downstream server responses")
	blockPath := proxyCmd.Bool("block-path-traversal", true, "Block path traversal and sensitive system/credential paths")
	blockCmd := proxyCmd.Bool("block-cmd-injection", true, "Block shell command injection chains in tool arguments")
	blockPoison := proxyCmd.Bool("block-poisoning", true, "Block poisoned or Unicode-smuggled tools/list responses")
	blockRugPull := proxyCmd.Bool("block-rug-pull", true, "Block mid-session tool schema mutations (live rug-pull)")

	proxyCmd.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: mcpscan proxy [flags] -- <mcp-server-command> [args...]\n\n")
		fmt.Fprintf(os.Stderr, "Example:\n")
		fmt.Fprintf(os.Stderr, "  mcpscan proxy --allow-dir /workspace --audit-log audit.jsonl -- npx -y @modelcontextprotocol/server-filesystem /workspace\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		proxyCmd.PrintDefaults()
	}

	if err := proxyCmd.Parse(args); err != nil {
		os.Exit(1)
	}

	cmdArgs := proxyCmd.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintf(os.Stderr, "Error: missing downstream MCP server command after '--'\n")
		proxyCmd.Usage()
		os.Exit(1)
	}

	pol := proxy.FirewallPolicy{
		AllowTools:            splitCSV(*allowTools),
		DenyTools:             splitCSV(*denyTools),
		AllowedRootDir:        firstNonEmpty(*allowDir, *allowRootAlias),
		BlockSecretEgress:     *blockSecrets,
		BlockPathTraversal:    *blockPath,
		BlockCommandInjection: *blockCmd,
		BlockToolPoisoning:    *blockPoison,
		BlockLiveRugPull:      *blockRugPull,
		RedactResponseSecrets: *redactResp,
	}

	audit, err := proxy.NewAuditLogger(strings.TrimSpace(*auditLog))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Audit logger error: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = audit.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fp := proxy.NewFirewallProxy(pol, audit)
	if err := fp.RunCommand(ctx, cmdArgs[0], cmdArgs[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Proxy exited with error: %v\n", err)
		os.Exit(1)
	}
}

func runVerifyAuditSubcommand(args []string) {
	verifyCmd := flag.NewFlagSet("verify-audit", flag.ExitOnError)
	logPath := verifyCmd.String("log", "mcpscan-audit.jsonl", "Path to SHA-256 hash-chained JSONL audit log")

	if err := verifyCmd.Parse(args); err != nil {
		os.Exit(1)
	}

	count, err := proxy.VerifyAuditChain(*logPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] Audit chain verification FAILED for %s: %v\n", *logPath, err)
		os.Exit(2)
	}
	fmt.Printf("[OK] Audit chain intact: verified %d hash-chained entries in %s\n", count, *logPath)
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
