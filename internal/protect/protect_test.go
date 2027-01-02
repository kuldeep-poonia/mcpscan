package protect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectIdempotentAndUnprotectPreservesEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	original := `{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
      "env": {
        "SECRET_API_KEY": "sk-test-must-stay-intact"
      }
    },
    "remote_docs": {
      "url": "https://mcp.example.com/mcp"
    }
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(original), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// 1. Dry-run must not modify file or create backup.
	dryRes, err := Protect(Options{
		ConfigPaths:  []string{cfgPath},
		McpscanBin:   "/usr/local/bin/mcpscan",
		AuditLogPath: "/tmp/audit.jsonl",
		DryRun:       true,
	})
	if err != nil {
		t.Fatalf("dry-run protect: %v", err)
	}
	if len(dryRes) != 1 || len(dryRes[0].Wrapped) != 1 || dryRes[0].Wrapped[0] != "filesystem" {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if _, err := os.Stat(cfgPath + ".mcpscan.bak"); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create backup file")
	}

	// 2. Real protect wraps stdio server, skips remote server, creates 0600 backup, preserves env.
	res, err := Protect(Options{
		ConfigPaths:  []string{cfgPath},
		McpscanBin:   "/usr/local/bin/mcpscan",
		AuditLogPath: "/tmp/audit.jsonl",
		AllowRoot:    "/workspace",
	})
	if err != nil {
		t.Fatalf("protect: %v", err)
	}
	if !res[0].Modified || len(res[0].Wrapped) != 1 {
		t.Fatalf("expected 1 wrapped server, got %+v", res[0])
	}
	if _, err := os.Stat(cfgPath + ".mcpscan.bak"); err != nil {
		t.Fatalf("expected backup file to exist: %v", err)
	}

	wrappedBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read wrapped config: %v", err)
	}
	var parsed map[string]map[string]struct {
		Command string            `json:"command"`
		Args    []string          `json:"args"`
		Env     map[string]string `json:"env"`
	}
	if err := json.Unmarshal(wrappedBytes, &parsed); err != nil {
		t.Fatalf("parse wrapped config: %v", err)
	}
	fsEntry := parsed["mcpServers"]["filesystem"]
	if fsEntry.Command != "/usr/local/bin/mcpscan" {
		t.Fatalf("expected mcpscan command, got %q", fsEntry.Command)
	}
	if fsEntry.Env["SECRET_API_KEY"] != "sk-test-must-stay-intact" {
		t.Fatalf("env secret was not preserved!")
	}
	joined := strings.Join(fsEntry.Args, " ")
	if !strings.Contains(joined, "proxy --audit-log /tmp/audit.jsonl --allow-root /workspace -- npx -y @modelcontextprotocol/server-filesystem /workspace") {
		t.Fatalf("unexpected wrapped args: %q", joined)
	}

	// 3. Running Protect a second time must be 100% idempotent (no double-wrapping).
	res2, err := Protect(Options{
		ConfigPaths:  []string{cfgPath},
		McpscanBin:   "/usr/local/bin/mcpscan",
		AuditLogPath: "/tmp/audit.jsonl",
	})
	if err != nil {
		t.Fatalf("second protect: %v", err)
	}
	if res2[0].Modified || len(res2[0].Wrapped) != 0 {
		t.Fatalf("expected idempotent no-op on second protect, got %+v", res2[0])
	}

	// 4. Unprotect restores exact original command, args, and env.
	unres, err := Unprotect(Options{ConfigPaths: []string{cfgPath}})
	if err != nil {
		t.Fatalf("unprotect: %v", err)
	}
	if !unres[0].Modified || len(unres[0].Unwrapped) != 1 || unres[0].Unwrapped[0] != "filesystem" {
		t.Fatalf("expected 1 unwrapped server, got %+v", unres[0])
	}

	restoredBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	var restored map[string]map[string]struct {
		Command string            `json:"command"`
		Args    []string          `json:"args"`
		Env     map[string]string `json:"env"`
	}
	if err := json.Unmarshal(restoredBytes, &restored); err != nil {
		t.Fatalf("parse restored config: %v", err)
	}
	fsRestored := restored["mcpServers"]["filesystem"]
	if fsRestored.Command != "npx" || len(fsRestored.Args) != 3 || fsRestored.Args[2] != "/workspace" {
		t.Fatalf("unexpected restored command/args: %+v", fsRestored)
	}
	if fsRestored.Env["SECRET_API_KEY"] != "sk-test-must-stay-intact" {
		t.Fatalf("env secret lost on unprotect!")
	}
}
