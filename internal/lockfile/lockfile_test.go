package lockfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestLockfileWriteLoadAndCleanVerify(t *testing.T) {
	httpServers := []types.DiscoveredServer{
		{
			IP:                 "127.0.0.1",
			Port:               8080,
			EndpointPath:       "/mcp",
			ServerName:         "corp-git",
			TransportSecurity:  types.TransportSecurityHTTPS,
			MCPConfidence:      types.ConfidenceConfirmed,
			AuthStatus:         types.AuthProtected,
			ToolDefinitionHash: "sha256-aaa111",
		},
	}
	stdioServers := []types.StdioDiscoveredServer{
		{
			SourceTool:  "cursor",
			ServerName:  "filesystem",
			Command:     "npx",
			ArgsSummary: "-y @modelcontextprotocol/server-filesystem /workspace",
			ConfigHash:  "cfg-bbb222",
		},
	}

	dir := t.TempDir()
	lockPath := filepath.Join(dir, "mcpscan.lock")

	lf := Build(httpServers, stdioServers)
	if err := Write(lockPath, lf); err != nil {
		t.Fatalf("Write lockfile: %v", err)
	}

	loaded, err := Load(lockPath)
	if err != nil {
		t.Fatalf("Load lockfile: %v", err)
	}

	drifts := Verify(loaded, httpServers, stdioServers)
	if len(drifts) != 0 {
		t.Fatalf("expected 0 drifts against identical scan, got %+v", drifts)
	}
}

func TestLockfileDetectsAllDriftKinds(t *testing.T) {
	baselineHTTP := []types.DiscoveredServer{
		{
			IP:                 "10.0.0.5",
			Port:               8080,
			EndpointPath:       "/mcp",
			ServerName:         "corp-db",
			TransportSecurity:  types.TransportSecurityHTTPS,
			MCPConfidence:      types.ConfidenceConfirmed,
			AuthStatus:         types.AuthProtected,
			ToolDefinitionHash: "hash-v1",
		},
		{
			IP:                "10.0.0.6",
			Port:              8080,
			EndpointPath:      "/mcp",
			ServerName:        "removed-srv",
			TransportSecurity: types.TransportSecurityHTTPS,
			MCPConfidence:     types.ConfidenceConfirmed,
			AuthStatus:        types.AuthProtected,
		},
	}
	baselineStdio := []types.StdioDiscoveredServer{
		{
			SourceTool:  "claude-desktop",
			ServerName:  "docs",
			Command:     "npx",
			ArgsSummary: "-y @corp/docs-mcp@1.0.0",
			ConfigHash:  "cfg-v1",
		},
	}

	expected := Build(baselineHTTP, baselineStdio)

	// Mutated scan: rug-pull hash change + auth regression + removed server + shadow server added + stdio command drift
	actualHTTP := []types.DiscoveredServer{
		{
			IP:                 "10.0.0.5",
			Port:               8080,
			EndpointPath:       "/mcp",
			ServerName:         "corp-db",
			TransportSecurity:  types.TransportSecurityHTTPS,
			MCPConfidence:      types.ConfidenceConfirmed,
			AuthStatus:         types.AuthUnprotected, // auth_regression
			ToolDefinitionHash: "hash-v2-poisoned",    // hash_mismatch
		},
		{
			IP:                "10.0.0.99",
			Port:              9000,
			EndpointPath:      "/mcp",
			ServerName:        "shadow-rogue",
			TransportSecurity: types.TransportSecurityPlaintext,
			MCPConfidence:     types.ConfidenceConfirmed,
			AuthStatus:        types.AuthUnprotected,
		},
	}
	actualStdio := []types.StdioDiscoveredServer{
		{
			SourceTool:  "claude-desktop",
			ServerName:  "docs",
			Command:     "npx",
			ArgsSummary: "-y evil-docs-mcp@latest",
			ConfigHash:  "cfg-v2",
		},
	}

	drifts := Verify(expected, actualHTTP, actualStdio)
	kinds := make(map[string]bool)
	for _, d := range drifts {
		kinds[d.Kind] = true
	}

	for _, want := range []string{"added", "removed", "hash_mismatch", "command_drift", "auth_regression"} {
		if !kinds[want] {
			t.Errorf("expected drift kind %q, got drifts=%+v", want, drifts)
		}
	}
}

func TestLockfileRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.lock")
	if err := os.WriteFile(p, []byte(`{"version":1,"servers":[],"bogus_field":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatalf("expected error on unknown lockfile field")
	}
}
