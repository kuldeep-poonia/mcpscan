package stdioscanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRegistry_ToolCoverage verifies that all registered AI tools are resolved for all 3 major OS platforms.
func TestRegistry_ToolCoverage(t *testing.T) {
	expectedTools := map[string]string{
		"Claude Desktop": "mcpServers",
		"Claude Code":    "mcpServers",
		"Cursor":         "mcpServers",
		"Windsurf":       "mcpServers",
		"Antigravity":    "mcpServers",
		"VS Code":        "mcpServers",
		"Cline":          "mcpServers",
		"Zed":            "context_servers",
	}
	platforms := []string{"windows", "darwin", "linux"}

	for _, osName := range platforms {
		t.Run(osName, func(t *testing.T) {
			mockEnv := func(key string) string {
				switch key {
				case "APPDATA":
					return `C:\Users\testuser\AppData\Roaming`
				case "USERPROFILE":
					return `C:\Users\testuser`
				case "HOME":
					return `/home/testuser`
				default:
					return ""
				}
			}

			resolved := ResolveConfigPaths(osName, mockEnv)
			if len(resolved) != len(expectedTools) {
				t.Fatalf("[%s] expected %d tools resolved, got %d", osName, len(expectedTools), len(resolved))
			}

			seen := make(map[string]bool)
			for _, r := range resolved {
				seen[r.ToolName] = true
				if r.Path == "" || r.Path == "." {
					t.Errorf("[%s] tool %s resolved to invalid path: %s", osName, r.ToolName, r.Path)
				}
				wantKey, ok := expectedTools[r.ToolName]
				if !ok {
					t.Errorf("[%s] unexpected tool in registry: %s", osName, r.ToolName)
					continue
				}
				if r.RootKey != wantKey {
					t.Errorf("[%s] tool %s root key mismatch: got %s, want %s", osName, r.ToolName, r.RootKey, wantKey)
				}
			}

			for tool := range expectedTools {
				if !seen[tool] {
					t.Errorf("[%s] missing expected tool in registry: %s", osName, tool)
				}
			}
		})
	}
}

func TestResolveWorkspaceConfigPaths(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, ".mcp.json"), []byte(`{
		"mcpServers": {
			"local-fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}
		}
	}`), 0600); err != nil {
		t.Fatalf("failed to write .mcp.json: %v", err)
	}

	vscodeDir := filepath.Join(tmpDir, ".vscode")
	if err := os.MkdirAll(vscodeDir, 0700); err != nil {
		t.Fatalf("failed to create .vscode dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vscodeDir, "mcp.json"), []byte(`{
		"servers": {
			"ws-db": {"command": "python3", "args": ["db_server.py"]}
		}
	}`), 0600); err != nil {
		t.Fatalf("failed to write .vscode/mcp.json: %v", err)
	}

	det := NewDetector(nil)
	found, err := det.DetectWorkspace(context.Background(), tmpDir)
	if err != nil {
		t.Fatalf("DetectWorkspace error: %v", err)
	}
	if len(found) != 2 {
		t.Fatalf("expected 2 workspace servers, got %d: %+v", len(found), found)
	}
}

func TestExpandPath_WindowsEnvironment(t *testing.T) {
	mockEnv := func(key string) string {
		if key == "APPDATA" {
			return `C:\Users\tester\AppData\Roaming`
		}
		return ""
	}

	raw := `"${APPDATA}\Claude\claude_desktop_config.json"`
	expanded := ExpandPath(raw, mockEnv)

	if !strings.Contains(expanded, `AppData\Roaming\Claude\claude_desktop_config.json`) {
		t.Errorf("unexpected expanded Windows path: %s", expanded)
	}
}

func TestExpandPath_UnixEnvironment(t *testing.T) {
	mockEnv := func(key string) string {
		if key == "HOME" {
			return `/home/tester`
		}
		return ""
	}

	raw := "${HOME}/.config/Claude/claude_desktop_config.json"
	expanded := ExpandPath(raw, mockEnv)

	if !strings.Contains(filepath.ToSlash(expanded), "Claude/claude_desktop_config.json") {
		t.Errorf("unexpected expanded Unix path: %s", expanded)
	}
}
