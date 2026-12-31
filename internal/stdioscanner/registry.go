// Package stdioscanner implements opt-in local stdio-transport MCP server discovery.
package stdioscanner

import (
	"os"
	"path/filepath"
	"strings"
)

// ToolConfigPath defines a known AI tool and its OS-specific configuration path template.
type ToolConfigPath struct {
	ToolName       string
	OS             string
	RawPathPattern string
	RootKey        string
}

// ResolvedToolPath represents a resolved configuration path for an AI tool.
type ResolvedToolPath struct {
	ToolName string
	Path     string
	RootKey  string
}

// DefaultRegistry contains the versioned list of known AI tool configuration paths across OS platforms.
var DefaultRegistry = []ToolConfigPath{
	// Claude Desktop
	{
		ToolName:       "Claude Desktop",
		OS:             "windows",
		RawPathPattern: `"${APPDATA}\Claude\claude_desktop_config.json"`,
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Claude Desktop",
		OS:             "darwin",
		RawPathPattern: "${HOME}/Library/Application Support/Claude/claude_desktop_config.json",
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Claude Desktop",
		OS:             "linux",
		RawPathPattern: "${HOME}/.config/Claude/claude_desktop_config.json",
		RootKey:        "mcpServers",
	},

	// Claude Code
	{
		ToolName:       "Claude Code",
		OS:             "windows",
		RawPathPattern: `"${USERPROFILE}\.claude.json"`,
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Claude Code",
		OS:             "darwin",
		RawPathPattern: "${HOME}/.claude.json",
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Claude Code",
		OS:             "linux",
		RawPathPattern: "${HOME}/.claude.json",
		RootKey:        "mcpServers",
	},

	// Cursor
	{
		ToolName:       "Cursor",
		OS:             "windows",
		RawPathPattern: `"${USERPROFILE}\.cursor\mcp.json"`,
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Cursor",
		OS:             "darwin",
		RawPathPattern: "${HOME}/.cursor/mcp.json",
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Cursor",
		OS:             "linux",
		RawPathPattern: "${HOME}/.cursor/mcp.json",
		RootKey:        "mcpServers",
	},

	// Windsurf
	{
		ToolName:       "Windsurf",
		OS:             "windows",
		RawPathPattern: `"${USERPROFILE}\.codeium\windsurf\mcp_config.json"`,
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Windsurf",
		OS:             "darwin",
		RawPathPattern: "${HOME}/.codeium/windsurf/mcp_config.json",
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Windsurf",
		OS:             "linux",
		RawPathPattern: "${HOME}/.codeium/windsurf/mcp_config.json",
		RootKey:        "mcpServers",
	},

	// Antigravity (Gemini IDE)
	{
		ToolName:       "Antigravity",
		OS:             "windows",
		RawPathPattern: `"${USERPROFILE}\.gemini\antigravity-ide\mcp_config.json"`,
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Antigravity",
		OS:             "darwin",
		RawPathPattern: "${HOME}/.gemini/antigravity-ide/mcp_config.json",
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Antigravity",
		OS:             "linux",
		RawPathPattern: "${HOME}/.gemini/antigravity-ide/mcp_config.json",
		RootKey:        "mcpServers",
	},

	// VS Code
	{
		ToolName:       "VS Code",
		OS:             "windows",
		RawPathPattern: `"${APPDATA}\Code\User\mcp.json"`,
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "VS Code",
		OS:             "darwin",
		RawPathPattern: "${HOME}/Library/Application Support/Code/User/mcp.json",
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "VS Code",
		OS:             "linux",
		RawPathPattern: "${HOME}/.config/Code/User/mcp.json",
		RootKey:        "mcpServers",
	},

	// Cline (VS Code extension)
	{
		ToolName:       "Cline",
		OS:             "windows",
		RawPathPattern: `"${APPDATA}\Code\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json"`,
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Cline",
		OS:             "darwin",
		RawPathPattern: "${HOME}/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
		RootKey:        "mcpServers",
	},
	{
		ToolName:       "Cline",
		OS:             "linux",
		RawPathPattern: "${HOME}/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
		RootKey:        "mcpServers",
	},

	// Zed
	{
		ToolName:       "Zed",
		OS:             "windows",
		RawPathPattern: `"${APPDATA}\Zed\settings.json"`,
		RootKey:        "context_servers",
	},
	{
		ToolName:       "Zed",
		OS:             "darwin",
		RawPathPattern: "${HOME}/.config/zed/settings.json",
		RootKey:        "context_servers",
	},
	{
		ToolName:       "Zed",
		OS:             "linux",
		RawPathPattern: "${HOME}/.config/zed/settings.json",
		RootKey:        "context_servers",
	},
}

// WorkspaceRegistry lists project-level MCP configuration files relative to a workspace directory.
var WorkspaceRegistry = []struct {
	ToolName string
	RelPath  string
	RootKey  string
}{
	{ToolName: "Project (.mcp.json)", RelPath: ".mcp.json", RootKey: "mcpServers"},
	{ToolName: "Cursor (Workspace)", RelPath: filepath.Join(".cursor", "mcp.json"), RootKey: "mcpServers"},
	{ToolName: "VS Code (Workspace)", RelPath: filepath.Join(".vscode", "mcp.json"), RootKey: "servers"},
}

// ExpandPath expands environment variables in a path pattern using the provided env lookup function.
func ExpandPath(rawPattern string, envGetter func(string) string) string {
	cleaned := strings.Trim(rawPattern, `"'`)
	expanded := os.Expand(cleaned, envGetter)
	return filepath.Clean(expanded)
}

// ResolveConfigPaths returns the list of resolved global configuration paths for the specified OS.
func ResolveConfigPaths(targetOS string, envGetter func(string) string) []ResolvedToolPath {
	if envGetter == nil {
		envGetter = os.Getenv
	}

	var results []ResolvedToolPath
	for _, entry := range DefaultRegistry {
		if entry.OS != targetOS && entry.OS != "all" {
			continue
		}

		resolved := ExpandPath(entry.RawPathPattern, envGetter)
		if resolved == "." || resolved == "" {
			continue
		}

		results = append(results, ResolvedToolPath{
			ToolName: entry.ToolName,
			Path:     resolved,
			RootKey:  entry.RootKey,
		})
	}

	return results
}

// ResolveWorkspaceConfigPaths returns project-level MCP config paths inside workDir.
func ResolveWorkspaceConfigPaths(workDir string) []ResolvedToolPath {
	workDir = strings.TrimSpace(workDir)
	if workDir == "" {
		return nil
	}

	var results []ResolvedToolPath
	for _, entry := range WorkspaceRegistry {
		results = append(results, ResolvedToolPath{
			ToolName: entry.ToolName,
			Path:     filepath.Join(workDir, entry.RelPath),
			RootKey:  entry.RootKey,
		})
	}
	return results
}
