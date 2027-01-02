package stdioscanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

// StdioDetector discovers and validates stdio MCP server configurations across known AI tools.
type StdioDetector struct {
	processMatcher ProcessMatcher
}

// NewDetector initializes a new StdioDetector with the provided ProcessMatcher.
func NewDetector(processMatcher ProcessMatcher) *StdioDetector {
	if processMatcher == nil {
		processMatcher = NewOSProcessMatcher()
	}
	return &StdioDetector{
		processMatcher: processMatcher,
	}
}

// DetectLocal scans all registered global and workspace AI tool configuration files on the local machine.
func (d *StdioDetector) DetectLocal(ctx context.Context, targetOS string, envGetter func(string) string) ([]types.StdioDiscoveredServer, error) {
	resolvedPaths := ResolveConfigPaths(targetOS, envGetter)
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		resolvedPaths = append(resolvedPaths, ResolveWorkspaceConfigPaths(cwd)...)
	}
	return d.detectFromResolvedPaths(ctx, resolvedPaths)
}

// DetectWorkspace scans project-level MCP configuration files inside workDir.
func (d *StdioDetector) DetectWorkspace(ctx context.Context, workDir string) ([]types.StdioDiscoveredServer, error) {
	return d.detectFromResolvedPaths(ctx, ResolveWorkspaceConfigPaths(workDir))
}

func (d *StdioDetector) detectFromResolvedPaths(ctx context.Context, resolvedPaths []ResolvedToolPath) ([]types.StdioDiscoveredServer, error) {
	var allDiscovered []types.StdioDiscoveredServer
	seenPaths := make(map[string]bool)

	for _, tool := range resolvedPaths {
		select {
		case <-ctx.Done():
			return allDiscovered, ctx.Err()
		default:
		}

		cleanPath := filepath.Clean(tool.Path)
		if seenPaths[cleanPath] {
			continue
		}
		seenPaths[cleanPath] = true

		if _, err := os.Stat(cleanPath); os.IsNotExist(err) {
			continue
		}

		data, err := ReadConfigFile(cleanPath)
		if err != nil {
			continue
		}

		discovered := d.DetectFromData(tool.ToolName, cleanPath, data, tool.RootKey)
		allDiscovered = append(allDiscovered, discovered...)
	}

	return allDiscovered, nil
}

// computeStdioConfigHash calculates a deterministic SHA-256 digest over normalized stdio configuration fields.
func computeStdioConfigHash(command, argsSummary string, hasEnv bool) string {
	payload := fmt.Sprintf("cmd:%s|args:%s|env:%t", strings.TrimSpace(command), strings.TrimSpace(argsSummary), hasEnv)
	hash := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(hash[:])
}

// DetectFromData processes raw configuration bytes through detection Layers 1, 2, and 3.
func (d *StdioDetector) DetectFromData(toolName, path string, data []byte, rootKey string) []types.StdioDiscoveredServer {
	parsedDefs, err := ParseConfigFile(data, rootKey)
	if err != nil {
		return nil
	}

	var servers []types.StdioDiscoveredServer
	now := time.Now().UTC()

	for _, def := range parsedDefs {
		if def.IsHTTP || def.Command == "" {
			continue
		}

		server := types.StdioDiscoveredServer{
			SourceTool:    toolName,
			ConfigFile:    path,
			ServerName:    def.ServerName,
			Command:       def.Command,
			ArgsSummary:   def.ArgsSummary,
			RawArgs:       def.RawArgs,
			HasEnvBlock:   def.HasEnvBlock,
			MCPConfidence: types.ConfidenceLikely,
			ConfigHash:    computeStdioConfigHash(def.Command, def.ArgsSummary, def.HasEnvBlock),
			DetectedAt:    now,
		}

		if d.processMatcher != nil {
			matched, pid := d.processMatcher.FindMatch(def.Command, def.ArgsSummary)
			if matched {
				server.MCPConfidence = types.ConfidenceConfirmed
				server.ProcessMatchFound = true
				server.MatchedPID = pid
			}
		}

		servers = append(servers, server)
	}

	return servers
}
