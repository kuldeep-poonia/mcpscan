// Package lockfile implements portable, Git-committable MCP server integrity lockfiles (mcpscan.lock)
// for CI/CD rug-pull, shadow-server, command-drift, and auth-regression detection.
package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

const (
	CurrentVersion  = 1
	maxLockfileSize = 5 * 1024 * 1024
)

// Lockfile is the root structure serialized to mcpscan.lock.
type Lockfile struct {
	Version     int            `json:"version"`
	GeneratedAt time.Time      `json:"generated_at"`
	Servers     []LockedServer `json:"servers"`
}

// LockedServer pins the expected cryptographic identity and security posture of a single MCP server.
type LockedServer struct {
	Key                string              `json:"key"`
	Transport          types.TransportType `json:"transport"`
	ServerName         string              `json:"server_name,omitempty"`
	SourceTool         string              `json:"source_tool,omitempty"`
	Command            string              `json:"command,omitempty"`
	ArgsSummary        string              `json:"args_summary,omitempty"`
	AuthStatus         types.AuthStatus    `json:"auth_status,omitempty"`
	ToolDefinitionHash string              `json:"tool_definition_hash,omitempty"`
	ConfigHash         string              `json:"config_hash,omitempty"`
	ToolCount          int                 `json:"tool_count,omitempty"`
}

// CanonicalHTTPKey builds a stable server key for an HTTP/Streamable HTTP MCP server.
func CanonicalHTTPKey(srv types.DiscoveredServer) string {
	scheme := "http"
	if srv.TransportSecurity == types.TransportSecurityHTTPS {
		scheme = "https"
	}
	path := srv.EndpointPath
	if path == "" {
		path = "/"
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(srv.IP, strconv.Itoa(srv.Port)), path)
}

// CanonicalStdioKey builds a stable server key for a local Stdio MCP server.
func CanonicalStdioKey(srv types.StdioDiscoveredServer) string {
	return fmt.Sprintf("stdio://%s/%s", strings.ToLower(strings.TrimSpace(srv.SourceTool)), strings.TrimSpace(srv.ServerName))
}

// Build constructs a deterministic, sorted Lockfile from current scan results.
func Build(httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer) Lockfile {
	entries := make([]LockedServer, 0, len(httpServers)+len(stdioServers))

	for _, srv := range httpServers {
		if srv.MCPConfidence == types.ConfidenceNone {
			continue
		}
		entries = append(entries, LockedServer{
			Key:                CanonicalHTTPKey(srv),
			Transport:          types.TransportHTTP,
			ServerName:         srv.ServerName,
			AuthStatus:         srv.AuthStatus,
			ToolDefinitionHash: srv.ToolDefinitionHash,
			ToolCount:          len(srv.Tools),
		})
	}

	for _, srv := range stdioServers {
		entries = append(entries, LockedServer{
			Key:                CanonicalStdioKey(srv),
			Transport:          types.TransportStdio,
			ServerName:         srv.ServerName,
			SourceTool:         srv.SourceTool,
			Command:            srv.Command,
			ArgsSummary:        srv.ArgsSummary,
			ToolDefinitionHash: srv.ToolDefinitionHash,
			ConfigHash:         srv.ConfigHash,
			ToolCount:          len(srv.Tools),
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Key < entries[j].Key
	})

	return Lockfile{
		Version:     CurrentVersion,
		GeneratedAt: time.Now().UTC(),
		Servers:     entries,
	}
}

// Write atomically writes a Lockfile to disk as indented JSON.
func Write(path string, lf Lockfile) error {
	if lf.Version == 0 {
		lf.Version = CurrentVersion
	}
	if lf.Servers == nil {
		lf.Servers = []LockedServer{}
	}
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal lockfile: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir lockfile dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".mcpscan.lock.*")
	if err != nil {
		return fmt.Errorf("create temp lockfile: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp lockfile: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temp lockfile: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp lockfile: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename lockfile: %w", err)
	}
	return nil
}

// Load parses and validates a committed mcpscan.lock file.
func Load(path string) (Lockfile, error) {
	f, err := os.Open(path)
	if err != nil {
		return Lockfile{}, fmt.Errorf("open lockfile: %w", err)
	}
	defer f.Close()

	limited := io.LimitReader(f, maxLockfileSize+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return Lockfile{}, fmt.Errorf("read lockfile: %w", err)
	}
	if len(raw) > maxLockfileSize {
		return Lockfile{}, errors.New("lockfile exceeds 5MB safety limit")
	}

	var lf Lockfile
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lf); err != nil {
		return Lockfile{}, fmt.Errorf("parse lockfile: %w", err)
	}
	if lf.Version != CurrentVersion {
		return Lockfile{}, fmt.Errorf("unsupported lockfile version %d (expected %d)", lf.Version, CurrentVersion)
	}
	return lf, nil
}

// Verify compares current scan results against an expected Lockfile and returns all drift findings.
func Verify(expected Lockfile, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer) []types.LockfileDrift {
	actual := Build(httpServers, stdioServers)

	expMap := make(map[string]LockedServer, len(expected.Servers))
	for _, s := range expected.Servers {
		expMap[s.Key] = s
	}
	actMap := make(map[string]LockedServer, len(actual.Servers))
	for _, s := range actual.Servers {
		actMap[s.Key] = s
	}

	var drifts []types.LockfileDrift

	// Detect newly added (unapproved shadow) servers and modifications to existing servers
	for key, act := range actMap {
		exp, ok := expMap[key]
		if !ok {
			drifts = append(drifts, types.LockfileDrift{
				ServerKey: key,
				Transport: act.Transport,
				Kind:      "added",
				Severity:  types.RiskHigh,
				Actual:    act.ServerName,
				Details:   fmt.Sprintf("Unapproved shadow MCP server %s is not present in lockfile.", key),
			})
			continue
		}

		// Tool definition rug-pull check
		if exp.ToolDefinitionHash != "" && act.ToolDefinitionHash != "" && exp.ToolDefinitionHash != act.ToolDefinitionHash {
			drifts = append(drifts, types.LockfileDrift{
				ServerKey: key,
				Transport: act.Transport,
				Kind:      "hash_mismatch",
				Severity:  types.RiskHigh,
				Expected:  exp.ToolDefinitionHash,
				Actual:    act.ToolDefinitionHash,
				Details:   fmt.Sprintf("Tool definition SHA-256 hash changed for %s (potential rug-pull attack).", key),
			})
		}

		// Stdio config / command drift check
		if act.Transport == types.TransportStdio {
			if exp.ConfigHash != "" && act.ConfigHash != "" && exp.ConfigHash != act.ConfigHash {
				drifts = append(drifts, types.LockfileDrift{
					ServerKey: key,
					Transport: act.Transport,
					Kind:      "command_drift",
					Severity:  types.RiskHigh,
					Expected:  exp.Command + " " + exp.ArgsSummary,
					Actual:    act.Command + " " + act.ArgsSummary,
					Details:   fmt.Sprintf("Stdio MCP command/config hash drifted for %s.", key),
				})
			} else if exp.Command != act.Command || exp.ArgsSummary != act.ArgsSummary {
				drifts = append(drifts, types.LockfileDrift{
					ServerKey: key,
					Transport: act.Transport,
					Kind:      "command_drift",
					Severity:  types.RiskHigh,
					Expected:  strings.TrimSpace(exp.Command + " " + exp.ArgsSummary),
					Actual:    strings.TrimSpace(act.Command + " " + act.ArgsSummary),
					Details:   fmt.Sprintf("Stdio MCP command/arguments changed for %s.", key),
				})
			}
		}

		// Auth regression check (protected -> unprotected)
		if exp.AuthStatus == types.AuthProtected && act.AuthStatus == types.AuthUnprotected {
			drifts = append(drifts, types.LockfileDrift{
				ServerKey: key,
				Transport: act.Transport,
				Kind:      "auth_regression",
				Severity:  types.RiskHigh,
				Expected:  string(exp.AuthStatus),
				Actual:    string(act.AuthStatus),
				Details:   fmt.Sprintf("Authentication regressed from protected to unprotected on %s.", key),
			})
		}
	}

	// Detect removed baseline servers
	for key, exp := range expMap {
		if _, ok := actMap[key]; !ok {
			drifts = append(drifts, types.LockfileDrift{
				ServerKey: key,
				Transport: exp.Transport,
				Kind:      "removed",
				Severity:  types.RiskMedium,
				Expected:  exp.ServerName,
				Details:   fmt.Sprintf("Expected MCP server %s from lockfile is missing.", key),
			})
		}
	}

	sort.Slice(drifts, func(i, j int) bool {
		if drifts[i].ServerKey != drifts[j].ServerKey {
			return drifts[i].ServerKey < drifts[j].ServerKey
		}
		return drifts[i].Kind < drifts[j].Kind
	})
	return drifts
}
