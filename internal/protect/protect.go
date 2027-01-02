// Package protect implements idempotent 1-command auto-protection (`mcpscan protect` / `mcpscan unprotect`)
// that wraps local stdio MCP server entries in Cursor, Claude Desktop, Windsurf, and VS Code configs behind
// `mcpscan proxy` with atomic backups and zero secret exposure.
package protect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Options controls protect/unprotect behavior.
type Options struct {
	ConfigPaths   []string // explicit config files; if empty, auto-discovers standard local AI tool configs
	WorkspaceDir  string   // optional project directory to check for .mcp.json / .cursor/mcp.json
	McpscanBin    string   // path to mcpscan binary used as wrapper command
	AuditLogPath  string   // path passed to --audit-log
	AllowRoot     string   // optional --allow-root passed to mcpscan proxy
	DryRun        bool     // preview changes without modifying files
	RestoreBackup bool     // for Unprotect: restore verbatim from .mcpscan.bak if present
}

// FileResult summarizes changes made (or planned in dry-run) for a single MCP config file.
type FileResult struct {
	ConfigPath  string   `json:"config_path"`
	BackupPath  string   `json:"backup_path,omitempty"`
	Wrapped     []string `json:"wrapped,omitempty"`
	Unwrapped   []string `json:"unwrapped,omitempty"`
	Skipped     []string `json:"skipped,omitempty"`
	Modified    bool     `json:"modified"`
	DryRun      bool     `json:"dry_run"`
	RestoredBak bool     `json:"restored_backup,omitempty"`
}

// DiscoverConfigPaths returns existing standard MCP client config files for the current OS and workspace.
func DiscoverConfigPaths(workspaceDir string) []string {
	home, _ := os.UserHomeDir()
	var candidates []string

	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
			filepath.Join(home, ".config", "claude", "claude_desktop_config.json"),
		)
		switch runtime.GOOS {
		case "darwin":
			candidates = append(candidates,
				filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
				filepath.Join(home, "Library", "Application Support", "Code", "User", "mcp.json"),
			)
		case "windows":
			if appData := os.Getenv("APPDATA"); appData != "" {
				candidates = append(candidates,
					filepath.Join(appData, "Claude", "claude_desktop_config.json"),
					filepath.Join(appData, "Code", "User", "mcp.json"),
				)
			}
		default:
			candidates = append(candidates,
				filepath.Join(home, ".config", "Code", "User", "mcp.json"),
			)
		}
	}

	if workspaceDir != "" {
		candidates = append(candidates,
			filepath.Join(workspaceDir, ".mcp.json"),
			filepath.Join(workspaceDir, ".cursor", "mcp.json"),
			filepath.Join(workspaceDir, ".vscode", "mcp.json"),
		)
	}

	seen := make(map[string]bool)
	var found []string
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			found = append(found, abs)
		}
	}
	sort.Strings(found)
	return found
}

// DefaultAuditLogPath returns a safe per-user default path for the proxy tamper-evident audit log.
func DefaultAuditLogPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "mcpscan-audit.jsonl"
	}
	return filepath.Join(home, ".mcpscan", "proxy-audit.jsonl")
}

// Protect wraps all unprotected stdio MCP servers in the target config files behind `mcpscan proxy`.
func Protect(opts Options) ([]FileResult, error) {
	paths := opts.ConfigPaths
	if len(paths) == 0 {
		paths = DiscoverConfigPaths(opts.WorkspaceDir)
	}
	bin := strings.TrimSpace(opts.McpscanBin)
	if bin == "" {
		if exe, err := os.Executable(); err == nil && exe != "" {
			bin = exe
		} else {
			bin = "mcpscan"
		}
	}
	auditLog := strings.TrimSpace(opts.AuditLogPath)
	if auditLog == "" {
		auditLog = DefaultAuditLogPath()
	}

	var results []FileResult
	for _, cfgPath := range paths {
		res, err := protectFile(cfgPath, bin, auditLog, strings.TrimSpace(opts.AllowRoot), opts.DryRun)
		if err != nil {
			return results, fmt.Errorf("%s: %w", cfgPath, err)
		}
		results = append(results, res)
	}
	return results, nil
}

// Unprotect unwraps all `mcpscan proxy` entries back to their original stdio command and args,
// or restores from `.mcpscan.bak` when RestoreBackup is true.
func Unprotect(opts Options) ([]FileResult, error) {
	paths := opts.ConfigPaths
	if len(paths) == 0 {
		paths = DiscoverConfigPaths(opts.WorkspaceDir)
	}

	var results []FileResult
	for _, cfgPath := range paths {
		res, err := unprotectFile(cfgPath, opts.DryRun, opts.RestoreBackup)
		if err != nil {
			return results, fmt.Errorf("%s: %w", cfgPath, err)
		}
		results = append(results, res)
	}
	return results, nil
}

func isAlreadyWrapped(command string, args []string) bool {
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.TrimSpace(command)), ".exe"))
	if base != "mcpscan" {
		return false
	}
	return len(args) >= 3 && args[0] == "proxy"
}

// extractOriginalCommand unwraps `mcpscan proxy [flags...] -- ORIG_CMD [ORIG_ARGS...]`.
func extractOriginalCommand(command string, args []string) (string, []string, bool) {
	if !isAlreadyWrapped(command, args) {
		return "", nil, false
	}
	for i, a := range args {
		if a == "--" && i+1 < len(args) {
			origCmd := args[i+1]
			var origArgs []string
			if i+2 < len(args) {
				origArgs = append([]string{}, args[i+2:]...)
			}
			return origCmd, origArgs, true
		}
	}
	return "", nil, false
}

func findServersContainerKey(root map[string]json.RawMessage) string {
	if _, ok := root["mcpServers"]; ok {
		return "mcpServers"
	}
	if _, ok := root["servers"]; ok {
		return "servers"
	}
	return ""
}

func protectFile(cfgPath, mcpscanBin, auditLog, allowRoot string, dryRun bool) (FileResult, error) {
	res := FileResult{ConfigPath: cfgPath, DryRun: dryRun}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return res, err
	}

	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return res, fmt.Errorf("invalid JSON: %w", err)
	}
	containerKey := findServersContainerKey(root)
	if containerKey == "" {
		return res, nil
	}

	var servers map[string]json.RawMessage
	if err := json.Unmarshal(root[containerKey], &servers); err != nil {
		return res, fmt.Errorf("invalid %s object: %w", containerKey, err)
	}

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(servers[name], &entry); err != nil {
			res.Skipped = append(res.Skipped, name+" (unparseable)")
			continue
		}

		var cmd string
		if rawCmd, ok := entry["command"]; ok {
			_ = json.Unmarshal(rawCmd, &cmd)
		}
		if strings.TrimSpace(cmd) == "" {
			// Remote URL-only server; nothing to wrap on stdio.
			res.Skipped = append(res.Skipped, name+" (remote/no-command)")
			continue
		}

		var args []string
		if rawArgs, ok := entry["args"]; ok {
			_ = json.Unmarshal(rawArgs, &args)
		}

		if isAlreadyWrapped(cmd, args) {
			res.Skipped = append(res.Skipped, name+" (already protected)")
			continue
		}

		wrappedArgs := []string{"proxy", "--audit-log", auditLog}
		if allowRoot != "" {
			wrappedArgs = append(wrappedArgs, "--allow-root", allowRoot)
		}
		wrappedArgs = append(wrappedArgs, "--", cmd)
		wrappedArgs = append(wrappedArgs, args...)

		cmdBytes, _ := json.Marshal(mcpscanBin)
		argsBytes, _ := json.Marshal(wrappedArgs)
		entry["command"] = cmdBytes
		entry["args"] = argsBytes

		updatedEntry, err := json.Marshal(entry)
		if err != nil {
			return res, err
		}
		servers[name] = updatedEntry
		res.Wrapped = append(res.Wrapped, name)
		res.Modified = true
	}

	if !res.Modified || dryRun {
		return res, nil
	}

	backupPath := cfgPath + ".mcpscan.bak"
	if _, err := os.Stat(backupPath); os.IsNotExist(err) {
		if err := writeAtomic(backupPath, raw, 0o600); err != nil {
			return res, fmt.Errorf("create backup %s: %w", backupPath, err)
		}
	}
	res.BackupPath = backupPath

	serversBytes, err := json.Marshal(servers)
	if err != nil {
		return res, err
	}
	root[containerKey] = serversBytes

	outBytes, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return res, err
	}
	outBytes = append(outBytes, '\n')

	if err := writeAtomic(cfgPath, outBytes, 0o600); err != nil {
		return res, err
	}
	return res, nil
}

func unprotectFile(cfgPath string, dryRun, restoreBackup bool) (FileResult, error) {
	res := FileResult{ConfigPath: cfgPath, DryRun: dryRun}
	backupPath := cfgPath + ".mcpscan.bak"

	if restoreBackup {
		bakBytes, err := os.ReadFile(backupPath)
		if err != nil {
			return res, fmt.Errorf("read backup %s: %w", backupPath, err)
		}
		res.BackupPath = backupPath
		res.RestoredBak = true
		res.Modified = true
		if !dryRun {
			if err := writeAtomic(cfgPath, bakBytes, 0o600); err != nil {
				return res, err
			}
		}
		return res, nil
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return res, err
	}

	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return res, fmt.Errorf("invalid JSON: %w", err)
	}
	containerKey := findServersContainerKey(root)
	if containerKey == "" {
		return res, nil
	}

	var servers map[string]json.RawMessage
	if err := json.Unmarshal(root[containerKey], &servers); err != nil {
		return res, fmt.Errorf("invalid %s object: %w", containerKey, err)
	}

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(servers[name], &entry); err != nil {
			continue
		}

		var cmd string
		if rawCmd, ok := entry["command"]; ok {
			_ = json.Unmarshal(rawCmd, &cmd)
		}
		var args []string
		if rawArgs, ok := entry["args"]; ok {
			_ = json.Unmarshal(rawArgs, &args)
		}

		origCmd, origArgs, ok := extractOriginalCommand(cmd, args)
		if !ok {
			res.Skipped = append(res.Skipped, name)
			continue
		}

		cmdBytes, _ := json.Marshal(origCmd)
		entry["command"] = cmdBytes
		if len(origArgs) > 0 {
			argsBytes, _ := json.Marshal(origArgs)
			entry["args"] = argsBytes
		} else {
			entry["args"] = json.RawMessage(`[]`)
		}

		updatedEntry, err := json.Marshal(entry)
		if err != nil {
			return res, err
		}
		servers[name] = updatedEntry
		res.Unwrapped = append(res.Unwrapped, name)
		res.Modified = true
	}

	if !res.Modified || dryRun {
		return res, nil
	}

	serversBytes, err := json.Marshal(servers)
	if err != nil {
		return res, err
	}
	root[containerKey] = serversBytes

	outBytes, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return res, err
	}
	outBytes = append(outBytes, '\n')

	if err := writeAtomic(cfgPath, outBytes, 0o600); err != nil {
		return res, err
	}
	return res, nil
}

func writeAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".mcpscan-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
