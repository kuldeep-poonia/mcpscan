package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/kuldeep-poonia/mcpscan/internal/protect"
)

func runProtectSubcommand(args []string) {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	configPath := fs.String("config", "", "Explicit MCP config JSON path to wrap (default: auto-discover Cursor/Claude/Windsurf/VS Code)")
	workspaceDir := fs.String("workspace", "", "Workspace directory to also inspect for .mcp.json / .cursor/mcp.json")
	auditLog := fs.String("audit-log", protect.DefaultAuditLogPath(), "Path to tamper-evident JSONL audit log for wrapped proxy")
	allowDir := fs.String("allow-dir", "", "Optional --allow-dir directory restriction passed to mcpscan proxy")
	allowRoot := fs.String("allow-root", "", "Alias for --allow-dir")
	mcpscanBin := fs.String("mcpscan-bin", "", "Path to mcpscan binary (default: current executable)")
	dryRun := fs.Bool("dry-run", false, "Preview planned changes without modifying config files")
	jsonOut := fs.Bool("json", false, "Output results as JSON")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		os.Exit(1)
	}

	var cfgPaths []string
	if strings.TrimSpace(*configPath) != "" {
		cfgPaths = []string{strings.TrimSpace(*configPath)}
	}
	ws := strings.TrimSpace(*workspaceDir)
	if ws == "" {
		if cwd, err := os.Getwd(); err == nil {
			ws = cwd
		}
	}

	results, err := protect.Protect(protect.Options{
		ConfigPaths:  cfgPaths,
		WorkspaceDir: ws,
		McpscanBin:   *mcpscanBin,
		AuditLogPath: *auditLog,
		AllowRoot:    firstNonEmpty(*allowDir, *allowRoot),
		DryRun:       *dryRun,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] protect failed: %v\n", err)
		os.Exit(1)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return
	}

	if len(results) == 0 {
		fmt.Println("No local MCP client configuration files found. Pass --config PATH to protect a specific file.")
		return
	}

	for _, r := range results {
		prefix := "[PROTECTED]"
		if r.DryRun {
			prefix = "[DRY-RUN]"
		} else if !r.Modified {
			prefix = "[UNCHANGED]"
		}
		fmt.Printf("%s %s\n", prefix, r.ConfigPath)
		if len(r.Wrapped) > 0 {
			fmt.Printf("  Wrapped behind mcpscan proxy: %s\n", strings.Join(r.Wrapped, ", "))
		}
		if len(r.Skipped) > 0 {
			fmt.Printf("  Skipped: %s\n", strings.Join(r.Skipped, ", "))
		}
		if r.BackupPath != "" {
			fmt.Printf("  Backup saved: %s\n", r.BackupPath)
		}
	}
}

func runUnprotectSubcommand(args []string) {
	fs := flag.NewFlagSet("unprotect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	configPath := fs.String("config", "", "Explicit MCP config JSON path to unwrap (default: auto-discover)")
	workspaceDir := fs.String("workspace", "", "Workspace directory to also inspect for .mcp.json / .cursor/mcp.json")
	restoreBackup := fs.Bool("restore-backup", false, "Restore verbatim from .mcpscan.bak instead of unwrapping in-place")
	dryRun := fs.Bool("dry-run", false, "Preview planned changes without modifying config files")
	jsonOut := fs.Bool("json", false, "Output results as JSON")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		os.Exit(1)
	}

	var cfgPaths []string
	if strings.TrimSpace(*configPath) != "" {
		cfgPaths = []string{strings.TrimSpace(*configPath)}
	}
	ws := strings.TrimSpace(*workspaceDir)
	if ws == "" {
		if cwd, err := os.Getwd(); err == nil {
			ws = cwd
		}
	}

	results, err := protect.Unprotect(protect.Options{
		ConfigPaths:   cfgPaths,
		WorkspaceDir:  ws,
		DryRun:        *dryRun,
		RestoreBackup: *restoreBackup,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] unprotect failed: %v\n", err)
		os.Exit(1)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return
	}

	if len(results) == 0 {
		fmt.Println("No local MCP client configuration files found.")
		return
	}

	for _, r := range results {
		prefix := "[UNPROTECTED]"
		if r.DryRun {
			prefix = "[DRY-RUN]"
		} else if !r.Modified {
			prefix = "[UNCHANGED]"
		}
		fmt.Printf("%s %s\n", prefix, r.ConfigPath)
		if r.RestoredBak {
			fmt.Printf("  Restored verbatim from backup: %s\n", r.BackupPath)
		} else if len(r.Unwrapped) > 0 {
			fmt.Printf("  Restored original commands: %s\n", strings.Join(r.Unwrapped, ", "))
		}
	}
}
