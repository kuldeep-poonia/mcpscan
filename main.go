package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/kuldeep-poonia/mcpscan/internal/auth"
	"github.com/kuldeep-poonia/mcpscan/internal/detector"
	"github.com/kuldeep-poonia/mcpscan/internal/report"
	"github.com/kuldeep-poonia/mcpscan/internal/scanner"
	"github.com/kuldeep-poonia/mcpscan/internal/stdioscanner"
	"github.com/kuldeep-poonia/mcpscan/internal/storage"
	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

const Version = "v1.3.0"

const DefaultPorts = "3000,5000,8000,8001,8002,8080,8081,8888,9000,9090"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "report" {
		runReportSubcommand(os.Args[2:])
		return
	}

	scanCmd := flag.NewFlagSet("scan", flag.ExitOnError)
	target := scanCmd.String("target", "", "Target CIDR network range (e.g. 192.168.1.0/24)")
	local := scanCmd.Bool("local", false, "Scan local machine loopback only (127.0.0.1)")
	ports := scanCmd.String("ports", DefaultPorts, "Port range or comma-separated list to scan")
	timeout := scanCmd.Duration("timeout", 2*time.Second, "Per-connection timeout")
	concurrency := scanCmd.Int("concurrency", 100, "Maximum worker pool concurrency")
	rateLimit := scanCmd.Int("rate-limit", 500, "Maximum requests per second limit")
	output := scanCmd.String("output", "mcpscan.db", "SQLite database output path")
	format := scanCmd.String("format", "table", "Output report format (table|json|sarif)")
	includeStdio := scanCmd.Bool("include-stdio", false, "Discover local stdio-transport MCP servers from AI tool configs")
	allowPublic := scanCmd.Bool("i-understand-the-risk", false, "Allow scanning public non-RFC1918 ranges")
	failOn := scanCmd.String("fail-on", "", "Exit with code 2 on matching findings (high|poisoning|modified)")
	versionFlag := scanCmd.Bool("version", false, "Print MCPScan version and exit")

	scanCmd.Usage = func() {
		fmt.Fprintf(os.Stderr, "MCPScan %s: Local-only Shadow MCP Server Discovery & Auth Audit Tool\n\n", Version)
		fmt.Fprintf(os.Stderr, "Quick start (scans localhost + local AI tool configs immediately):\n")
		fmt.Fprintf(os.Stderr, "  mcpscan\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  mcpscan [scan] [flags]\n")
		fmt.Fprintf(os.Stderr, "  mcpscan report --db <path.db> [--format table|json|sarif]\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		scanCmd.PrintDefaults()
	}

	// Zero-argument quick start: run local HTTP + stdio audit immediately.
	zeroArgQuickStart := len(os.Args) == 1
	argsToParse := os.Args[1:]
	if len(os.Args) > 1 && os.Args[1] == "scan" {
		argsToParse = os.Args[2:]
	}

	if err := scanCmd.Parse(argsToParse); err != nil {
		os.Exit(1)
	}

	if *versionFlag {
		fmt.Printf("MCPScan %s\n", Version)
		os.Exit(0)
	}

	if zeroArgQuickStart {
		*local = true
		*includeStdio = true
	}

	cfg := types.ScanConfig{
		Target:       *target,
		LocalOnly:    *local,
		Ports:        *ports,
		Timeout:      *timeout,
		Concurrency:  *concurrency,
		RateLimit:    *rateLimit,
		OutputPath:   *output,
		IncludeStdio: *includeStdio,
		AllowPublic:  *allowPublic,
		Format:       *format,
		FailOn:       strings.ToLower(strings.TrimSpace(*failOn)),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// All progress output goes to stderr so stdout remains clean for JSON piping.
	logProgress := func(formatStr string, args ...interface{}) {
		fmt.Fprintf(os.Stderr, formatStr, args...)
	}

	// 1. Target Resolution
	sc := scanner.NewScanner(cfg)
	targets, err := sc.ResolveTargets(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Target resolution error: %v\n", err)
		os.Exit(1)
	}

	parsedPorts, err := scanner.ParsePorts(cfg.Ports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Port specification error: %v\n", err)
		os.Exit(1)
	}

	logProgress("[+] Target Resolver: Resolved %d target host(s)\n", len(targets))

	// 2. TCP Port Scanning
	startScan := time.Now()
	openPorts, err := sc.ScanPorts(ctx, targets, parsedPorts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Port scan error: %v\n", err)
		os.Exit(1)
	}
	scanDuration := time.Since(startScan)

	logProgress("[+] Port Scanner: Discovered %d open TCP port(s) across %d target host(s) in %v\n", len(openPorts), len(targets), scanDuration)

	// 3. MCP Protocol Detection
	det := detector.NewDetector(cfg.Timeout)
	discovered, _ := det.DetectBatch(ctx, openPorts)

	detCounts := types.CalculateSummaryCounts(discovered, nil)
	logProgress("[+] MCP Detector: Identified %d confirmed, %d likely, %d unverifiable (protected), and %d non-MCP server(s)\n",
		detCounts.Confirmed, detCounts.Likely, detCounts.Unverifiable, detCounts.None)

	// 4. Auth Checking
	chk := auth.NewChecker(cfg.Timeout)
	auditedServers, _ := chk.CheckAuthBatch(ctx, discovered)

	authCounts := types.CalculateSummaryCounts(auditedServers, nil)
	if authCounts.Evaluated > 0 {
		protectedStr := formatProtectedSummary(authCounts.Protected, authCounts.ProtectedLowRisk, authCounts.ProtectedMediumRisk)
		logProgress("[+] Auth Audit: Evaluated %d server(s): %d unprotected (HIGH risk), %s, %d unknown (MEDIUM risk)\n",
			authCounts.Evaluated, authCounts.Unprotected, protectedStr, authCounts.Unknown)
	}
	if authCounts.PoisoningTotal > 0 {
		logProgress("[!] Tool Poisoning: Flagged %d suspicious pattern(s) in tool descriptions\n", authCounts.PoisoningTotal)
	}

	// 5. Stdio Transport Detection
	var stdioDiscovered []types.StdioDiscoveredServer
	if cfg.IncludeStdio {
		stdioDet := stdioscanner.NewDetector(nil)
		stdioDiscovered, err = stdioDet.DetectLocal(ctx, runtime.GOOS, os.Getenv)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[WARNING] Stdio detector error: %v\n", err)
		} else {
			stdioCounts := types.CalculateSummaryCounts(nil, stdioDiscovered)
			logProgress("[+] Stdio Detector: Discovered %d server(s) across local AI tool configs (%d running, %d dormant)\n",
				stdioCounts.StdioTotal, stdioCounts.StdioConfirmed, stdioCounts.StdioLikely)
		}
	}

	// 6. Local SQLite Persistence
	store := storage.NewStorage(cfg.OutputPath)
	if err := store.InitSchema(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Storage schema initialization error: %v\n", err)
		os.Exit(1)
	}

	targetRange := cfg.Target
	if targetRange == "" {
		if cfg.LocalOnly || len(targets) == 1 {
			targetRange = "127.0.0.1"
		} else {
			targetRange = fmt.Sprintf("%d hosts", len(targets))
		}
	}

	record := &types.ScanRecord{
		StartedAt:         startScan,
		EndedAt:           time.Now(),
		TargetRange:       targetRange,
		TotalHostsScanned: len(targets),
		ToolVersion:       Version,
	}

	if err := store.SaveScan(ctx, record, auditedServers); err != nil {
		fmt.Fprintf(os.Stderr, "Storage write error: %v\n", err)
		os.Exit(1)
	}

	if len(stdioDiscovered) > 0 {
		if err := store.SaveStdioDiscoveredServers(ctx, record.ID, stdioDiscovered); err != nil {
			fmt.Fprintf(os.Stderr, "Storage stdio write error: %v\n", err)
		}
	}

	logProgress("[+] Storage: Persisted scan #%d results to %s\n\n", record.ID, cfg.OutputPath)

	// 7. Report Rendering
	rep := report.NewReporter(cfg.Format)
	_ = rep.Render(os.Stdout, record, auditedServers, stdioDiscovered)

	if shouldFailScan(cfg.FailOn, auditedServers, stdioDiscovered) {
		os.Exit(2)
	}
}

func shouldFailScan(failOn string, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer) bool {
	if failOn == "" {
		return false
	}
	for _, s := range httpServers {
		switch failOn {
		case "high":
			if s.RiskLevel == types.RiskHigh || len(s.PoisoningFindings) > 0 {
				return true
			}
		case "poisoning":
			if len(s.PoisoningFindings) > 0 {
				return true
			}
		case "modified":
			if s.IntegrityStatus == types.IntegrityModified {
				return true
			}
		}
	}
	if failOn == "modified" {
		for _, s := range stdioServers {
			if s.IntegrityStatus == types.IntegrityModified {
				return true
			}
		}
	}
	return false
}

func runReportSubcommand(args []string) {
	reportCmd := flag.NewFlagSet("report", flag.ExitOnError)
	dbPath := reportCmd.String("db", "mcpscan.db", "SQLite database file path")
	format := reportCmd.String("format", "table", "Output format (table|json|sarif)")

	if err := reportCmd.Parse(args); err != nil {
		os.Exit(1)
	}

	ctx := context.Background()
	store := storage.NewStorage(*dbPath)
	record, servers, err := store.GetLastScan(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading database report from %s: %v\n", *dbPath, err)
		os.Exit(1)
	}

	if record == nil || record.ID == 0 {
		fmt.Fprintf(os.Stderr, "No scan records found in database file %s\n", *dbPath)
		os.Exit(1)
	}

	stdioServers, _ := store.GetStdioDiscoveredServers(ctx, record.ID)

	rep := report.NewReporter(*format)
	_ = rep.Render(os.Stdout, record, servers, stdioServers)
}

func formatProtectedSummary(total, lowRisk, mediumRisk int) string {
	if lowRisk > 0 && mediumRisk > 0 {
		return fmt.Sprintf("%d protected (%d LOW risk, %d MEDIUM risk)", total, lowRisk, mediumRisk)
	}
	if mediumRisk > 0 {
		return fmt.Sprintf("%d protected (MEDIUM risk)", total)
	}
	return fmt.Sprintf("%d protected (LOW risk)", total)
}
