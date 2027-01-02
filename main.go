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
	"github.com/kuldeep-poonia/mcpscan/internal/fleet"
	"github.com/kuldeep-poonia/mcpscan/internal/llmanalyzer"
	"github.com/kuldeep-poonia/mcpscan/internal/lockfile"
	"github.com/kuldeep-poonia/mcpscan/internal/policy"
	"github.com/kuldeep-poonia/mcpscan/internal/report"
	"github.com/kuldeep-poonia/mcpscan/internal/scanner"
	"github.com/kuldeep-poonia/mcpscan/internal/skillscanner"
	"github.com/kuldeep-poonia/mcpscan/internal/stdioscanner"
	"github.com/kuldeep-poonia/mcpscan/internal/storage"
	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

const Version = "v2.1.1"

const DefaultPorts = "3000,5000,8000,8001,8002,8080,8081,8888,9000,9090"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "report":
			runReportSubcommand(os.Args[2:])
			return
		case "proxy":
			runProxySubcommand(os.Args[2:])
			return
		case "verify-audit":
			runVerifyAuditSubcommand(os.Args[2:])
			return
		case "serve":
			runServeSubcommand(os.Args[2:])
			return
		case "protect":
			runProtectSubcommand(os.Args[2:])
			return
		case "unprotect":
			runUnprotectSubcommand(os.Args[2:])
			return
		}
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
	inspectStdio := scanCmd.Bool("inspect-stdio", false, "Actively probe discovered stdio MCP servers in a scrubbed sandbox for tools/list poisoning & rug-pull hashes")
	stdioTimeout := scanCmd.Duration("stdio-timeout", 5*time.Second, "Per-server timeout for --inspect-stdio sandboxed probing")
	allowPublic := scanCmd.Bool("i-understand-the-risk", false, "Allow scanning public non-RFC1918 ranges")
	scanSkills := scanCmd.Bool("scan-skills", false, "Audit local AI agent skill and rule files (.cursorrules, CLAUDE.md, SKILL.md, .windsurfrules, copilot-instructions.md)")
	failOn := scanCmd.String("fail-on", "", "Exit with code 2 on matching findings (high|poisoning|modified|toxic|shadowing|drift|policy|skills|any)")
	policyPath := scanCmd.String("policy", "", "Path to declarative mcpscan.policy.json file")
	lockfilePath := scanCmd.String("lockfile", "", "Path to committed mcpscan.lock baseline for drift verification")
	writeLockPath := scanCmd.String("write-lock", "", "Write a portable mcpscan.lock baseline from this scan")
	pushURL := scanCmd.String("push", "", "Opt-in URL of a self-hosted MCPScan Fleet Control Plane to push scan posture (e.g. http://127.0.0.1:8443)")
	pushKey := scanCmd.String("push-key", "", "API key for --push Fleet Control Plane (defaults to MCPSCAN_PUSH_KEY env)")
	llmURL := scanCmd.String("llm-url", "", "Opt-in local LLM endpoint for deep semantic poisoning analysis (e.g. http://127.0.0.1:11434 or .../v1/chat/completions)")
	llmModel := scanCmd.String("llm-model", "llama3.2", "Model name for --llm-url semantic analyzer")
	llmAllowRemote := scanCmd.Bool("llm-allow-remote", false, "Allow sending tool schemas to a non-loopback --llm-url endpoint (disabled by default for zero-telemetry)")
	llmTimeout := scanCmd.Duration("llm-timeout", 60*time.Second, "Per-tool request timeout for --llm-url local LLM semantic analyzer")
	versionFlag := scanCmd.Bool("version", false, "Print MCPScan version and exit")

	scanCmd.Usage = func() {
		fmt.Fprintf(os.Stderr, "MCPScan %s: Zero-Telemetry MCP Security Auditor, Runtime Firewall & Fleet Control Plane\n\n", Version)
		fmt.Fprintf(os.Stderr, "Quick start (scans localhost + local AI tool configs immediately):\n")
		fmt.Fprintf(os.Stderr, "  mcpscan\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  mcpscan [scan] [flags]\n")
		fmt.Fprintf(os.Stderr, "  mcpscan report --db <path.db> [--format table|json|sarif]\n")
		fmt.Fprintf(os.Stderr, "  mcpscan proxy [flags] -- <command> [args...]\n")
		fmt.Fprintf(os.Stderr, "  mcpscan verify-audit --log <mcpscan-audit.jsonl>\n")
		fmt.Fprintf(os.Stderr, "  mcpscan serve [--listen 127.0.0.1:8443] [--db mcpscan-fleet.db] [--api-key <key>]\n")
		fmt.Fprintf(os.Stderr, "  mcpscan protect [--config PATH] [--allow-root DIR] [--dry-run]\n")
		fmt.Fprintf(os.Stderr, "  mcpscan unprotect [--config PATH] [--restore-backup] [--dry-run]\n\n")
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
		*scanSkills = true
	}
	if *inspectStdio {
		*includeStdio = true
	}

	resolvedPushKey := strings.TrimSpace(*pushKey)
	if resolvedPushKey == "" {
		resolvedPushKey = strings.TrimSpace(os.Getenv("MCPSCAN_PUSH_KEY"))
	}

	cfg := types.ScanConfig{
		Target:        *target,
		LocalOnly:     *local,
		Ports:         *ports,
		Timeout:       *timeout,
		Concurrency:   *concurrency,
		RateLimit:     *rateLimit,
		OutputPath:    *output,
		IncludeStdio:  *includeStdio,
		AllowPublic:   *allowPublic,
		Format:        *format,
		FailOn:        strings.ToLower(strings.TrimSpace(*failOn)),
		PolicyPath:    strings.TrimSpace(*policyPath),
		LockfilePath:  strings.TrimSpace(*lockfilePath),
		WriteLockPath: strings.TrimSpace(*writeLockPath),
		InspectStdio:  *inspectStdio,
		StdioTimeout:  *stdioTimeout,
		PushURL:       strings.TrimSpace(*pushURL),
		PushKey:       resolvedPushKey,
		ScanSkills:    *scanSkills,
	}

	// Fail fast on invalid policy or lockfile before scanning
	var activePolicy *policy.Policy
	if cfg.PolicyPath != "" {
		p, err := policy.Load(cfg.PolicyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Policy load error: %v\n", err)
			os.Exit(1)
		}
		activePolicy = &p
	}

	var expectedLock *lockfile.Lockfile
	if cfg.LockfilePath != "" {
		lf, err := lockfile.Load(cfg.LockfilePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Lockfile load error: %v\n", err)
			os.Exit(1)
		}
		expectedLock = &lf
	}

	var semanticAnalyzer *llmanalyzer.Analyzer
	if strings.TrimSpace(*llmURL) != "" {
		az, err := llmanalyzer.New(llmanalyzer.Config{
			EndpointURL: strings.TrimSpace(*llmURL),
			Model:       strings.TrimSpace(*llmModel),
			AllowRemote: *llmAllowRemote,
			Timeout:     *llmTimeout,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "LLM analyzer configuration error: %v\n", err)
			os.Exit(1)
		}
		semanticAnalyzer = az
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// All progress output goes to stderr so stdout remains clean for JSON/SARIF piping.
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
			if cfg.InspectStdio && len(stdioDiscovered) > 0 {
				ins := stdioscanner.NewStdioInspector(cfg.StdioTimeout)
				inspected, insErrs := ins.InspectBatch(ctx, stdioDiscovered)
				stdioDiscovered = inspected
				okCount, poisonCount := 0, 0
				for i, e := range insErrs {
					if e != nil {
						logProgress("[!] Stdio Inspector skipped/failed %s: %v\n", stdioDiscovered[i].ServerName, e)
					} else {
						okCount++
						poisonCount += len(stdioDiscovered[i].PoisoningFindings)
					}
				}
				logProgress("[+] Stdio Inspector: Sandboxed probe completed (%d/%d servers inspected, %d poisoning finding(s))\n", okCount, len(stdioDiscovered), poisonCount)
			}
		}
	}

	// 5b. Opt-In Local LLM Deep Semantic Analysis
	if semanticAnalyzer != nil {
		llmTotal := 0
		for i := range auditedServers {
			if len(auditedServers[i].Tools) == 0 {
				continue
			}
			llmFindings, lErr := semanticAnalyzer.AnalyzeTools(ctx, auditedServers[i].Tools)
			if lErr != nil {
				logProgress("[!] LLM Semantic Analyzer warning (%s:%d): %v\n", auditedServers[i].IP, auditedServers[i].Port, lErr)
			}
			if len(llmFindings) > 0 {
				auditedServers[i].PoisoningFindings = append(auditedServers[i].PoisoningFindings, llmFindings...)
				llmTotal += len(llmFindings)
			}
		}
		for i := range stdioDiscovered {
			if len(stdioDiscovered[i].Tools) == 0 {
				continue
			}
			llmFindings, lErr := semanticAnalyzer.AnalyzeTools(ctx, stdioDiscovered[i].Tools)
			if lErr != nil {
				logProgress("[!] LLM Semantic Analyzer warning (%s): %v\n", stdioDiscovered[i].ServerName, lErr)
			}
			if len(llmFindings) > 0 {
				stdioDiscovered[i].PoisoningFindings = append(stdioDiscovered[i].PoisoningFindings, llmFindings...)
				llmTotal += len(llmFindings)
			}
		}
		logProgress("[+] LLM Semantic Analyzer: Completed deep inspection (%d semantic finding(s))\n", llmTotal)
	}

	// 6. Cross-Server Toxic Flow, Tool Shadowing, Lockfile & Policy Evaluation
	var findings types.SecurityFindings
	findings.ToxicFlows, findings.Shadowing = detector.AnalyzeCrossServerRisks(auditedServers, stdioDiscovered)
	if len(findings.ToxicFlows) > 0 {
		logProgress("[!] Cross-Server Analysis: Flagged %d toxic data-flow chain(s)\n", len(findings.ToxicFlows))
	}
	if len(findings.Shadowing) > 0 {
		logProgress("[!] Tool Shadowing: Flagged %d cross-server tool shadowing finding(s)\n", len(findings.Shadowing))
	}

	if cfg.WriteLockPath != "" {
		lf := lockfile.Build(auditedServers, stdioDiscovered)
		if err := lockfile.Write(cfg.WriteLockPath, lf); err != nil {
			fmt.Fprintf(os.Stderr, "Lockfile write error: %v\n", err)
			os.Exit(1)
		}
		logProgress("[+] Lockfile: Wrote %d server baseline(s) to %s\n", len(lf.Servers), cfg.WriteLockPath)
	}

	if expectedLock != nil {
		findings.LockDrifts = lockfile.Verify(*expectedLock, auditedServers, stdioDiscovered)
		if len(findings.LockDrifts) > 0 {
			logProgress("[!] Lockfile Drift: Detected %d mismatch(es) against %s\n", len(findings.LockDrifts), cfg.LockfilePath)
		}
	}

	if activePolicy != nil {
		findings.PolicyViolations = policy.Evaluate(*activePolicy, auditedServers, stdioDiscovered, findings)
		if len(findings.PolicyViolations) > 0 {
			logProgress("[!] Policy Gate: Detected %d policy violation(s)\n", len(findings.PolicyViolations))
		}
	}

	if cfg.ScanSkills {
		cwd, _ := os.Getwd()
		homeDir, _ := os.UserHomeDir()
		skillFindings, filesScanned := skillscanner.ScanWorkspaceAndHome(cwd, homeDir)
		findings.SkillFindings = skillFindings
		logProgress("[+] Skill & Rules Scanner: Audited %d agent instruction/skill file(s) (%d finding(s))\n", filesScanned, len(skillFindings))
	}

	// 7. Local SQLite Persistence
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

	logProgress("[+] Storage: Persisted scan #%d results to %s\n", record.ID, cfg.OutputPath)

	// 8. Optional Opt-In Fleet Push (Zero-Telemetry by default; only runs when --push is explicitly set)
	if cfg.PushURL != "" {
		if err := fleet.PushReport(ctx, cfg.PushURL, cfg.PushKey, Version, auditedServers, stdioDiscovered, findings); err != nil {
			logProgress("[!] Fleet Push failed (%s): %v\n", cfg.PushURL, err)
		} else {
			logProgress("[+] Fleet Control Plane: Pushed posture report to %s\n", cfg.PushURL)
		}
	}
	logProgress("\n")

	// 9. Report Rendering
	rep := report.NewReporter(cfg.Format)
	_ = rep.RenderWithFindings(os.Stdout, record, auditedServers, stdioDiscovered, findings)

	if shouldFailScanWithFindings(cfg.FailOn, auditedServers, stdioDiscovered, findings) {
		os.Exit(2)
	}
}

func shouldFailScan(failOn string, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer) bool {
	return shouldFailScanWithFindings(failOn, httpServers, stdioServers, types.SecurityFindings{})
}

func shouldFailScanWithFindings(failOn string, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer, findings types.SecurityFindings) bool {
	if failOn == "" {
		return false
	}
	if failOn == "any" {
		if len(findings.ToxicFlows) > 0 || len(findings.Shadowing) > 0 || len(findings.LockDrifts) > 0 || len(findings.PolicyViolations) > 0 || len(findings.SkillFindings) > 0 {
			return true
		}
		for _, s := range httpServers {
			if s.RiskLevel == types.RiskHigh || len(s.PoisoningFindings) > 0 || s.IntegrityStatus == types.IntegrityModified {
				return true
			}
		}
		for _, s := range stdioServers {
			if len(s.PoisoningFindings) > 0 || s.IntegrityStatus == types.IntegrityModified {
				return true
			}
		}
		return false
	}

	switch failOn {
	case "toxic":
		return len(findings.ToxicFlows) > 0
	case "shadowing":
		return len(findings.Shadowing) > 0
	case "drift":
		return len(findings.LockDrifts) > 0
	case "policy":
		return len(findings.PolicyViolations) > 0
	case "skills":
		return len(findings.SkillFindings) > 0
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
	if failOn == "high" && (len(findings.ToxicFlows) > 0 || len(findings.Shadowing) > 0 || len(findings.PolicyViolations) > 0) {
		return true
	}
	if failOn == "modified" {
		for _, s := range stdioServers {
			if s.IntegrityStatus == types.IntegrityModified {
				return true
			}
		}
	}
	if failOn == "poisoning" {
		for _, s := range stdioServers {
			if len(s.PoisoningFindings) > 0 {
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
	record, httpServers, err := store.GetLastScan(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read scan history from %s: %v\n", *dbPath, err)
		os.Exit(1)
	}
	var stdioServers []types.StdioDiscoveredServer
	if record != nil {
		stdioServers, _ = store.GetStdioDiscoveredServers(ctx, record.ID)
	}

	var findings types.SecurityFindings
	findings.ToxicFlows, findings.Shadowing = detector.AnalyzeCrossServerRisks(httpServers, stdioServers)

	rep := report.NewReporter(*format)
	if err := rep.RenderWithFindings(os.Stdout, record, httpServers, stdioServers, findings); err != nil {
		fmt.Fprintf(os.Stderr, "Report render error: %v\n", err)
		os.Exit(1)
	}
}

func formatProtectedSummary(total, lowRisk, mediumRisk int) string {
	if total == 0 {
		return "0 protected"
	}
	if lowRisk > 0 && mediumRisk > 0 {
		return fmt.Sprintf("%d protected [%d LOW risk, %d MEDIUM risk]", total, lowRisk, mediumRisk)
	}
	if mediumRisk > 0 {
		return fmt.Sprintf("%d protected [%d MEDIUM risk]", total, mediumRisk)
	}
	return fmt.Sprintf("%d protected [%d LOW risk]", total, lowRisk)
}
