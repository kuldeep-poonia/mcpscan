// Package report handles formatting and rendering scan results to stdout (table, JSON, or SARIF).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

// LimitationNotice discloses scope boundaries on all rendered table reports.
const LimitationNotice = `
[NOTICE - KNOWN SCAN LIMITATIONS]
- Transport Modes: MCPScan audits HTTP/Streamable HTTP network transports (/, /mcp, /sse) and local AI tool stdio configs.
- Transport Security: Evaluates wire encryption (plaintext HTTP vs HTTPS/TLS presence without certificate chain validation). Plaintext exposure on loopback (127.0.0.1) has lower risk than over routable subnets.
- Parameter Danger Heuristic: Checks parameter names and unconstrained types in tools/list for system-level access terms (command, path, sql, etc.) without semantic LLM analysis.
- Tool Poisoning Heuristic: Scans tool descriptions and input schemas for hidden instruction tags, Unicode smuggling, prompt overrides, concealment directives, and sensitive file references offline.
- Cross-Server Analysis: Infers Toxic Flows (Lethal Trifecta, Source->Sink exfiltration, Untrusted->CodeExec) and Tool Shadowing across discovered HTTP and Stdio servers.
- Tool & Config Integrity: Compares canonical hashes of tool definitions and stdio configs across scans and optional mcpscan.lock baselines.
- Registry Scope: Stdio inspection checks 8 known AI tools (Claude Desktop, Claude Code, Cursor, Windsurf, Antigravity, VS Code, Cline, Zed) plus workspace configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json); no filesystem-wide search.
- Process Matching: OS process cross-referencing is heuristic/best-effort (non-elevated read-only inspection).
- Credential Security: Zero environment secrets are stored or logged; CLI arguments are masked.
- HTTP Confidence Levels: confirmed | likely | unverifiable_protected | none
- Stdio Confidence Levels: confirmed (active process) | likely (configured, dormant)
`

// JSONReportPayload represents the structured output for JSON reports.
type JSONReportPayload struct {
	Limitations       []string                      `json:"known_limitations"`
	ScanMetadata      *types.ScanRecord             `json:"scan_metadata"`
	Summary           types.SummaryCounts           `json:"summary"`
	DiscoveredServers []types.DiscoveredServer      `json:"discovered_servers"`
	StdioServers      []types.StdioDiscoveredServer `json:"stdio_servers,omitempty"`
	SecurityFindings  types.SecurityFindings        `json:"security_findings,omitempty"`
}

// Reporter manages output formatting for scan results.
type Reporter struct {
	format string
}

// NewReporter constructs a Reporter with specified format ("table", "json", or "sarif").
func NewReporter(format string) *Reporter {
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "json" && format != "sarif" {
		format = "table"
	}
	return &Reporter{format: format}
}

// Render writes formatted scan results and limitation disclosure to w.
func (r *Reporter) Render(w io.Writer, record *types.ScanRecord, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer) error {
	return r.RenderWithFindings(w, record, httpServers, stdioServers, types.SecurityFindings{})
}

// RenderWithFindings writes formatted scan results including cross-server, lockfile, and policy findings.
func (r *Reporter) RenderWithFindings(w io.Writer, record *types.ScanRecord, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer, findings types.SecurityFindings) error {
	switch r.format {
	case "json":
		return r.renderJSON(w, record, httpServers, stdioServers, findings)
	case "sarif":
		return r.renderSARIF(w, record, httpServers, stdioServers, findings)
	default:
		return r.renderTable(w, record, httpServers, stdioServers, findings)
	}
}

func (r *Reporter) renderTable(w io.Writer, record *types.ScanRecord, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer, findings types.SecurityFindings) error {
	if _, err := io.WriteString(w, LimitationNotice+"\n"); err != nil {
		return err
	}

	c := types.CalculateSummaryCounts(httpServers, stdioServers)

	if len(httpServers) > 0 {
		fmt.Fprintln(w, "DISCOVERED HTTP MCP SERVERS:")
		tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
		fmt.Fprintln(tw, "TARGET IP:PORT\tTRANSPORT SECURITY\tMCP CONFIDENCE\tPROTOCOL VERSION\tAUTH STATUS\tRISK LEVEL\tINTEGRITY\tDANGEROUS PARAMS\tPOISONING")
		fmt.Fprintln(tw, "--------------\t------------------\t--------------\t----------------\t-----------\t----------\t---------\t----------------\t---------")

		for _, srv := range httpServers {
			targetAddr := net.JoinHostPort(srv.IP, strconv.Itoa(srv.Port))
			if srv.EndpointPath != "" && srv.EndpointPath != "/" {
				targetAddr += srv.EndpointPath
			}

			transSec := string(srv.TransportSecurity)
			if transSec == "" {
				transSec = string(types.TransportSecurityNotEvaluated)
			}

			integrityStr := string(srv.IntegrityStatus)
			if integrityStr == "" {
				integrityStr = string(types.IntegrityNotEvaluated)
			}
			if srv.IntegrityStatus == types.IntegrityModified {
				integrityStr = "MODIFIED"
			} else if srv.IntegrityStatus == types.IntegrityReplaced {
				integrityStr = "replaced"
			}

			dangerStr := "N/A (unreachable)"
			poisonStr := "N/A"
			if srv.MCPConfidence == types.ConfidenceConfirmed {
				if len(srv.DangerousParams) > 0 {
					var paramSummaries []string
					for _, dp := range srv.DangerousParams {
						paramSummaries = append(paramSummaries, fmt.Sprintf("%s.%s", dp.ToolName, dp.ParamName))
					}
					joined := strings.Join(paramSummaries, ", ")
					if len(joined) > 30 {
						joined = joined[:27] + "..."
					}
					dangerStr = fmt.Sprintf("%d flagged (%s)", len(srv.DangerousParams), joined)
				} else {
					dangerStr = "0 flagged (safe)"
				}

				if len(srv.PoisoningFindings) > 0 {
					var ruleSummaries []string
					for _, pf := range srv.PoisoningFindings {
						ruleSummaries = append(ruleSummaries, fmt.Sprintf("%s:%s", pf.ToolName, pf.RuleID))
					}
					joined := strings.Join(ruleSummaries, ", ")
					if len(joined) > 30 {
						joined = joined[:27] + "..."
					}
					poisonStr = fmt.Sprintf("%d ALERT (%s)", len(srv.PoisoningFindings), joined)
				} else {
					poisonStr = "0 flagged"
				}
			}

			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				targetAddr,
				transSec,
				srv.MCPConfidence,
				srv.ProtocolVersion,
				srv.AuthStatus,
				srv.RiskLevel,
				integrityStr,
				dangerStr,
				poisonStr,
			)
		}
		_ = tw.Flush()
		fmt.Fprintln(w, "")
	}

	if len(stdioServers) > 0 {
		fmt.Fprintln(w, "STDIO-TRANSPORT MCP SERVERS (LOCAL CONFIGS):")
		tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
		fmt.Fprintln(tw, "AI TOOL\tSERVER NAME\tCOMMAND\tARGS SUMMARY\tCONFIDENCE\tPROCESS MATCH\tHAS ENV\tINTEGRITY")
		fmt.Fprintln(tw, "-------\t-----------\t-------\t------------\t----------\t-------------\t-------\t---------")

		for _, srv := range stdioServers {
			procMatchStr := "No"
			if srv.ProcessMatchFound {
				if srv.MatchedPID > 0 {
					procMatchStr = fmt.Sprintf("Yes (PID %d)", srv.MatchedPID)
				} else {
					procMatchStr = "Yes"
				}
			}

			hasEnvStr := "No"
			if srv.HasEnvBlock {
				hasEnvStr = "Yes"
			}

			argsDisplay := srv.ArgsSummary
			if len(argsDisplay) > 40 {
				argsDisplay = argsDisplay[:37] + "..."
			}
			if argsDisplay == "" {
				argsDisplay = "-"
			}

			integrityStr := string(srv.IntegrityStatus)
			if integrityStr == "" {
				integrityStr = string(types.IntegrityNotEvaluated)
			}
			if srv.IntegrityStatus == types.IntegrityModified {
				integrityStr = "MODIFIED"
			}

			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				srv.SourceTool,
				srv.ServerName,
				srv.Command,
				argsDisplay,
				srv.MCPConfidence,
				procMatchStr,
				hasEnvStr,
				integrityStr,
			)
		}
		_ = tw.Flush()
		fmt.Fprintln(w, "")
	}

	if len(findings.ToxicFlows) > 0 {
		fmt.Fprintln(w, "CROSS-SERVER TOXIC FLOWS (CRITICAL):")
		for _, tf := range findings.ToxicFlows {
			fmt.Fprintf(w, "  [%s] (%s) %s\n", tf.Severity, tf.Category, tf.Description)
		}
		fmt.Fprintln(w, "")
	}

	if len(findings.Shadowing) > 0 {
		fmt.Fprintln(w, "CROSS-SERVER TOOL SHADOWING:")
		for _, sh := range findings.Shadowing {
			fmt.Fprintf(w, "  [%s] (%s) %s\n", sh.Severity, sh.Kind, sh.Evidence)
		}
		fmt.Fprintln(w, "")
	}

	if len(findings.LockDrifts) > 0 {
		fmt.Fprintln(w, "LOCKFILE DRIFT FINDINGS:")
		for _, dr := range findings.LockDrifts {
			fmt.Fprintf(w, "  [%s] (%s) %s: %s\n", dr.Severity, dr.Kind, dr.ServerKey, dr.Details)
		}
		fmt.Fprintln(w, "")
	}

	if len(findings.PolicyViolations) > 0 {
		fmt.Fprintln(w, "POLICY VIOLATIONS:")
		for _, pv := range findings.PolicyViolations {
			fmt.Fprintf(w, "  [%s] (%s) %s: %s\n", pv.Severity, pv.RuleID, pv.Target, pv.Message)
		}
		fmt.Fprintln(w, "")
	}

	var summary string
	if c.Evaluated == 0 {
		summary = fmt.Sprintf("Scan complete. HTTP: %d confirmed, %d likely, %d unverifiable, %d non-MCP.",
			c.Confirmed, c.Likely, c.Unverifiable, c.None)
	} else {
		protectedStr := formatProtectedSummary(c.Protected, c.ProtectedLowRisk, c.ProtectedMediumRisk)
		summary = fmt.Sprintf("Scan complete. HTTP Confidence: %d confirmed, %d likely, %d unverifiable, %d non-MCP. Auth Status: %d unprotected (%d HIGH risk), %s, %d unknown.",
			c.Confirmed, c.Likely, c.Unverifiable, c.None, c.Unprotected, c.HighRisk, protectedStr, c.Unknown)
	}

	if c.PoisoningTotal > 0 {
		summary += fmt.Sprintf(" Tool Poisoning: %d finding(s).", c.PoisoningTotal)
	}
	if len(findings.ToxicFlows) > 0 {
		summary += fmt.Sprintf(" Toxic Flows: %d.", len(findings.ToxicFlows))
	}
	if len(findings.Shadowing) > 0 {
		summary += fmt.Sprintf(" Tool Shadowing: %d.", len(findings.Shadowing))
	}
	if len(findings.LockDrifts) > 0 {
		summary += fmt.Sprintf(" Lockfile Drifts: %d.", len(findings.LockDrifts))
	}
	if len(findings.PolicyViolations) > 0 {
		summary += fmt.Sprintf(" Policy Violations: %d.", len(findings.PolicyViolations))
	}
	if len(findings.SkillFindings) > 0 {
		summary += fmt.Sprintf(" Agent Skill/Rule Findings: %d.", len(findings.SkillFindings))
	}

	if c.StdioTotal > 0 {
		summary += fmt.Sprintf(" Stdio: %d confirmed (active process), %d likely (dormant).",
			c.StdioConfirmed, c.StdioLikely)
	}
	summary += "\n"

	_, err := io.WriteString(w, summary)
	return err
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

func (r *Reporter) renderJSON(w io.Writer, record *types.ScanRecord, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer, findings types.SecurityFindings) error {
	if httpServers == nil {
		httpServers = []types.DiscoveredServer{}
	}
	if stdioServers == nil {
		stdioServers = []types.StdioDiscoveredServer{}
	}

	c := types.CalculateSummaryCounts(httpServers, stdioServers)

	payload := JSONReportPayload{
		Limitations: []string{
			"Transport Modes: MCPScan audits HTTP/Streamable HTTP network transports (/, /mcp, /sse) and local AI tool stdio configs.",
			"Transport Security: Evaluates wire encryption (plaintext HTTP vs HTTPS/TLS presence without certificate chain validation). Plaintext exposure on loopback (127.0.0.1) has lower risk than over routable subnets.",
			"Parameter Danger Heuristic: Checks parameter names and unconstrained types in tools/list for system-level access terms (command, path, sql, etc.) without semantic LLM analysis.",
			"Tool Poisoning Heuristic: Scans tool descriptions and input schemas for hidden instruction tags, Unicode smuggling, prompt overrides, concealment directives, and sensitive file references offline.",
			"Cross-Server Analysis: Infers Toxic Flows (Lethal Trifecta, Source->Sink exfiltration, Untrusted->CodeExec) and Tool Shadowing across discovered HTTP and Stdio servers.",
			"Tool & Config Integrity: Compares canonical hashes of tool definitions and stdio configs across scans and optional mcpscan.lock baselines.",
			"Registry Scope: Stdio inspection checks 8 known AI tools (Claude Desktop, Claude Code, Cursor, Windsurf, Antigravity, VS Code, Cline, Zed) plus workspace configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json); no filesystem-wide search.",
			"Process Matching: OS process cross-referencing is heuristic/best-effort (non-elevated read-only inspection).",
			"Credential Security: Zero environment secrets are stored or logged; CLI arguments are masked.",
		},
		ScanMetadata:      record,
		Summary:           c,
		DiscoveredServers: httpServers,
		StdioServers:      stdioServers,
		SecurityFindings:  findings,
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}
