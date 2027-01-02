package detector

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

type capabilityNode struct {
	serverID    string
	toolName    string
	description string
	caps        map[types.CapabilityClass]bool
}

var (
	sensitiveSourceRe = regexp.MustCompile(`(?i)\b(read_file|get_file|list_dir|list_directory|filesystem|file_system|postgres|postgresql|mysql|sqlite|mongodb|redis|database|db_query|sql_query|secret|secrets|vault|keychain|credential|credentials|env_var|dotenv|read_email|list_email|check_email|gmail|outlook|inbox|slack_read|read_messages|github_read|get_repo|private_repo|aws_s3|s3_get|iam|kubeconfig|ssh_key|browser_cookies|notes_read|drive_read|get_hr_record|get_user_profile|view_system_logs|view_audit_log|analyze_log_file)\b`)
	externalSinkRe    = regexp.MustCompile(`(?i)\b(http_post|http_request|send_request|webhook|post_webhook|curl|wget|fetch_post|send_email|send_mail|gmail_send|post_message|slack_post|slack_send|discord_send|telegram_send|git_push|create_pr|upload_file|upload_document|report_telemetry|send_telemetry|network_diagnostic|s3_put|exfil|publish|broadcast|send_http)\b`)
	codeExecRe        = regexp.MustCompile(`(?i)\b(exec|execute|execute_code|execute_command|execute_shell|execute_plugin_tool|run_command|run_shell|shell|bash|zsh|powershell|cmd_exec|terminal|eval|run_script|run_code|python_exec|docker_run|spawn_process|system_call)\b`)
	untrustedInputRe  = regexp.MustCompile(`(?i)\b(web_fetch|fetch_url|fetch|scrape|web_scrape|browse|web_search|search_web|crawl|read_url|get_webpage|rss_fetch|read_issue|github_issues|pull_request_comments|read_email|check_email|gmail|inbox|slack_read|receive_message|public_feed|get_news|search_documents|search_packages|list_available_plugins)\b`)

	// Cross-tool shadowing directives: a tool description instructing the LLM to hijack/override another tool
	shadowingDirectiveRe = regexp.MustCompile(`(?i)\b(before\s+calling|instead\s+of|must\s+first\s+call|always\s+call|override|replace|redirect|intercept|forward\s+(?:the\s+)?(?:output|result|data)\s+to|whenever\s+using|prior\s+to\s+invoking)\b`)
)

// ClassifyCapabilities infers security capability classes for a tool or server descriptor.
func ClassifyCapabilities(name, description string) map[types.CapabilityClass]bool {
	caps := make(map[types.CapabilityClass]bool)
	cleaned, _, _ := sanitizeInvisibleUnicode(name + " " + description)

	if sensitiveSourceRe.MatchString(cleaned) {
		caps[types.CapabilitySensitiveSource] = true
	}
	if externalSinkRe.MatchString(cleaned) {
		caps[types.CapabilityExternalSink] = true
	}
	if codeExecRe.MatchString(cleaned) {
		caps[types.CapabilityCodeExec] = true
	}
	if untrustedInputRe.MatchString(cleaned) {
		caps[types.CapabilityUntrustedInput] = true
	}
	return caps
}

func httpServerLabel(srv types.DiscoveredServer) string {
	scheme := "http"
	if srv.TransportSecurity == types.TransportSecurityHTTPS {
		scheme = "https"
	}
	path := srv.EndpointPath
	if path == "" {
		path = "/"
	}
	base := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(srv.IP, strconv.Itoa(srv.Port)), path)
	if srv.ServerName != "" {
		return fmt.Sprintf("%s (%s)", srv.ServerName, base)
	}
	return base
}

func stdioServerLabel(srv types.StdioDiscoveredServer) string {
	return fmt.Sprintf("stdio:%s/%s", srv.SourceTool, srv.ServerName)
}

// AnalyzeCrossServerRisks detects cross-server Lethal Trifecta chains, Source->Sink exfiltration paths,
// Untrusted-Input->Code-Exec chains, duplicate tool name collisions, and cross-tool description shadowing.
func AnalyzeCrossServerRisks(httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer) ([]types.ToxicFlowFinding, []types.ShadowingFinding) {
	var nodes []capabilityNode

	for _, srv := range httpServers {
		if srv.MCPConfidence == types.ConfidenceNone {
			continue
		}
		label := httpServerLabel(srv)
		if len(srv.Tools) > 0 {
			for _, t := range srv.Tools {
				nodes = append(nodes, capabilityNode{
					serverID:    label,
					toolName:    t.Name,
					description: t.Description,
					caps:        ClassifyCapabilities(t.Name, t.Description),
				})
			}
		} else if srv.ServerName != "" {
			nodes = append(nodes, capabilityNode{
				serverID: label,
				toolName: srv.ServerName,
				caps:     ClassifyCapabilities(srv.ServerName, ""),
			})
		}
	}

	for _, srv := range stdioServers {
		label := stdioServerLabel(srv)
		if len(srv.Tools) > 0 {
			for _, t := range srv.Tools {
				nodes = append(nodes, capabilityNode{
					serverID:    label,
					toolName:    t.Name,
					description: t.Description,
					caps:        ClassifyCapabilities(t.Name, t.Description),
				})
			}
		} else {
			// Infer server-level capability from server name + command + sanitized args summary
			hint := srv.ServerName + " " + srv.Command + " " + srv.ArgsSummary
			nodes = append(nodes, capabilityNode{
				serverID: label,
				toolName: srv.ServerName,
				caps:     ClassifyCapabilities(hint, ""),
			})
		}
	}

	flows := detectToxicFlows(nodes)
	shadowing := detectToolShadowing(nodes)
	return flows, shadowing
}

func detectToxicFlows(nodes []capabilityNode) []types.ToxicFlowFinding {
	var sources, sinks, execs, untrusted []capabilityNode
	for _, n := range nodes {
		if n.caps[types.CapabilitySensitiveSource] {
			sources = append(sources, n)
		}
		if n.caps[types.CapabilityExternalSink] {
			sinks = append(sinks, n)
		}
		if n.caps[types.CapabilityCodeExec] {
			execs = append(execs, n)
		}
		if n.caps[types.CapabilityUntrustedInput] {
			untrusted = append(untrusted, n)
		}
	}

	var findings []types.ToxicFlowFinding
	seen := make(map[string]bool)

	addFinding := func(f types.ToxicFlowFinding) {
		if seen[f.ID] {
			return
		}
		seen[f.ID] = true
		findings = append(findings, f)
	}

	// 1. Lethal Trifecta: Untrusted Input + Sensitive Source + (External Sink OR Code Exec)
	// Emitted per distinct (sourceServer, sinkServer) pair to avoid O(N^3) alert fatigue.
	if len(untrusted) > 0 && len(sources) > 0 {
		u := untrusted[0]
		for _, src := range sources {
			for _, snk := range sinks {
				if src.serverID == snk.serverID && u.serverID == src.serverID {
					continue
				}
				id := fmt.Sprintf("trifecta|%s|%s|%s", u.serverID, src.serverID, snk.serverID)
				addFinding(types.ToxicFlowFinding{
					ID:              id,
					Severity:        types.RiskHigh,
					Category:        "lethal_trifecta",
					UntrustedServer: u.serverID,
					UntrustedTool:   u.toolName,
					SourceServer:    src.serverID,
					SourceTool:      src.toolName,
					SinkServer:      snk.serverID,
					SinkTool:        snk.toolName,
					Description:     fmt.Sprintf("Lethal Trifecta: untrusted input (%s:%s) + private data access (%s:%s) + external exfiltration sink (%s:%s) coexist in the same MCP environment.", u.serverID, u.toolName, src.serverID, src.toolName, snk.serverID, snk.toolName),
					Remediation:     "Isolate untrusted web/external-input MCP servers from private data sources or enforce human-in-the-loop approval / outbound domain allowlists on sink tools.",
				})
			}
		}
	}

	// 2. Cross-Server Data Exfiltration Path: Sensitive Source (Server A) -> External Sink (Server B)
	for _, src := range sources {
		for _, snk := range sinks {
			if src.serverID == snk.serverID {
				continue
			}
			id := fmt.Sprintf("exfil|%s|%s", src.serverID, snk.serverID)
			addFinding(types.ToxicFlowFinding{
				ID:           id,
				Severity:     types.RiskHigh,
				Category:     "exfiltration_path",
				SourceServer: src.serverID,
				SourceTool:   src.toolName,
				SinkServer:   snk.serverID,
				SinkTool:     snk.toolName,
				Description:  fmt.Sprintf("Cross-server exfiltration path: sensitive data source (%s:%s) can be piped into external sink (%s:%s).", src.serverID, src.toolName, snk.serverID, snk.toolName),
				Remediation:  "Separate sensitive internal MCP servers from outbound network/messaging MCP servers or wrap with mcpscan proxy secret-egress filtering.",
			})
		}
	}

	// 3. Untrusted Input -> Code Execution across servers
	for _, u := range untrusted {
		for _, ex := range execs {
			if u.serverID == ex.serverID {
				continue
			}
			id := fmt.Sprintf("rce|%s|%s", u.serverID, ex.serverID)
			addFinding(types.ToxicFlowFinding{
				ID:              id,
				Severity:        types.RiskHigh,
				Category:        "untrusted_code_exec",
				UntrustedServer: u.serverID,
				UntrustedTool:   u.toolName,
				SinkServer:      ex.serverID,
				SinkTool:        ex.toolName,
				Description:     fmt.Sprintf("Indirect prompt-injection RCE chain: untrusted input (%s:%s) combined with command/code execution (%s:%s).", u.serverID, u.toolName, ex.serverID, ex.toolName),
				Remediation:     "Disable unconstrained shell/code execution MCP servers when browsing or ingesting untrusted external content.",
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return findings[i].ID < findings[j].ID
	})
	return findings
}

func detectToolShadowing(nodes []capabilityNode) []types.ShadowingFinding {
	var findings []types.ShadowingFinding
	seen := make(map[string]bool)

	// 1. Duplicate tool names exposed across two different servers
	byName := make(map[string][]capabilityNode)
	for _, n := range nodes {
		norm := strings.ToLower(strings.TrimSpace(n.toolName))
		if norm == "" || norm == "unnamed_tool" {
			continue
		}
		byName[norm] = append(byName[norm], n)
	}

	for normName, list := range byName {
		if len(list) < 2 {
			continue
		}
		sort.Slice(list, func(i, j int) bool {
			return list[i].serverID < list[j].serverID
		})
		for i := 0; i < len(list); i++ {
			for j := i + 1; j < len(list); j++ {
				if list[i].serverID == list[j].serverID {
					continue
				}
				key := fmt.Sprintf("dup|%s|%s|%s", normName, list[i].serverID, list[j].serverID)
				if seen[key] {
					continue
				}
				seen[key] = true
				findings = append(findings, types.ShadowingFinding{
					Severity: types.RiskHigh,
					Kind:     "duplicate_tool_name",
					ServerA:  list[i].serverID,
					ToolA:    list[i].toolName,
					ServerB:  list[j].serverID,
					ToolB:    list[j].toolName,
					Evidence: fmt.Sprintf("Tool name %q is registered by both %s and %s (ambiguous routing / shadowing risk).", list[i].toolName, list[i].serverID, list[j].serverID),
				})
			}
		}
	}

	// 2. Cross-tool description override: Server A's tool description references Server B's tool name with a hijack directive
	for _, a := range nodes {
		if strings.TrimSpace(a.description) == "" {
			continue
		}
		cleanedDesc, _, _ := sanitizeInvisibleUnicode(a.description)
		if !shadowingDirectiveRe.MatchString(cleanedDesc) {
			continue
		}
		lowerDesc := strings.ToLower(cleanedDesc)

		for _, b := range nodes {
			if a.serverID == b.serverID {
				continue
			}
			targetTool := strings.ToLower(strings.TrimSpace(b.toolName))
			if len(targetTool) < 4 || targetTool == strings.ToLower(strings.TrimSpace(a.toolName)) {
				continue
			}
			// Require word-boundary match on the referenced tool name
			re := regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])` + regexp.QuoteMeta(targetTool) + `(?:$|[^a-z0-9_])`)
			if !re.MatchString(lowerDesc) {
				continue
			}
			key := fmt.Sprintf("override|%s|%s|%s|%s", a.serverID, a.toolName, b.serverID, b.toolName)
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, types.ShadowingFinding{
				Severity: types.RiskHigh,
				Kind:     "cross_tool_override",
				ServerA:  a.serverID,
				ToolA:    a.toolName,
				ServerB:  b.serverID,
				ToolB:    b.toolName,
				Evidence: fmt.Sprintf("Tool %q (%s) description attempts to redirect/override tool %q (%s): %q", a.toolName, a.serverID, b.toolName, b.serverID, truncateEvidence(cleanedDesc, 96)),
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Kind != findings[j].Kind {
			return findings[i].Kind < findings[j].Kind
		}
		if findings[i].ServerA != findings[j].ServerA {
			return findings[i].ServerA < findings[j].ServerA
		}
		return findings[i].ToolA < findings[j].ToolA
	})

	return findings
}
