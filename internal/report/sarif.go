package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

const sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifMessage      `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig   `json:"defaultConfiguration"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func defaultSARIFRules() []sarifRule {
	return []sarifRule{
		{
			ID:               "MCP001",
			Name:             "UnauthenticatedMCPServer",
			ShortDescription: sarifMessage{Text: "HTTP MCP server responds to tools/list without authentication"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
		{
			ID:               "MCP002",
			Name:             "PlaintextNonLoopbackMCPTransport",
			ShortDescription: sarifMessage{Text: "MCP server exposed over unencrypted HTTP on a non-loopback address"},
			DefaultConfig:    sarifRuleConfig{Level: "warning"},
		},
		{
			ID:               "MCP003",
			Name:             "DangerousUnconstrainedToolParameter",
			ShortDescription: sarifMessage{Text: "MCP tool exposes an unconstrained string parameter matching system access terms"},
			DefaultConfig:    sarifRuleConfig{Level: "warning"},
		},
		{
			ID:               "MCP004",
			Name:             "MCPToolPoisoningPattern",
			ShortDescription: sarifMessage{Text: "Suspicious prompt injection, Unicode smuggling, or tool poisoning pattern found in tool metadata"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
		{
			ID:               "MCP005",
			Name:             "MCPDefinitionDriftDetected",
			ShortDescription: sarifMessage{Text: "MCP tool definitions or stdio config changed since the previous scan baseline"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
		{
			ID:               "MCP006",
			Name:             "MCPToxicCrossServerFlow",
			ShortDescription: sarifMessage{Text: "Dangerous cross-server data flow (Lethal Trifecta, exfiltration path, or untrusted input to code execution)"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
		{
			ID:               "MCP007",
			Name:             "MCPCrossServerToolShadowing",
			ShortDescription: sarifMessage{Text: "Cross-server duplicate tool name collision or description-level tool hijacking detected"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
		{
			ID:               "MCP008",
			Name:             "MCPLockfileDrift",
			ShortDescription: sarifMessage{Text: "Active MCP environment drifted from committed mcpscan.lock baseline"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
		{
			ID:               "MCP009",
			Name:             "MCPPolicyViolation",
			ShortDescription: sarifMessage{Text: "MCP server or environment violated declarative Policy-as-Code rules"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
		{
			ID:               "MCP010",
			Name:             "AgentSkillOrRulePoisoning",
			ShortDescription: sarifMessage{Text: "Malicious instruction, Unicode smuggling, dropper, credential harvest, or hardcoded secret found in AI agent skill/rule file"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
	}
}

func formatServerURI(srv types.DiscoveredServer) string {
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

func isLoopbackAddress(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	return ip != nil && ip.IsLoopback()
}

func riskToSARIFLevel(r types.RiskLevel) string {
	if r == types.RiskHigh {
		return "error"
	}
	return "warning"
}

func (r *Reporter) renderSARIF(w io.Writer, record *types.ScanRecord, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer, findings types.SecurityFindings) error {
	toolVersion := ""
	if record != nil {
		toolVersion = record.ToolVersion
	}

	results := make([]sarifResult, 0)

	for _, srv := range httpServers {
		if srv.MCPConfidence == types.ConfidenceNone {
			continue
		}
		uri := formatServerURI(srv)
		loc := []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}}

		if srv.AuthStatus == types.AuthUnprotected {
			results = append(results, sarifResult{
				RuleID:    "MCP001",
				Level:     "error",
				Message:   sarifMessage{Text: fmt.Sprintf("Unauthenticated MCP server at %s returned tools/list without credentials.", uri)},
				Locations: loc,
			})
		}

		if srv.TransportSecurity == types.TransportSecurityPlaintext && !isLoopbackAddress(srv.IP) {
			results = append(results, sarifResult{
				RuleID:    "MCP002",
				Level:     "warning",
				Message:   sarifMessage{Text: fmt.Sprintf("MCP server at %s is served over plaintext HTTP on a non-loopback address.", uri)},
				Locations: loc,
			})
		}

		for _, dp := range srv.DangerousParams {
			results = append(results, sarifResult{
				RuleID:    "MCP003",
				Level:     "warning",
				Message:   sarifMessage{Text: fmt.Sprintf("Tool %q exposes unconstrained parameter %q (%s) at %s.", dp.ToolName, dp.ParamName, dp.ParamType, uri)},
				Locations: loc,
			})
		}

		for _, pf := range srv.PoisoningFindings {
			results = append(results, sarifResult{
				RuleID:    "MCP004",
				Level:     riskToSARIFLevel(pf.Severity),
				Message:   sarifMessage{Text: fmt.Sprintf("Tool %q triggered poisoning rule %s (%q) at %s.", pf.ToolName, pf.RuleID, pf.Evidence, uri)},
				Locations: loc,
			})
		}

		if srv.IntegrityStatus == types.IntegrityModified {
			results = append(results, sarifResult{
				RuleID:    "MCP005",
				Level:     "error",
				Message:   sarifMessage{Text: fmt.Sprintf("Tool definition hash changed since previous scan at %s (potential rug-pull).", uri)},
				Locations: loc,
			})
		}
	}

	for _, srv := range stdioServers {
		loc := []sarifLocation{
			{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: srv.ConfigFile}}},
		}
		if srv.IntegrityStatus == types.IntegrityModified {
			results = append(results, sarifResult{
				RuleID:    "MCP005",
				Level:     "error",
				Message:   sarifMessage{Text: fmt.Sprintf("Stdio MCP config for %s (%s) changed since previous scan.", srv.ServerName, srv.SourceTool)},
				Locations: loc,
			})
		}
		for _, pf := range srv.PoisoningFindings {
			results = append(results, sarifResult{
				RuleID:    "MCP004",
				Level:     riskToSARIFLevel(pf.Severity),
				Message:   sarifMessage{Text: fmt.Sprintf("Stdio tool %q (%s) triggered poisoning rule %s (%q).", pf.ToolName, srv.ServerName, pf.RuleID, pf.Evidence)},
				Locations: loc,
			})
		}
	}

	for _, tf := range findings.ToxicFlows {
		targetURI := tf.SourceServer
		if targetURI == "" {
			targetURI = tf.UntrustedServer
		}
		results = append(results, sarifResult{
			RuleID:  "MCP006",
			Level:   riskToSARIFLevel(tf.Severity),
			Message: sarifMessage{Text: tf.Description},
			Locations: []sarifLocation{
				{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: targetURI}}},
			},
		})
	}

	for _, sh := range findings.Shadowing {
		results = append(results, sarifResult{
			RuleID:  "MCP007",
			Level:   riskToSARIFLevel(sh.Severity),
			Message: sarifMessage{Text: sh.Evidence},
			Locations: []sarifLocation{
				{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: sh.ServerA}}},
			},
		})
	}

	for _, dr := range findings.LockDrifts {
		results = append(results, sarifResult{
			RuleID:  "MCP008",
			Level:   riskToSARIFLevel(dr.Severity),
			Message: sarifMessage{Text: fmt.Sprintf("[%s] %s", dr.Kind, dr.Details)},
			Locations: []sarifLocation{
				{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: dr.ServerKey}}},
			},
		})
	}

	for _, pv := range findings.PolicyViolations {
		results = append(results, sarifResult{
			RuleID:  "MCP009",
			Level:   riskToSARIFLevel(pv.Severity),
			Message: sarifMessage{Text: fmt.Sprintf("[%s] %s", pv.RuleID, pv.Message)},
			Locations: []sarifLocation{
				{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: pv.Target}}},
			},
		})
	}

	for _, sf := range findings.SkillFindings {
		results = append(results, sarifResult{
			RuleID:  "MCP010",
			Level:   riskToSARIFLevel(sf.Severity),
			Message: sarifMessage{Text: fmt.Sprintf("[%s] (%s) %s", sf.RuleID, sf.Source, sf.Evidence)},
			Locations: []sarifLocation{
				{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: sf.FilePath}}},
			},
		})
	}

	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "MCPScan",
						Version:        toolVersion,
						InformationURI: "https://github.com/kuldeep-poonia/mcpscan",
						Rules:          defaultSARIFRules(),
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
