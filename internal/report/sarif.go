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
			ShortDescription: sarifMessage{Text: "Suspicious prompt injection or tool poisoning pattern found in tool metadata"},
			DefaultConfig:    sarifRuleConfig{Level: "error"},
		},
		{
			ID:               "MCP005",
			Name:             "MCPDefinitionDriftDetected",
			ShortDescription: sarifMessage{Text: "MCP tool definitions or stdio config changed since the previous scan baseline"},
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

func (r *Reporter) renderSARIF(w io.Writer, record *types.ScanRecord, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer) error {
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
			lvl := "warning"
			if pf.Severity == types.RiskHigh {
				lvl = "error"
			}
			results = append(results, sarifResult{
				RuleID:    "MCP004",
				Level:     lvl,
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
		if srv.IntegrityStatus == types.IntegrityModified {
			results = append(results, sarifResult{
				RuleID:  "MCP005",
				Level:   "error",
				Message: sarifMessage{Text: fmt.Sprintf("Stdio MCP config for %s (%s) changed since previous scan.", srv.ServerName, srv.SourceTool)},
				Locations: []sarifLocation{
					{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: srv.ConfigFile}}},
				},
			})
		}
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
