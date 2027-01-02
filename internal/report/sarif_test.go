package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestReport_SARIFFormat(t *testing.T) {
	rep := NewReporter("sarif")
	var buf bytes.Buffer

	rec := &types.ScanRecord{
		ID:          1,
		TargetRange: "192.168.1.10",
		ToolVersion: "v1.3.0",
	}

	httpServers := []types.DiscoveredServer{
		{
			IP:                "192.168.1.10",
			Port:              8000,
			EndpointPath:      "/mcp",
			TransportSecurity: types.TransportSecurityPlaintext,
			MCPConfidence:     types.ConfidenceConfirmed,
			AuthStatus:        types.AuthUnprotected,
			RiskLevel:         types.RiskHigh,
			IntegrityStatus:   types.IntegrityModified,
			DangerousParams: []types.DangerousParameter{
				{ToolName: "run", ParamName: "command", ParamType: "string"},
			},
			PoisoningFindings: []types.PoisoningFinding{
				{ToolName: "run", RuleID: "hidden_instruction_tag", Severity: types.RiskHigh, Evidence: "<IMPORTANT>"},
			},
		},
	}

	stdioServers := []types.StdioDiscoveredServer{
		{
			SourceTool:      "Cursor",
			ConfigFile:      "/home/user/.cursor/mcp.json",
			ServerName:      "local-fs",
			IntegrityStatus: types.IntegrityModified,
		},
	}

	if err := rep.Render(&buf, rec, httpServers, stdioServers); err != nil {
		t.Fatalf("SARIF render error: %v", err)
	}

	var parsed sarifLog
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}

	if parsed.Version != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %q", parsed.Version)
	}
	if len(parsed.Runs) != 1 {
		t.Fatalf("expected 1 SARIF run, got %d", len(parsed.Runs))
	}
	if len(parsed.Runs[0].Tool.Driver.Rules) != 10 {
		t.Fatalf("expected 10 SARIF rules, got %d", len(parsed.Runs[0].Tool.Driver.Rules))
	}
	// Expect MCP001, MCP002, MCP003, MCP004, MCP005 (http), MCP005 (stdio) = 6 results.
	if len(parsed.Runs[0].Results) != 6 {
		t.Fatalf("expected 6 SARIF results, got %d: %+v", len(parsed.Runs[0].Results), parsed.Runs[0].Results)
	}
}
