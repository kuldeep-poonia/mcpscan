package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestRenderWithFindingsSARIFJSONAndTable(t *testing.T) {
	rec := &types.ScanRecord{ID: 1, ToolVersion: "v2.0.0-dev"}
	findings := types.SecurityFindings{
		ToxicFlows: []types.ToxicFlowFinding{
			{
				ID:           "exfil|corp-db|web-post",
				Severity:     types.RiskHigh,
				Category:     "exfiltration_path",
				SourceServer: "corp-db",
				SinkServer:   "web-post",
				Description:  "Cross-server exfiltration path from corp-db to web-post.",
			},
		},
		Shadowing: []types.ShadowingFinding{
			{
				Severity: types.RiskHigh,
				Kind:     "duplicate_tool_name",
				ServerA:  "srv-a",
				ToolA:    "read_file",
				ServerB:  "srv-b",
				ToolB:    "read_file",
				Evidence: "Duplicate tool name read_file across srv-a and srv-b.",
			},
		},
		LockDrifts: []types.LockfileDrift{
			{
				ServerKey: "http://10.0.0.5:8080/mcp",
				Transport: types.TransportHTTP,
				Kind:      "hash_mismatch",
				Severity:  types.RiskHigh,
				Details:   "Tool definition hash changed (potential rug-pull).",
			},
		},
		PolicyViolations: []types.PolicyViolation{
			{
				RuleID:   "POL001",
				Severity: types.RiskHigh,
				Target:   "10.0.0.5:8080",
				Message:  "Policy require_auth violated.",
			},
		},
	}

	// 1. SARIF 2.1.0 must emit MCP006, MCP007, MCP008, MCP009
	var sarifBuf bytes.Buffer
	if err := NewReporter("sarif").RenderWithFindings(&sarifBuf, rec, nil, nil, findings); err != nil {
		t.Fatalf("SARIF render failed: %v", err)
	}
	var parsed sarifLog
	if err := json.Unmarshal(sarifBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 4 {
		t.Fatalf("expected 4 SARIF results (MCP006-MCP009), got %+v", parsed.Runs)
	}
	gotRules := map[string]bool{}
	for _, r := range parsed.Runs[0].Results {
		gotRules[r.RuleID] = true
	}
	for _, want := range []string{"MCP006", "MCP007", "MCP008", "MCP009"} {
		if !gotRules[want] {
			t.Errorf("missing expected SARIF rule %s in %+v", want, gotRules)
		}
	}

	// 2. JSON must embed security_findings cleanly
	var jsonBuf bytes.Buffer
	if err := NewReporter("json").RenderWithFindings(&jsonBuf, rec, nil, nil, findings); err != nil {
		t.Fatalf("JSON render failed: %v", err)
	}
	var jp JSONReportPayload
	if err := json.Unmarshal(jsonBuf.Bytes(), &jp); err != nil {
		t.Fatalf("invalid JSON payload: %v", err)
	}
	if len(jp.SecurityFindings.ToxicFlows) != 1 || len(jp.SecurityFindings.PolicyViolations) != 1 {
		t.Fatalf("missing security_findings in JSON report: %+v", jp.SecurityFindings)
	}

	// 3. Table must display all 4 new sections
	var tableBuf bytes.Buffer
	if err := NewReporter("table").RenderWithFindings(&tableBuf, rec, nil, nil, findings); err != nil {
		t.Fatalf("Table render failed: %v", err)
	}
	out := tableBuf.String()
	for _, heading := range []string{"CROSS-SERVER TOXIC FLOWS", "CROSS-SERVER TOOL SHADOWING", "LOCKFILE DRIFT FINDINGS", "POLICY VIOLATIONS"} {
		if !strings.Contains(out, heading) {
			t.Errorf("expected table output to contain %q", heading)
		}
	}
}
