package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestPolicyRejectsTyposAndUnknownFields(t *testing.T) {
	dir := t.TempDir()
	// Deliberate typo "requrie_auth" must fail loudly instead of silently passing
	p := filepath.Join(dir, "typo.json")
	if err := os.WriteFile(p, []byte(`{"version":1,"requrie_auth":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatalf("expected strict policy loader to reject typo field requrie_auth")
	}
}

func TestPolicyEvaluateComprehensiveRules(t *testing.T) {
	maxParams := 0
	p := Policy{
		Version:              1,
		RequireAuth:          true,
		ForbidPlaintextHTTP:  true,
		ForbidPoisoning:      true,
		ForbidToxicFlows:     true,
		ForbidToolShadowing:  true,
		RequireLockfileMatch: true,
		MaxDangerousParams:   &maxParams,
		AllowServers:         []string{"approved-corp"},
		DenyServers:          []string{"rogue"},
		DenyCommands:         []string{"bash", "sh"},
		DenyArgsPatterns:     []string{`@latest`},
	}

	httpServers := []types.DiscoveredServer{
		{
			IP:                "10.0.0.10",
			Port:              8080,
			ServerName:        "rogue-mcp",
			TransportSecurity: types.TransportSecurityPlaintext,
			MCPConfidence:     types.ConfidenceConfirmed,
			AuthStatus:        types.AuthUnprotected,
			DangerousParams:   []types.DangerousParameter{{ToolName: "run", ParamName: "command", ParamType: "string"}},
			PoisoningFindings: []types.PoisoningFinding{{ToolName: "run", RuleID: "hidden_instruction_tag", Severity: types.RiskHigh}},
		},
	}
	stdioServers := []types.StdioDiscoveredServer{
		{
			SourceTool:  "cursor",
			ServerName:  "rogue-shell",
			Command:     "bash",
			ArgsSummary: "-c npx unpinned-pkg@latest",
		},
	}
	findings := types.SecurityFindings{
		ToxicFlows: []types.ToxicFlowFinding{{ID: "tf1", Severity: types.RiskHigh, Category: "lethal_trifecta"}},
		Shadowing:  []types.ShadowingFinding{{Severity: types.RiskHigh, Kind: "duplicate_tool_name"}},
		LockDrifts: []types.LockfileDrift{{ServerKey: "http://10.0.0.10:8080/", Kind: "added", Severity: types.RiskHigh}},
	}

	violations := Evaluate(p, httpServers, stdioServers, findings)
	rulesHit := make(map[string]bool)
	for _, v := range violations {
		rulesHit[v.RuleID] = true
	}

	for _, want := range []string{"POL001", "POL002", "POL003", "POL004", "POL005", "POL006", "POL007", "POL008", "POL009"} {
		if !rulesHit[want] {
			t.Errorf("expected policy rule %s to fire, got violations=%+v", want, violations)
		}
	}
}
