package main

import (
	"testing"

	"github.com/kuldeep-poonia/mcpscan/internal/scanner"
	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestDefaultPortsAreValidAndSynced(t *testing.T) {
	ports, err := scanner.ParsePorts(DefaultPorts)
	if err != nil {
		t.Fatalf("DefaultPorts failed to parse: %v", err)
	}
	if len(ports) != 10 {
		t.Fatalf("expected 10 common default ports, got %d", len(ports))
	}
}

func TestShouldFailScan(t *testing.T) {
	httpClean := []types.DiscoveredServer{
		{RiskLevel: types.RiskLow, IntegrityStatus: types.IntegrityUnchanged},
	}
	httpHigh := []types.DiscoveredServer{
		{RiskLevel: types.RiskHigh},
	}
	httpPoison := []types.DiscoveredServer{
		{
			RiskLevel: types.RiskLow,
			PoisoningFindings: []types.PoisoningFinding{
				{ToolName: "x", RuleID: "prompt_override", Severity: types.RiskHigh},
			},
		},
	}
	stdioMod := []types.StdioDiscoveredServer{
		{IntegrityStatus: types.IntegrityModified},
	}

	if shouldFailScan("", httpHigh, stdioMod) {
		t.Fatal("empty failOn should never fail")
	}
	if shouldFailScan("high", httpClean, nil) {
		t.Fatal("clean server should not fail on high")
	}
	if !shouldFailScan("high", httpHigh, nil) {
		t.Fatal("HIGH risk server should fail on high")
	}
	if !shouldFailScan("poisoning", httpPoison, nil) {
		t.Fatal("poisoned tool should fail on poisoning")
	}
	if !shouldFailScan("modified", httpClean, stdioMod) {
		t.Fatal("modified stdio config should fail on modified")
	}
}
