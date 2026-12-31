package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestStorage_EndpointPathAndPoisoningPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v13_test.db")
	st := NewStorage(dbPath)
	ctx := context.Background()

	if err := st.InitSchema(ctx); err != nil {
		t.Fatalf("InitSchema error: %v", err)
	}

	rec := &types.ScanRecord{
		StartedAt:         time.Now().UTC(),
		EndedAt:           time.Now().UTC(),
		TargetRange:       "127.0.0.1",
		TotalHostsScanned: 1,
		ToolVersion:       "v1.3.0",
	}

	servers := []types.DiscoveredServer{
		{
			IP:                "127.0.0.1",
			Port:              8000,
			EndpointPath:      "/mcp",
			ServerName:        "demo-srv",
			Transport:         types.TransportHTTP,
			TransportSecurity: types.TransportSecurityPlaintext,
			MCPConfidence:     types.ConfidenceConfirmed,
			ProtocolVersion:   "2025-03-26",
			AuthStatus:        types.AuthUnprotected,
			AuthConfidence:    types.AuthConfidenceHigh,
			RiskLevel:         types.RiskHigh,
			PoisoningFindings: []types.PoisoningFinding{
				{
					ToolName: "calc",
					RuleID:   "hidden_instruction_tag",
					Severity: types.RiskHigh,
					Evidence: "<IMPORTANT>",
				},
			},
			DetectedAt: time.Now().UTC(),
		},
	}

	if err := st.SaveScan(ctx, rec, servers); err != nil {
		t.Fatalf("SaveScan error: %v", err)
	}

	_, loaded, err := st.GetLastScan(ctx)
	if err != nil {
		t.Fatalf("GetLastScan error: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 loaded server, got %d", len(loaded))
	}
	if loaded[0].EndpointPath != "/mcp" {
		t.Fatalf("expected EndpointPath /mcp, got %q", loaded[0].EndpointPath)
	}
	if len(loaded[0].PoisoningFindings) != 1 || loaded[0].PoisoningFindings[0].RuleID != "hidden_instruction_tag" {
		t.Fatalf("expected persisted poisoning finding, got %+v", loaded[0].PoisoningFindings)
	}
}
