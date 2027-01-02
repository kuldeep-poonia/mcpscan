package fleet

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestFleetAuthWebhookIngestAndComplianceXSSSafety(t *testing.T) {
	var webhookHits atomic.Int64
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "fleet.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, Config{
		APIKey:     "fleet-secret-key-2027",
		WebhookURL: webhookSrv.URL,
		Version:    "v2.0.0-dev",
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Unauthorized ingest must return 401
	if err := PushReport(context.Background(), ts.URL, "wrong-key", "v2.0.0-dev", nil, nil, types.SecurityFindings{}); err == nil {
		t.Fatalf("expected 401 error with wrong API key")
	}

	// 2. Authorized AT_RISK ingest must succeed AND fire webhook alert
	findings := types.SecurityFindings{
		ToxicFlows: []types.ToxicFlowFinding{{ID: "tf1", Severity: types.RiskHigh, Category: "lethal_trifecta"}},
	}
	if err := PushReport(context.Background(), ts.URL, "fleet-secret-key-2027", "v2.0.0-dev",
		[]types.DiscoveredServer{{IP: "127.0.0.1", Port: 8080, MCPConfidence: types.ConfidenceConfirmed, AuthStatus: types.AuthUnprotected, RiskLevel: types.RiskHigh}},
		nil, findings); err != nil {
		t.Fatalf("PushReport failed: %v", err)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected 1 webhook alert on AT_RISK ingest, got %d", webhookHits.Load())
	}

	// 3. XSS injection attempt in machine_id must be HTML-escaped on / and /compliance
	xssPayload := `{"machine_id":"<script>alert(1)</script>","os":"linux/amd64","tool_version":"v2.0.0"}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest", strings.NewReader(xssPayload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "fleet-secret-key-2027")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("XSS ingest failed: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	for _, path := range []string{"/", "/compliance"} {
		r, err := http.Get(ts.URL + path)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: err=%v", path, err)
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		body := string(bodyBytes)
		if strings.Contains(body, "<script>alert(1)</script>") {
			t.Fatalf("CRITICAL XSS: unescaped <script> tag in %s", path)
		}
		if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Fatalf("expected HTML-escaped machine_id in %s", path)
		}
		if r.Header.Get("X-Frame-Options") != "DENY" || r.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers on %s", path)
		}
	}

	// 4. GET /api/v1/fleet returns JSON summary with 2 machines
	reqFleet, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/fleet", nil)
	reqFleet.Header.Set("Authorization", "Bearer fleet-secret-key-2027")
	rf, err := http.DefaultClient.Do(reqFleet)
	if err != nil || rf.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/fleet failed: err=%v", err)
	}
	var sum FleetSummary
	_ = json.NewDecoder(rf.Body).Decode(&sum)
	_ = rf.Body.Close()
	if sum.TotalMachines != 2 || sum.AtRiskMachines != 1 || sum.CompliantMachines != 1 {
		t.Fatalf("unexpected fleet summary: %+v", sum)
	}
}
