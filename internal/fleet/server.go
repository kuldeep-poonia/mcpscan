package fleet

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxIngestBodyBytes = 10 * 1024 * 1024 // 10MB cap

// Config configures the self-hosted MCPScan Fleet Control Plane HTTP server.
type Config struct {
	APIKey     string
	WebhookURL string
	Version    string
}

// Server serves the Fleet Control Plane API, Dashboard, and SOC2/ISO-27001 Compliance Report.
type Server struct {
	store      *Store
	cfg        Config
	httpClient *http.Client
	mux        *http.ServeMux
}

// NewServer constructs a hardened Fleet Control Plane HTTP handler.
func NewServer(store *Store, cfg Config) *Server {
	s := &Server{
		store:      store,
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		mux:        http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/ingest", s.handleIngest)
	s.mux.HandleFunc("GET /api/v1/fleet", s.handleFleetJSON)
	s.mux.HandleFunc("GET /compliance", s.handleComplianceHTML)
	s.mux.HandleFunc("GET /", s.handleDashboardHTML)
	return s
}

// ServeHTTP enforces strict security headers before routing requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) checkAPIKey(r *http.Request) bool {
	if strings.TrimSpace(s.cfg.APIKey) == "" {
		return true
	}
	got := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if got == "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(authz, "Bearer ") {
			got = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		}
	}
	if len(got) != len(s.cfg.APIKey) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.APIKey)) == 1
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "version": s.cfg.Version})
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	if !s.checkAPIKey(r) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxIngestBodyBytes+1))
	if err != nil {
		http.Error(w, `{"error":"failed to read body"}`, http.StatusBadRequest)
		return
	}
	if len(body) > maxIngestBodyBytes {
		http.Error(w, `{"error":"payload too large"}`, http.StatusRequestEntityTooLarge)
		return
	}

	var payload IngestPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, `{"error":"invalid JSON payload"}`, http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(payload.MachineID) == "" {
		http.Error(w, `{"error":"machine_id is required"}`, http.StatusBadRequest)
		return
	}

	rec, err := s.store.Ingest(r.Context(), payload)
	if err != nil {
		http.Error(w, `{"error":"failed to persist report"}`, http.StatusInternalServerError)
		return
	}

	// Dispatch Slack/Webhook alert on AT_RISK posture
	if rec.IsAtRisk() && strings.TrimSpace(s.cfg.WebhookURL) != "" {
		s.sendWebhookAlert(r.Context(), rec)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(rec)
}

func (s *Server) sendWebhookAlert(ctx context.Context, rec MachineRecord) {
	text := fmt.Sprintf(
		"[MCPScan ALERT] Machine %s (%s) reported AT_RISK posture: high_risk=%d, poisoning=%d, toxic_flows=%d, shadowing=%d, lock_drifts=%d, policy_violations=%d",
		rec.MachineID, rec.OS, rec.HighRiskCount, rec.PoisoningCount,
		rec.ToxicFlowCount, rec.ShadowingCount, rec.LockDriftCount, rec.PolicyViolations,
	)
	msg := map[string]interface{}{
		"text":    text, // Slack-compatible field
		"event":   "mcpscan.alert",
		"machine": rec,
	}
	b, _ := json.Marshal(msg)
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.cfg.WebhookURL, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

func (s *Server) handleFleetJSON(w http.ResponseWriter, r *http.Request) {
	if !s.checkAPIKey(r) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	sum, err := s.store.Summary(r.Context())
	if err != nil {
		http.Error(w, `{"error":"failed to query fleet"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(sum)
}

var dashboardTmpl = template.Must(template.New("dashboard").Parse(`&lt;!doctype html&gt;
&lt;html lang=&quot;en&quot;&gt;
&lt;head&gt;
&lt;meta charset=&quot;utf-8&quot;&gt;&lt;meta name=&quot;viewport&quot; content=&quot;width=device-width,initial-scale=1&quot;&gt;
&lt;title&gt;MCPScan Fleet Control Plane&lt;/title&gt;
&lt;style&gt;
body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:32px;}
.wrap{max-width:1120px;margin:0 auto;}
.head{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px;}
.btn{background:#0f172a;color:#fff;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:600;font-size:14px;}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:24px;}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px;}
.kpi{font-size:28px;font-weight:700;margin-top:4px;}
.bad{color:#dc2626;} .ok{color:#16a34a;}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;}
th,td{padding:12px 14px;text-align:left;border-bottom:1px solid #e2e8f0;font-size:14px;}
th{background:#f1f5f9;font-weight:600;}
.pill{padding:3px 9px;border-radius:999px;font-size:12px;font-weight:600;}
.pill-ok{background:#dcfce7;color:#166534;} .pill-bad{background:#fee2e2;color:#991b1b;}
&lt;/style&gt;
&lt;/head&gt;
&lt;body&gt;
&lt;div class=&quot;wrap&quot;&gt;
  &lt;div class=&quot;head&quot;&gt;
    &lt;div&gt;&lt;h1 style=&quot;margin:0;&quot;&gt;MCPScan Fleet Control Plane&lt;/h1&gt;&lt;div style=&quot;color:#64748b;font-size:13px;&quot;&gt;Zero-Telemetry Self-Hosted AI Tool Security Inventory&lt;/div&gt;&lt;/div&gt;
    &lt;a class=&quot;btn&quot; href=&quot;/compliance&quot;&gt;SOC2 / ISO-27001 Compliance Report&lt;/a&gt;
  &lt;/div&gt;
  &lt;div class=&quot;grid&quot;&gt;
    &lt;div class=&quot;card&quot;&gt;&lt;div&gt;Endpoints&lt;/div&gt;&lt;div class=&quot;kpi&quot;&gt;{{.TotalMachines}}&lt;/div&gt;&lt;/div&gt;
    &lt;div class=&quot;card&quot;&gt;&lt;div&gt;Compliant&lt;/div&gt;&lt;div class=&quot;kpi ok&quot;&gt;{{.CompliantMachines}}&lt;/div&gt;&lt;/div&gt;
    &lt;div class=&quot;card&quot;&gt;&lt;div&gt;At Risk&lt;/div&gt;&lt;div class=&quot;kpi {{if gt .AtRiskMachines 0}}bad{{end}}&quot;&gt;{{.AtRiskMachines}}&lt;/div&gt;&lt;/div&gt;
    &lt;div class=&quot;card&quot;&gt;&lt;div&gt;Poisoning&lt;/div&gt;&lt;div class=&quot;kpi {{if gt .TotalPoisoning 0}}bad{{end}}&quot;&gt;{{.TotalPoisoning}}&lt;/div&gt;&lt;/div&gt;
    &lt;div class=&quot;card&quot;&gt;&lt;div&gt;Toxic Flows&lt;/div&gt;&lt;div class=&quot;kpi {{if gt .TotalToxicFlows 0}}bad{{end}}&quot;&gt;{{.TotalToxicFlows}}&lt;/div&gt;&lt;/div&gt;
    &lt;div class=&quot;card&quot;&gt;&lt;div&gt;Lock Drifts&lt;/div&gt;&lt;div class=&quot;kpi {{if gt .TotalLockDrifts 0}}bad{{end}}&quot;&gt;{{.TotalLockDrifts}}&lt;/div&gt;&lt;/div&gt;
  &lt;/div&gt;
  &lt;table&gt;
    &lt;thead&gt;&lt;tr&gt;&lt;th&gt;Machine ID&lt;/th&gt;&lt;th&gt;OS&lt;/th&gt;&lt;th&gt;HTTP / Stdio&lt;/th&gt;&lt;th&gt;High Risk&lt;/th&gt;&lt;th&gt;Poisoning&lt;/th&gt;&lt;th&gt;Toxic Flows&lt;/th&gt;&lt;th&gt;Shadowing&lt;/th&gt;&lt;th&gt;Lock Drift&lt;/th&gt;&lt;th&gt;Policy&lt;/th&gt;&lt;th&gt;Status&lt;/th&gt;&lt;/tr&gt;&lt;/thead&gt;
    &lt;tbody&gt;
    {{range .Machines}}
      <tr>
        <td><strong>{{.MachineID}}</strong></td>
        <td>{{.OS}}</td>
        <td>{{.HTTPCount}} / {{.StdioCount}}</td>
        <td>{{.HighRiskCount}}</td>
        <td>{{.PoisoningCount}}</td>
        <td>{{.ToxicFlowCount}}</td>
        <td>{{.ShadowingCount}}</td>
        <td>{{.LockDriftCount}}</td>
        <td>{{.PolicyViolations}}</td>
        <td>{{if eq .Status "COMPLIANT"}}<span class="pill pill-ok">COMPLIANT</span>{{else}}<span class="pill pill-bad">AT RISK</span>{{end}}</td>
      </tr>
    {{else}}
      <tr><td colspan="10" style="text-align:center;color:#64748b;">No endpoint reports ingested yet. Run <code>mcpscan scan --include-stdio --push http://HOST:PORT</code>.</td></tr>
    {{end}}
    &lt;/tbody&gt;
  &lt;/table&gt;
&lt;/div&gt;
&lt;/body&gt;
&lt;/html&gt;`))

var complianceTmpl = template.Must(template.New("compliance").Parse(`&lt;!doctype html&gt;
&lt;html lang=&quot;en&quot;&gt;
&lt;head&gt;
&lt;meta charset=&quot;utf-8&quot;&gt;&lt;title&gt;MCPScan Executive Compliance Report&lt;/title&gt;
&lt;style&gt;
body{font-family:system-ui,-apple-system,sans-serif;color:#111827;background:#fff;margin:0;padding:36px;}
.wrap{max-width:960px;margin:0 auto;}
h1{margin:0 0 6px;} .sub{color:#4b5563;font-size:14px;margin-bottom:24px;}
table{width:100%;border-collapse:collapse;margin:18px 0 28px;}
th,td{border:1px solid #d1d5db;padding:10px 12px;text-align:left;font-size:13px;}
th{background:#f3f4f6;}
.pass{color:#15803d;font-weight:700;} .fail{color:#b91c1c;font-weight:700;}
@media print{body{padding:0;}}
&lt;/style&gt;
&lt;/head&gt;
&lt;body&gt;
&lt;div class=&quot;wrap&quot;&gt;
  &lt;h1&gt;AI Tool &amp;amp; MCP Security Compliance Report&lt;/h1&gt;
  &lt;div class=&quot;sub&quot;&gt;Generated by MCPScan Control Plane at {{.GeneratedAt.Format &quot;2006-01-02 15:04:05 UTC&quot;}} &amp;middot; Mapped to SOC 2, ISO/IEC 27001, and NIST AI RMF&lt;/div&gt;
  &lt;table&gt;
    &lt;thead&gt;&lt;tr&gt;&lt;th&gt;Framework Control&lt;/th&gt;&lt;th&gt;Security Requirement&lt;/th&gt;&lt;th&gt;Findings&lt;/th&gt;&lt;th&gt;Status&lt;/th&gt;&lt;/tr&gt;&lt;/thead&gt;
    &lt;tbody&gt;
      <tr><td>SOC 2 CC6.1 / ISO 27001 A.8.20</td><td>Authenticated &amp; Encrypted MCP Network Transports</td><td>{{.TotalHighRisk}} high-risk / unauthenticated</td><td>{{if eq .TotalHighRisk 0}}<span class="pass">PASS</span>{{else}}<span class="fail">FAIL</span>{{end}}</td></tr>
      <tr><td>NIST AI RMF MANAGE-2.4</td><td>Zero Prompt Injection / Tool Poisoning / Unicode Smuggling</td><td>{{.TotalPoisoning}} finding(s)</td><td>{{if eq .TotalPoisoning 0}}<span class="pass">PASS</span>{{else}}<span class="fail">FAIL</span>{{end}}</td></tr>
      <tr><td>SOC 2 CC6.6 / Data Exfiltration</td><td>No Cross-Server Toxic Data Flows or Tool Shadowing</td><td>{{.TotalToxicFlows}} toxic flow(s), {{.TotalShadowing}} shadowing</td><td>{{if and (eq .TotalToxicFlows 0) (eq .TotalShadowing 0)}}<span class="pass">PASS</span>{{else}}<span class="fail">FAIL</span>{{end}}</td></tr>
      <tr><td>SOC 2 CC7.2 / Supply-Chain Integrity</td><td>Zero Unauthorized Rug-Pull or Lockfile Drift</td><td>{{.TotalLockDrifts}} drift(s)</td><td>{{if eq .TotalLockDrifts 0}}<span class="pass">PASS</span>{{else}}<span class="fail">FAIL</span>{{end}}</td></tr>
      <tr><td>ISO 27001 A.5.1 / Policy Governance</td><td>Declarative Policy-as-Code Compliance</td><td>{{.TotalPolicyViol}} violation(s)</td><td>{{if eq .TotalPolicyViol 0}}<span class="pass">PASS</span>{{else}}<span class="fail">FAIL</span>{{end}}</td></tr>
    &lt;/tbody&gt;
  &lt;/table&gt;
  &lt;h2&gt;Audited Endpoints ({{.TotalMachines}})&lt;/h2&gt;
  &lt;table&gt;
    &lt;thead&gt;&lt;tr&gt;&lt;th&gt;Machine ID&lt;/th&gt;&lt;th&gt;OS&lt;/th&gt;&lt;th&gt;Scanned At (UTC)&lt;/th&gt;&lt;th&gt;HTTP / Stdio MCPs&lt;/th&gt;&lt;th&gt;Posture&lt;/th&gt;&lt;/tr&gt;&lt;/thead&gt;
    &lt;tbody&gt;
    {{range .Machines}}
      <tr>
        <td>{{.MachineID}}</td><td>{{.OS}}</td><td>{{.ScannedAt.Format "2006-01-02 15:04 UTC"}}</td><td>{{.HTTPCount}} / {{.StdioCount}}</td>
        <td>{{if eq .Status "COMPLIANT"}}<span class="pass">COMPLIANT</span>{{else}}<span class="fail">AT RISK</span>{{end}}</td>
      </tr>
    {{end}}
    &lt;/tbody&gt;
  &lt;/table&gt;
&lt;/div&gt;
&lt;/body&gt;
&lt;/html&gt;`))

func (s *Server) handleDashboardHTML(w http.ResponseWriter, r *http.Request) {
	sum, err := s.store.Summary(r.Context())
	if err != nil {
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = dashboardTmpl.Execute(w, sum)
}

func (s *Server) handleComplianceHTML(w http.ResponseWriter, r *http.Request) {
	sum, err := s.store.Summary(r.Context())
	if err != nil {
		http.Error(w, "failed to load compliance report", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = complianceTmpl.Execute(w, sum)
}
