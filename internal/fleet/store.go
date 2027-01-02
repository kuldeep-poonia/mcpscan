// Package fleet implements a self-hosted, zero-CDN Enterprise Fleet Control Plane for MCPScan
// with SQLite persistence, constant-time API key auth, webhook alerting, and SOC2/ISO-27001 compliance reports.
package fleet

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
	_ "modernc.org/sqlite"
)

// IngestPayload is sent by endpoints running `mcpscan scan --push <url>`.
type IngestPayload struct {
	MachineID        string                        `json:"machine_id"`
	OS               string                        `json:"os"`
	ToolVersion      string                        `json:"tool_version"`
	ScannedAt        time.Time                     `json:"scanned_at"`
	HTTPServers      []types.DiscoveredServer      `json:"discovered_servers"`
	StdioServers     []types.StdioDiscoveredServer `json:"stdio_servers"`
	SecurityFindings types.SecurityFindings        `json:"security_findings"`
}

// MachineRecord represents the latest security posture reported by a single workstation or host.
type MachineRecord struct {
	MachineID        string    `json:"machine_id"`
	OS               string    `json:"os"`
	ToolVersion      string    `json:"tool_version"`
	ScannedAt        time.Time `json:"scanned_at"`
	HTTPCount        int       `json:"http_count"`
	StdioCount       int       `json:"stdio_count"`
	HighRiskCount    int       `json:"high_risk_count"`
	PoisoningCount   int       `json:"poisoning_count"`
	ToxicFlowCount   int       `json:"toxic_flow_count"`
	ShadowingCount   int       `json:"shadowing_count"`
	LockDriftCount   int       `json:"lock_drift_count"`
	PolicyViolations int       `json:"policy_violations"`
	Status           string    `json:"status"` // COMPLIANT | AT_RISK
}

// FleetSummary aggregates security posture across all reporting endpoints.
type FleetSummary struct {
	TotalMachines      int             `json:"total_machines"`
	CompliantMachines  int             `json:"compliant_machines"`
	AtRiskMachines     int             `json:"at_risk_machines"`
	TotalHTTPServers   int             `json:"total_http_servers"`
	TotalStdioServers  int             `json:"total_stdio_servers"`
	TotalHighRisk      int             `json:"total_high_risk"`
	TotalPoisoning     int             `json:"total_poisoning"`
	TotalToxicFlows    int             `json:"total_toxic_flows"`
	TotalShadowing     int             `json:"total_shadowing"`
	TotalLockDrifts    int             `json:"total_lock_drifts"`
	TotalPolicyViol    int             `json:"total_policy_violations"`
	GeneratedAt        time.Time       `json:"generated_at"`
	Machines           []MachineRecord `json:"machines"`
}

// Store manages SQLite persistence for the self-hosted Fleet Control Plane.
type Store struct {
	db *sql.DB
}

// OpenStore initializes the fleet SQLite database with WAL mode and 0600 permissions.
func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir fleet db dir: %w", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open fleet db: %w", err)
	}
	db.SetMaxOpenConns(1)

	schema := `
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS fleet_reports (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	machine_id TEXT NOT NULL,
	os TEXT NOT NULL,
	tool_version TEXT NOT NULL,
	scanned_at TEXT NOT NULL,
	http_count INTEGER NOT NULL,
	stdio_count INTEGER NOT NULL,
	high_risk_count INTEGER NOT NULL,
	poisoning_count INTEGER NOT NULL,
	toxic_flow_count INTEGER NOT NULL,
	shadowing_count INTEGER NOT NULL,
	lock_drift_count INTEGER NOT NULL,
	policy_violations INTEGER NOT NULL,
	payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fleet_machine_time ON fleet_reports(machine_id, id DESC);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init fleet schema: %w", err)
	}
	_ = os.Chmod(path, 0o600)
	return &Store{db: db}, nil
}

// Close closes the fleet SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Ingest persists an incoming endpoint scan report and returns its computed MachineRecord.
func (s *Store) Ingest(ctx context.Context, p IngestPayload) (MachineRecord, error) {
	if p.ScannedAt.IsZero() {
		p.ScannedAt = time.Now().UTC()
	}
	counts := types.CalculateSummaryCounts(p.HTTPServers, p.StdioServers)

	rec := MachineRecord{
		MachineID:        p.MachineID,
		OS:               p.OS,
		ToolVersion:      p.ToolVersion,
		ScannedAt:        p.ScannedAt.UTC(),
		HTTPCount:        counts.Evaluated,
		StdioCount:       counts.StdioTotal,
		HighRiskCount:    counts.HighRisk,
		PoisoningCount:   counts.PoisoningTotal,
		ToxicFlowCount:   len(p.SecurityFindings.ToxicFlows),
		ShadowingCount:   len(p.SecurityFindings.Shadowing),
		LockDriftCount:   len(p.SecurityFindings.LockDrifts),
		PolicyViolations: len(p.SecurityFindings.PolicyViolations),
	}
	if rec.IsAtRisk() {
		rec.Status = "AT_RISK"
	} else {
		rec.Status = "COMPLIANT"
	}

	raw, err := json.Marshal(p)
	if err != nil {
		return rec, err
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO fleet_reports (
			machine_id, os, tool_version, scanned_at,
			http_count, stdio_count, high_risk_count, poisoning_count,
			toxic_flow_count, shadowing_count, lock_drift_count, policy_violations,
			payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.MachineID, rec.OS, rec.ToolVersion, rec.ScannedAt.Format(time.RFC3339Nano),
		rec.HTTPCount, rec.StdioCount, rec.HighRiskCount, rec.PoisoningCount,
		rec.ToxicFlowCount, rec.ShadowingCount, rec.LockDriftCount, rec.PolicyViolations,
		string(raw),
	)
	return rec, err
}

// IsAtRisk reports whether a machine has any critical/high findings requiring security attention.
func (m MachineRecord) IsAtRisk() bool {
	return m.HighRiskCount > 0 || m.PoisoningCount > 0 || m.ToxicFlowCount > 0 ||
		m.ShadowingCount > 0 || m.LockDriftCount > 0 || m.PolicyViolations > 0
}

// Summary computes the latest security posture per unique machine across the fleet.
func (s *Store) Summary(ctx context.Context) (FleetSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT f.machine_id, f.os, f.tool_version, f.scanned_at,
		       f.http_count, f.stdio_count, f.high_risk_count, f.poisoning_count,
		       f.toxic_flow_count, f.shadowing_count, f.lock_drift_count, f.policy_violations
		FROM fleet_reports f
		INNER JOIN (
			SELECT machine_id, MAX(id) AS max_id
			FROM fleet_reports
			GROUP BY machine_id
		) latest ON f.id = latest.max_id
		ORDER BY f.machine_id ASC
	`)
	if err != nil {
		return FleetSummary{}, err
	}
	defer rows.Close()

	sum := FleetSummary{
		GeneratedAt: time.Now().UTC(),
		Machines:    []MachineRecord{},
	}

	for rows.Next() {
		var m MachineRecord
		var scannedStr string
		if err := rows.Scan(
			&m.MachineID, &m.OS, &m.ToolVersion, &scannedStr,
			&m.HTTPCount, &m.StdioCount, &m.HighRiskCount, &m.PoisoningCount,
			&m.ToxicFlowCount, &m.ShadowingCount, &m.LockDriftCount, &m.PolicyViolations,
		); err != nil {
			return FleetSummary{}, err
		}
		if t, err := time.Parse(time.RFC3339Nano, scannedStr); err == nil {
			m.ScannedAt = t
		}
		if m.IsAtRisk() {
			m.Status = "AT_RISK"
			sum.AtRiskMachines++
		} else {
			m.Status = "COMPLIANT"
			sum.CompliantMachines++
		}
		sum.TotalMachines++
		sum.TotalHTTPServers += m.HTTPCount
		sum.TotalStdioServers += m.StdioCount
		sum.TotalHighRisk += m.HighRiskCount
		sum.TotalPoisoning += m.PoisoningCount
		sum.TotalToxicFlows += m.ToxicFlowCount
		sum.TotalShadowing += m.ShadowingCount
		sum.TotalLockDrifts += m.LockDriftCount
		sum.TotalPolicyViol += m.PolicyViolations
		sum.Machines = append(sum.Machines, m)
	}
	return sum, rows.Err()
}
