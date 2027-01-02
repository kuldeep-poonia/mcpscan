package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

// PushReport sends an opt-in scan report to a self-hosted MCPScan Fleet Control Plane.
func PushReport(ctx context.Context, baseURL, apiKey, version string, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer, findings types.SecurityFindings) error {
	endpoint := strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/api/v1/ingest"
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "unknown-host"
	}

	payload := IngestPayload{
		MachineID:        host,
		OS:               runtime.GOOS + "/" + runtime.GOARCH,
		ToolVersion:      version,
		ScannedAt:        time.Now().UTC(),
		HTTPServers:      httpServers,
		StdioServers:     stdioServers,
		SecurityFindings: findings,
	}

	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("fleet server returned HTTP %d", resp.StatusCode)
	}
	return nil
}
