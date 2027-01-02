// Package auth implements non-destructive, single-request authentication status checking.
package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kuldeep-poonia/mcpscan/internal/detector"
	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

// Maximum response body size (1MB) to defend against memory exhaustion bombs.
const maxResponseBodySize = 1024 * 1024

const maxAuthConcurrency = 50

// Checker performs unauthenticated probe requests against detected MCP servers.
type Checker struct {
	timeout    time.Duration
	httpClient *http.Client
}

// NewChecker constructs a Checker instance with the specified timeout.
func NewChecker(timeout time.Duration) *Checker {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Checker{
		timeout: timeout,
		httpClient: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				ResponseHeaderTimeout: timeout,
				IdleConnTimeout:       timeout,
				DisableKeepAlives:     true,
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true,
				},
			},
		},
	}
}

// CheckAuth performs exactly one unauthenticated probe request to determine authentication status.
// Hard constraint: must never retry, brute-force, or send multiple requests.
func (c *Checker) CheckAuth(ctx context.Context, server types.DiscoveredServer) (types.DiscoveredServer, error) {
	server.AuthStatus = types.AuthUnknown
	server.AuthConfidence = types.AuthConfidenceLow
	server.RiskLevel = types.RiskMedium

	if server.MCPConfidence == types.ConfidenceUnverifiableProtected {
		server.AuthStatus = types.AuthProtected
		server.AuthConfidence = types.AuthConfidenceMedium
		server.RiskLevel = types.RiskMedium
		return server, nil
	}

	if server.MCPConfidence == types.ConfidenceNone {
		server.RiskLevel = types.RiskLow
		return server, nil
	}

	scheme := "http"
	if server.TransportSecurity == types.TransportSecurityHTTPS {
		scheme = "https"
	}

	path := server.EndpointPath
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	url := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(server.IP, strconv.Itoa(server.Port)), path)

	probeReq := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      99,
		"method":  "tools/list",
	}

	reqData, err := json.Marshal(probeReq)
	if err != nil {
		return server, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(reqData))
	if err != nil {
		return server, nil
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "mcpscan/2.0.1")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return server, nil
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		server.AuthStatus = types.AuthProtected
		server.AuthConfidence = types.AuthConfidenceHigh
		server.RiskLevel = types.RiskLow
		return server, nil

	case http.StatusOK:
		limitedReader := io.LimitReader(resp.Body, maxResponseBodySize)
		bodyBytes, readErr := io.ReadAll(limitedReader)
		if readErr != nil {
			return server, nil
		}

		bodyBytes = detector.ExtractJSONRPCBody(bodyBytes, resp.Header.Get("Content-Type"))

		var rpcResp struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      interface{}     `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}

		if json.Unmarshal(bodyBytes, &rpcResp) == nil && rpcResp.JSONRPC == "2.0" {
			if len(bytes.TrimSpace(rpcResp.Error)) > 0 && string(bytes.TrimSpace(rpcResp.Error)) != "null" {
				server.AuthStatus = types.AuthProtected
				server.AuthConfidence = types.AuthConfidenceMedium
				server.RiskLevel = types.RiskLow
				return server, nil
			}
			if len(bytes.TrimSpace(rpcResp.Result)) > 0 && string(bytes.TrimSpace(rpcResp.Result)) != "null" {
				server.AuthStatus = types.AuthUnprotected
				server.AuthConfidence = types.AuthConfidenceHigh
				server.RiskLevel = types.RiskHigh
				return server, nil
			}
		}

		return server, nil

	default:
		// Streamable HTTP (2025-03-26) returns 400 on stateless tools/list without Mcp-Session-Id,
		// and legacy HTTP+SSE returns 405 on POST /sse. If the detector already enumerated tools
		// without any Authorization header, the server is demonstrably unprotected.
		if server.MCPConfidence == types.ConfidenceConfirmed && (len(server.Tools) > 0 || server.ToolDefinitionHash != "") {
			server.AuthStatus = types.AuthUnprotected
			server.AuthConfidence = types.AuthConfidenceHigh
			server.RiskLevel = types.RiskHigh
		}
		return server, nil
	}
}

// CheckAuthBatch executes auth checking concurrently over discovered servers with bounded parallelism.
func (c *Checker) CheckAuthBatch(ctx context.Context, servers []types.DiscoveredServer) ([]types.DiscoveredServer, error) {
	if len(servers) == 0 {
		return []types.DiscoveredServer{}, nil
	}

	results := make([]types.DiscoveredServer, len(servers))
	sem := make(chan struct{}, maxAuthConcurrency)
	var wg sync.WaitGroup

	for i, srv := range servers {
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int, target types.DiscoveredServer) {
			defer func() {
				<-sem
				wg.Done()
			}()
			res, _ := c.CheckAuth(ctx, target)
			results[idx] = res
		}(i, srv)
	}

	wg.Wait()
	return results, nil
}
