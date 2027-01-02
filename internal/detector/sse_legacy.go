package detector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

// probeLegacySSE performs a bounded, SSRF-safe probe for MCP Legacy HTTP+SSE servers
// (e.g. FastMCP with transport='sse') where GET /sse streams `event: endpoint` with a
// session message URL (such as /messages/?session_id=...) and JSON-RPC responses arrive
// asynchronously as `event: message` frames over the SSE stream.
func (d *Detector) probeLegacySSE(ctx context.Context, scheme, ip string, port int, security types.TransportSecurity) (types.DiscoveredServer, bool) {
	var zero types.DiscoveredServer
	sseURL := buildEndpointURL(scheme, ip, port, "/sse")

	// Use a dedicated streaming client without Client.Timeout so the SSE body stays open
	// for the bounded probeCtx duration.
	probeCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		return zero, false
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "mcpscan/2.0.1")

	streamClient := &http.Client{Transport: d.httpClient.Transport}
	resp, err := streamClient.Do(req)
	if err != nil {
		return zero, false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize))
		hasWWWAuth := resp.Header.Get("WWW-Authenticate") != ""
		cType := strings.ToLower(resp.Header.Get("Content-Type"))
		trimmed := strings.TrimSpace(string(bodyBytes))
		isHTML := strings.HasPrefix(strings.ToLower(trimmed), "<html") || strings.HasPrefix(strings.ToLower(trimmed), "<!doctype html")
		if (hasWWWAuth || strings.Contains(cType, "application/json") || (strings.HasPrefix(trimmed, "{") && json.Valid(bodyBytes))) && !isHTML {
			return types.DiscoveredServer{
				IP:                ip,
				Port:              port,
				Transport:         types.TransportHTTP,
				TransportSecurity: security,
				EndpointPath:      "/sse",
				MCPConfidence:     types.ConfidenceUnverifiableProtected,
				DetectedAt:        time.Now().UTC(),
			}, true
		}
		return zero, false
	}

	if resp.StatusCode != http.StatusOK {
		return zero, false
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		return zero, false
	}

	type sseEvent struct {
		event string
		data  string
	}
	eventCh := make(chan sseEvent, 16)
	go func() {
		defer close(eventCh)
		sc := bufio.NewScanner(io.LimitReader(resp.Body, maxResponseBodySize))
		sc.Buffer(make([]byte, 0, 64*1024), maxResponseBodySize)
		var curEvent string
		var dataLines []string
		flush := func() {
			if len(dataLines) == 0 {
				curEvent = ""
				return
			}
			ev := sseEvent{event: strings.TrimSpace(curEvent), data: strings.Join(dataLines, "\n")}
			curEvent = ""
			dataLines = nil
			select {
			case eventCh <- ev:
			case <-probeCtx.Done():
			}
		}
		for sc.Scan() {
			line := strings.TrimRight(sc.Text(), "\r")
			if line == "" {
				flush()
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event:") {
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		flush()
	}()

	// Step 1: Wait for `event: endpoint` carrying the session POST path.
	var postURL string
	for postURL == "" {
		select {
		case <-probeCtx.Done():
			return zero, false
		case ev, ok := <-eventCh:
			if !ok {
				return zero, false
			}
			if strings.EqualFold(ev.event, "endpoint") && strings.TrimSpace(ev.data) != "" {
				resolved, valid := resolveSafeSSEEndpoint(scheme, ip, port, strings.TrimSpace(ev.data))
				if !valid {
					// SSRF guard: refuse cross-host or cross-port SSE endpoint redirects.
					return zero, false
				}
				postURL = resolved
			}
		}
	}

	waitRPCResponse := func(wantID int, inlineBody []byte) ([]byte, bool) {
		if len(inlineBody) > 0 {
			var r JSONRPCResponse
			if json.Unmarshal(inlineBody, &r) == nil && r.JSONRPC == "2.0" && r.ID != nil {
				return inlineBody, true
			}
		}
		for {
			select {
			case <-probeCtx.Done():
				return nil, false
			case ev, ok := <-eventCh:
				if !ok {
					return nil, false
				}
				raw := []byte(strings.TrimSpace(ev.data))
				var r JSONRPCResponse
				if json.Unmarshal(raw, &r) == nil && r.JSONRPC == "2.0" && jsonIDMatches(r.ID, wantID) {
					return raw, true
				}
			}
		}
	}

	// Step 2: Send `initialize` to the session endpoint.
	initReq := JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "initialize",
		Params: map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]interface{}{},
			"clientInfo": map[string]string{
				"name":    "mcpscan",
				"version": "2.0.1",
			},
		},
	}
	inlineInit, _, initErr := d.sendJSONRPC(probeCtx, postURL, initReq, "")
	if initErr != nil {
		return zero, false
	}
	initBody, ok := waitRPCResponse(1, inlineInit)
	if !ok {
		return zero, false
	}

	var initRPC JSONRPCResponse
	if json.Unmarshal(initBody, &initRPC) != nil || initRPC.JSONRPC != "2.0" || len(initRPC.Result) == 0 {
		return zero, false
	}
	var initResult MCPInitializeResult
	if json.Unmarshal(initRPC.Result, &initResult) != nil {
		return zero, false
	}
	if strings.TrimSpace(initResult.ProtocolVersion) == "" && initResult.Capabilities == nil {
		return zero, false
	}

	srv := types.DiscoveredServer{
		IP:                ip,
		Port:              port,
		Transport:         types.TransportHTTP,
		TransportSecurity: security,
		EndpointPath:      "/sse",
		MCPConfidence:     types.ConfidenceLikely,
		ProtocolVersion:   initResult.ProtocolVersion,
		ServerName:        initResult.ServerInfo.Name,
		DetectedAt:        time.Now().UTC(),
	}
	if srv.ProtocolVersion == "" {
		srv.ProtocolVersion = "2024-11-05"
	}

	// Step 3: Send `notifications/initialized` (required by FastMCP / MCP spec before tools/list).
	notifPayload := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if nReq, err := http.NewRequestWithContext(probeCtx, http.MethodPost, postURL, bytes.NewReader(notifPayload)); err == nil {
		nReq.Header.Set("Content-Type", "application/json")
		nReq.Header.Set("User-Agent", "mcpscan/2.0.1")
		if nResp, err := d.httpClient.Do(nReq); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(nResp.Body, 4096))
			_ = nResp.Body.Close()
		}
	}

	// Step 4: Send `tools/list` and inspect returned tools.
	toolsReq := JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      2,
		Method:  "tools/list",
	}
	inlineTools, _, toolsErr := d.sendJSONRPC(probeCtx, postURL, toolsReq, "")
	if toolsErr == nil {
		if toolsBody, ok := waitRPCResponse(2, inlineTools); ok {
			var toolsRPC JSONRPCResponse
			if json.Unmarshal(toolsBody, &toolsRPC) == nil && toolsRPC.JSONRPC == "2.0" && (toolsRPC.Result != nil || toolsRPC.Error != nil) {
				srv.MCPConfidence = types.ConfidenceConfirmed
				if len(toolsRPC.Result) > 0 {
					srv.DangerousParams = extractDangerousParameters(toolsBody)
					srv.PoisoningFindings = DetectToolPoisoning(toolsBody)
					srv.ToolDefinitionHash = computeToolDefinitionHash(toolsBody)
					srv.Tools = ExtractToolSummaries(toolsBody)
				}
			}
		}
	}

	// Step 5: Inspect prompts/list and resources/list when advertised in initialize capabilities.
	if HasCapability(initResult.Capabilities, "prompts") {
		promptsReq := JSONRPCRequest{JSONRPC: "2.0", ID: 3, Method: "prompts/list"}
		if inlinePrompts, _, pErr := d.sendJSONRPC(probeCtx, postURL, promptsReq, ""); pErr == nil {
			if pBody, ok := waitRPCResponse(3, inlinePrompts); ok {
				srv.PoisoningFindings = append(srv.PoisoningFindings, DetectPromptPoisoning(pBody)...)
			}
		}
	}
	if HasCapability(initResult.Capabilities, "resources") {
		resourcesReq := JSONRPCRequest{JSONRPC: "2.0", ID: 4, Method: "resources/list"}
		if inlineRes, _, rErr := d.sendJSONRPC(probeCtx, postURL, resourcesReq, ""); rErr == nil {
			if rBody, ok := waitRPCResponse(4, inlineRes); ok {
				srv.PoisoningFindings = append(srv.PoisoningFindings, DetectResourceRisks(rBody)...)
			}
		}
	}

	return srv, true
}

// resolveSafeSSEEndpoint resolves an SSE `event: endpoint` path against the scanned target
// and blocks any cross-host, cross-port, or cross-scheme redirect (SSRF protection).
func resolveSafeSSEEndpoint(scheme, targetIP string, targetPort int, endpointData string) (string, bool) {
	baseHost := net.JoinHostPort(targetIP, strconv.Itoa(targetPort))
	baseURL, err := url.Parse(fmt.Sprintf("%s://%s/sse", scheme, baseHost))
	if err != nil {
		return "", false
	}
	ref, err := url.Parse(endpointData)
	if err != nil {
		return "", false
	}
	resolved := baseURL.ResolveReference(ref)
	if resolved.Scheme != scheme {
		return "", false
	}
	resHost := resolved.Hostname()
	resPort := resolved.Port()
	if resPort == "" {
		if scheme == "https" {
			resPort = "443"
		} else {
			resPort = "80"
		}
	}
	if resHost != targetIP || resPort != strconv.Itoa(targetPort) {
		return "", false
	}
	return resolved.String(), true
}

func jsonIDMatches(id interface{}, want int) bool {
	switch v := id.(type) {
	case float64:
		return int(v) == want
	case int:
		return v == want
	case json.Number:
		n, err := v.Int64()
		return err == nil && int(n) == want
	case string:
		return v == strconv.Itoa(want)
	default:
		return false
	}
}
