package auth

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestCheckAuthStreamableHTTPAndLegacySSEUnprotected(t *testing.T) {
	// Mimics DVMCP (Streamable HTTP 2025-03-26) returning 400 Missing Session ID on stateless tools/list,
	// and FastMCP legacy SSE returning 405 Method Not Allowed on POST /sse.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			http.Error(w, `{"error":"Bad Request: Missing session ID"}`, http.StatusBadRequest)
		case "/sse":
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		case "/protected":
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		}
	}))
	defer ts.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	chk := NewChecker(2 * time.Second)

	for _, path := range []string{"/mcp", "/sse"} {
		srv := types.DiscoveredServer{
			IP:                 host,
			Port:               port,
			EndpointPath:       path,
			Transport:          types.TransportHTTP,
			TransportSecurity:  types.TransportSecurityPlaintext,
			MCPConfidence:      types.ConfidenceConfirmed,
			Tools:              []types.ToolSummary{{Name: "read_file", Description: "Reads a file"}},
			ToolDefinitionHash: "abc123",
		}
		got, err := chk.CheckAuth(context.Background(), srv)
		if err != nil {
			t.Fatalf("CheckAuth(%s): %v", path, err)
		}
		if got.AuthStatus != types.AuthUnprotected || got.RiskLevel != types.RiskHigh {
			t.Fatalf("expected %s with unauth tools to be unprotected/HIGH, got auth=%s risk=%s", path, got.AuthStatus, got.RiskLevel)
		}
	}

	// Verify 401 still takes precedence and marks AuthProtected
	prot := types.DiscoveredServer{
		IP:                host,
		Port:              port,
		EndpointPath:      "/protected",
		Transport:         types.TransportHTTP,
		TransportSecurity: types.TransportSecurityPlaintext,
		MCPConfidence:     types.ConfidenceConfirmed,
		Tools:             []types.ToolSummary{{Name: "read_file"}},
	}
	gotProt, _ := chk.CheckAuth(context.Background(), prot)
	if gotProt.AuthStatus != types.AuthProtected || gotProt.RiskLevel != types.RiskLow {
		t.Fatalf("expected /protected 401 to be protected/LOW, got auth=%s risk=%s", gotProt.AuthStatus, gotProt.RiskLevel)
	}
}
