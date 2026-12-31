package auth

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestCheckAuth_JSONRPCErrorIsProtectedNotHighRisk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":99,"error":{"code":-32001,"message":"Unauthorized"}}`))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	chk := NewChecker(2 * time.Second)
	res, err := chk.CheckAuth(context.Background(), types.DiscoveredServer{
		IP:                host,
		Port:              port,
		EndpointPath:      "/mcp",
		MCPConfidence:     types.ConfidenceConfirmed,
		TransportSecurity: types.TransportSecurityPlaintext,
	})
	if err != nil {
		t.Fatalf("CheckAuth error: %v", err)
	}
	if res.AuthStatus != types.AuthProtected {
		t.Fatalf("expected AuthProtected for JSON-RPC error response, got %s", res.AuthStatus)
	}
	if res.RiskLevel != types.RiskLow {
		t.Fatalf("expected RiskLow for JSON-RPC error response, got %s", res.RiskLevel)
	}
}

func TestCheckAuth_SSEResponseUnprotected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{\"tools\":[]}}\n\n"))
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	chk := NewChecker(2 * time.Second)
	res, err := chk.CheckAuth(context.Background(), types.DiscoveredServer{
		IP:                host,
		Port:              port,
		EndpointPath:      "/mcp",
		MCPConfidence:     types.ConfidenceConfirmed,
		TransportSecurity: types.TransportSecurityPlaintext,
	})
	if err != nil {
		t.Fatalf("CheckAuth error: %v", err)
	}
	if res.AuthStatus != types.AuthUnprotected || res.RiskLevel != types.RiskHigh {
		t.Fatalf("expected AuthUnprotected/HIGH for SSE tools/list result, got %s/%s", res.AuthStatus, res.RiskLevel)
	}
}
