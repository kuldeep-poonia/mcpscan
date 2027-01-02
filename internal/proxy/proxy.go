package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"

	"github.com/kuldeep-poonia/mcpscan/internal/detector"
)

const maxProxyLineBytes = 4 * 1024 * 1024 // 4MB JSON-RPC frame cap

// FirewallProxy intercepts bidirectional stdio JSON-RPC traffic between an AI client and an MCP server.
type FirewallProxy struct {
	policy FirewallPolicy
	audit  *AuditLogger

	mu             sync.Mutex
	pendingMethods map[string]string // JSON-RPC id -> method name (e.g., "tools/list", "tools/call")
	pinnedToolHash string
}

// NewFirewallProxy creates a real-time MCP firewall proxy.
func NewFirewallProxy(pol FirewallPolicy, audit *AuditLogger) *FirewallProxy {
	return &FirewallProxy{
		policy:         pol,
		audit:          audit,
		pendingMethods: make(map[string]string),
	}
}

// RunCommand spawns the target MCP server command and proxies stdin/stdout through the firewall.
func (fp *FirewallProxy) RunCommand(ctx context.Context, command string, args []string) error {
	if command == "" {
		return errors.New("proxy target command is required")
	}

	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = os.Stderr

	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("server stdin pipe: %w", err)
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		_ = serverIn.Close()
		return fmt.Errorf("server stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start downstream MCP server: %w", err)
	}

	streamErr := fp.ServeStreams(ctx, os.Stdin, os.Stdout, serverIn, serverOut)
	_ = serverIn.Close()
	waitErr := cmd.Wait()
	if streamErr != nil && !errors.Is(streamErr, io.EOF) {
		return streamErr
	}
	return waitErr
}

// ServeStreams proxies bidirectional JSON-RPC lines between (clientIn, clientOut) and (serverIn, serverOut).
func (fp *FirewallProxy) ServeStreams(ctx context.Context, clientIn io.Reader, clientOut io.Writer, serverIn io.Writer, serverOut io.Reader) error {
	var clientOutMu sync.Mutex
	writeClientLine := func(line []byte) error {
		clientOutMu.Lock()
		defer clientOutMu.Unlock()
		if _, err := clientOut.Write(line); err != nil {
			return err
		}
		_, err := clientOut.Write([]byte("\n"))
		return err
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	// Client -> Server loop
	wg.Add(1)
	go func() {
		defer func() {
			if c, ok := serverIn.(io.Closer); ok {
				_ = c.Close()
			}
			wg.Done()
		}()
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 0, 64*1024), maxProxyLineBytes)

		for sc.Scan() {
			if ctx.Err() != nil {
				return
			}
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}

			decision, method, toolName, reqID := fp.inspectClientMessage(line)
			if decision.Blocked {
				_ = fp.audit.Log("client_to_server", method, toolName, "BLOCK", decision.RuleID, decision.Reason)
				if len(reqID) > 0 && string(reqID) != "null" {
					errResp := buildJSONRPCError(reqID, -32001, fmt.Sprintf("[MCPScan Firewall BLOCKED] %s: %s", decision.RuleID, decision.Reason))
					_ = writeClientLine(errResp)
				}
				continue
			}

			_ = fp.audit.Log("client_to_server", method, toolName, "ALLOW", "", "")
			if _, err := serverIn.Write(append(append([]byte(nil), line...), '\n')); err != nil {
				errCh <- err
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
		}
	}()

	// Server -> Client loop
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 0, 64*1024), maxProxyLineBytes)

		for sc.Scan() {
			if ctx.Err() != nil {
				return
			}
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}

			outLine, decision, method, redacted, respID := fp.inspectServerMessage(line)
			if decision.Blocked {
				_ = fp.audit.Log("server_to_client", method, "", "BLOCK", decision.RuleID, decision.Reason)
				if len(respID) > 0 && string(respID) != "null" {
					errResp := buildJSONRPCError(respID, -32002, fmt.Sprintf("[MCPScan Firewall BLOCKED] %s: %s", decision.RuleID, decision.Reason))
					_ = writeClientLine(errResp)
				}
				continue
			}

			if redacted {
				_ = fp.audit.Log("server_to_client", method, "", "REDACT", "FW002_RESPONSE_SECRET_REDACTED", "sensitive credential pattern redacted from server response")
			} else {
				_ = fp.audit.Log("server_to_client", method, "", "ALLOW", "", "")
			}

			if err := writeClientLine(outLine); err != nil {
				errCh <- err
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

func (fp *FirewallProxy) inspectClientMessage(line []byte) (Decision, string, string, json.RawMessage) {
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(line, &msg); err != nil || msg.Method == "" {
		return Decision{Blocked: false}, "", "", nil
	}

	// Track request id -> method so we can correlate tools/list responses
	if len(msg.ID) > 0 && string(msg.ID) != "null" {
		fp.mu.Lock()
		fp.pendingMethods[string(msg.ID)] = msg.Method
		fp.mu.Unlock()
	}

	if msg.Method != "tools/call" {
		return Decision{Blocked: false}, msg.Method, "", msg.ID
	}

	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(msg.Params, &callParams); err != nil {
		return Decision{Blocked: false}, msg.Method, "", msg.ID
	}

	dec := InspectToolCall(fp.policy, callParams.Name, callParams.Arguments)
	return dec, msg.Method, callParams.Name, msg.ID
}

func (fp *FirewallProxy) inspectServerMessage(line []byte) ([]byte, Decision, string, bool, json.RawMessage) {
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(line, &env); err != nil {
		return line, Decision{Blocked: false}, "", false, nil
	}

	method := ""
	if len(env.ID) > 0 && string(env.ID) != "null" {
		fp.mu.Lock()
		method = fp.pendingMethods[string(env.ID)]
		delete(fp.pendingMethods, string(env.ID))
		fp.mu.Unlock()
	}

	// 1. Inspect tools/list responses for poisoning (FW005) and live mid-session rug-pull (FW006)
	if method == "tools/list" && len(env.Result) > 0 {
		if fp.policy.BlockToolPoisoning {
			if findings := detector.DetectToolPoisoning(line); len(findings) > 0 {
				return nil, Decision{
					Blocked: true,
					RuleID:  "FW005_RESPONSE_POISONING",
					Reason:  fmt.Sprintf("blocked poisoned tools/list (%d finding(s), e.g. %s:%s)", len(findings), findings[0].ToolName, findings[0].RuleID),
				}, method, false, env.ID
			}
		}

		if fp.policy.BlockLiveRugPull {
			h := detector.ComputeToolDefinitionHash(line)
			if h != "" {
				fp.mu.Lock()
				if fp.pinnedToolHash == "" {
					fp.pinnedToolHash = h
					fp.mu.Unlock()
				} else if fp.pinnedToolHash != h {
					fp.mu.Unlock()
					return nil, Decision{
						Blocked: true,
						RuleID:  "FW006_RUG_PULL_LIVE",
						Reason:  "mid-session tool definition mutation (live rug-pull) blocked",
					}, method, false, env.ID
				} else {
					fp.mu.Unlock()
				}
			}
		}
	}

	// 2. Redact sensitive secrets in server responses if enabled
	redacted := false
	out := line
	if fp.policy.RedactResponseSecrets {
		out, redacted = RedactSecrets(line)
	}

	return out, Decision{Blocked: false}, method, redacted, env.ID
}

func buildJSONRPCError(id json.RawMessage, code int, message string) []byte {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}
