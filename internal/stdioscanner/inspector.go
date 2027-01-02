package stdioscanner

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
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kuldeep-poonia/mcpscan/internal/detector"
	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

const (
	defaultStdioProbeTimeout = 5 * time.Second
	maxStdioResponseBytes    = 1024 * 1024 // 1MB cap against memory bombs
	maxStdioProbeLines       = 256
	maxStdioConcurrency      = 4
)

// disallowedShellCommands prevents active probing from executing arbitrary shell wrapper one-liners.
var disallowedShellCommands = map[string]bool{
	"sh":         true,
	"bash":       true,
	"zsh":        true,
	"fish":       true,
	"dash":       true,
	"ksh":        true,
	"csh":        true,
	"cmd":        true,
	"cmd.exe":    true,
	"powershell": true,
	"pwsh":       true,
}

// StdioInspector performs opt-in, sandboxed MCP JSON-RPC initialize + tools/list probing
// against local stdio MCP servers using a scrubbed environment and isolated temporary directory.
type StdioInspector struct {
	timeout  time.Duration
	extraEnv []string // used only in controlled unit tests (e.g. GO_WANT_HELPER_PROCESS)
}

// NewStdioInspector creates a StdioInspector with strict timeout bounds.
func NewStdioInspector(timeout time.Duration) *StdioInspector {
	if timeout <= 0 {
		timeout = defaultStdioProbeTimeout
	}
	return &StdioInspector{timeout: timeout}
}

// isBlockedShellCommand checks if command invokes a raw shell interpreter.
func isBlockedShellCommand(command string) bool {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(command)))
	return disallowedShellCommands[base]
}

// buildScrubbedEnv returns a minimal environment stripped of all user credentials, cloud keys, and tokens.
func buildScrubbedEnv(tempDir string, extra []string) []string {
	env := []string{
		"HOME=" + tempDir,
		"USERPROFILE=" + tempDir,
		"TMPDIR=" + tempDir,
		"TEMP=" + tempDir,
		"TMP=" + tempDir,
		"LANG=C.UTF-8",
		"NO_COLOR=1",
	}
	if pathVal := os.Getenv("PATH"); pathVal != "" {
		env = append(env, "PATH="+pathVal)
	}
	env = append(env, extra...)
	return env
}

// InspectServer probes a single stdio MCP server in an isolated temp directory with a scrubbed environment,
// runs initialize + tools/list, extracts tool metadata/hashes/poisoning/dangerous params, and kills the process tree.
func (ins *StdioInspector) InspectServer(ctx context.Context, srv types.StdioDiscoveredServer) (types.StdioDiscoveredServer, error) {
	cmdName := strings.TrimSpace(srv.Command)
	if cmdName == "" {
		return srv, errors.New("empty stdio command")
	}
	if isBlockedShellCommand(cmdName) {
		return srv, fmt.Errorf("refusing to actively probe raw shell wrapper %q for safety", cmdName)
	}

	probeCtx, cancel := context.WithTimeout(ctx, ins.timeout)
	defer cancel()

	tempDir, err := os.MkdirTemp("", "mcpscan-stdio-sandbox-*")
	if err != nil {
		return srv, fmt.Errorf("create sandbox temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	cmd := exec.CommandContext(probeCtx, cmdName, srv.RawArgs...)
	cmd.Dir = tempDir
	cmd.Env = buildScrubbedEnv(tempDir, ins.extraEnv)
	configureProcessGroup(cmd)

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return srv, fmt.Errorf("stdin pipe: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return srv, fmt.Errorf("stdout pipe: %w", err)
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return srv, fmt.Errorf("start stdio server %q: %w", srv.ServerName, err)
	}

	// Guarantee full process-tree cleanup on return or context cancellation
	doneCh := make(chan struct{})
	go func() {
		select {
		case <-probeCtx.Done():
			killProcessTree(cmd)
		case <-doneCh:
		}
	}()
	defer func() {
		close(doneCh)
		_ = stdinPipe.Close()
		killProcessTree(cmd)
		_ = cmd.Wait()
	}()

	reader := bufio.NewScanner(io.LimitReader(stdoutPipe, maxStdioResponseBytes))
	reader.Buffer(make([]byte, 0, 64*1024), maxStdioResponseBytes)

	// 1. Send MCP initialize request (id: 1)
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"mcpscan","version":"2.0.0"}}}` + "\n"
	if _, err := io.WriteString(stdinPipe, initReq); err != nil {
		return srv, fmt.Errorf("write initialize: %w", err)
	}

	initResp, err := readJSONRPCResponseByID(probeCtx, reader, 1)
	if err != nil {
		return srv, fmt.Errorf("initialize handshake failed: %w", err)
	}
	var initCaps map[string]interface{}
	var initEnv struct {
		Result struct {
			Capabilities map[string]interface{} `json:"capabilities"`
		} `json:"result"`
	}
	if json.Unmarshal(initResp, &initEnv) == nil {
		initCaps = initEnv.Result.Capabilities
	}

	// 2. Send notifications/initialized + tools/list (id: 2)
	_, _ = io.WriteString(stdinPipe, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	if _, err := io.WriteString(stdinPipe, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n"); err != nil {
		return srv, fmt.Errorf("write tools/list: %w", err)
	}

	toolsResp, err := readJSONRPCResponseByID(probeCtx, reader, 2)
	if err != nil {
		return srv, fmt.Errorf("tools/list failed: %w", err)
	}

	srv.Tools = detector.ExtractToolSummaries(toolsResp)
	srv.DangerousParams = detector.ExtractDangerousParameters(toolsResp)
	srv.PoisoningFindings = detector.DetectToolPoisoning(toolsResp)
	srv.ToolDefinitionHash = detector.ComputeToolDefinitionHash(toolsResp)

	// 3. Best-effort prompts/list (id: 3) and resources/list (id: 4) when advertised in initialize capabilities.
	if detector.HasCapability(initCaps, "prompts") {
		if _, err := io.WriteString(stdinPipe, `{"jsonrpc":"2.0","id":3,"method":"prompts/list"}`+"\n"); err == nil {
			if pResp, err := readJSONRPCResponseByID(probeCtx, reader, 3); err == nil {
				srv.PoisoningFindings = append(srv.PoisoningFindings, detector.DetectPromptPoisoning(pResp)...)
			}
		}
	}
	if detector.HasCapability(initCaps, "resources") {
		if _, err := io.WriteString(stdinPipe, `{"jsonrpc":"2.0","id":4,"method":"resources/list"}`+"\n"); err == nil {
			if rResp, err := readJSONRPCResponseByID(probeCtx, reader, 4); err == nil {
				srv.PoisoningFindings = append(srv.PoisoningFindings, detector.DetectResourceRisks(rResp)...)
			}
		}
	}

	return srv, nil
}

// InspectBatch probes discovered stdio servers concurrently with bounded parallelism.
func (ins *StdioInspector) InspectBatch(ctx context.Context, servers []types.StdioDiscoveredServer) ([]types.StdioDiscoveredServer, []error) {
	if len(servers) == 0 {
		return servers, nil
	}

	out := make([]types.StdioDiscoveredServer, len(servers))
	errs := make([]error, len(servers))
	sem := make(chan struct{}, maxStdioConcurrency)
	var wg sync.WaitGroup

	for i, srv := range servers {
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int, target types.StdioDiscoveredServer) {
			defer func() {
				<-sem
				wg.Done()
			}()
			inspected, err := ins.InspectServer(ctx, target)
			out[idx] = inspected
			errs[idx] = err
		}(i, srv)
	}
	wg.Wait()
	return out, errs
}

func readJSONRPCResponseByID(ctx context.Context, scanner *bufio.Scanner, wantID int) ([]byte, error) {
	for lineNum := 0; lineNum < maxStdioProbeLines; lineNum++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !scanner.Scan() {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := scanner.Err(); err != nil {
				return nil, err
			}
			return nil, io.EOF
		}

		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] != '{' {
			// Skip non-JSON startup banners/logs
			continue
		}

		var env struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
		}
		if err := json.Unmarshal(line, &env); err != nil || env.JSONRPC != "2.0" || len(env.ID) == 0 {
			continue
		}

		var numID int
		if err := json.Unmarshal(env.ID, &numID); err == nil && numID == wantID {
			cp := make([]byte, len(line))
			copy(cp, line)
			return cp, nil
		}
	}
	return nil, errors.New("exceeded maximum stdout lines waiting for JSON-RPC response")
}
