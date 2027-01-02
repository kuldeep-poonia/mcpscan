// Package proxy implements a real-time JSON-RPC MCP Security Firewall with tamper-evident
// SHA-256 hash-chained JSONL audit logging.
package proxy

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const genesisHash = "GENESIS"

// AuditEntry is a single tamper-evident record in the hash-chained JSONL audit log.
type AuditEntry struct {
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp"`
	Direction string `json:"direction"` // client_to_server | server_to_client
	Method    string `json:"method,omitempty"`
	ToolName  string `json:"tool_name,omitempty"`
	Decision  string `json:"decision"` // ALLOW | BLOCK | REDACT
	RuleID    string `json:"rule_id,omitempty"`
	Reason    string `json:"reason,omitempty"`
	PrevHash  string `json:"prev_hash"`
	EntryHash string `json:"entry_hash"`
}

func computeEntryHash(e AuditEntry) string {
	payload := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s|%s|%s",
		e.Seq, e.Timestamp, e.Direction, e.Method, e.ToolName, e.Decision, e.RuleID, e.Reason, e.PrevHash)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// AuditLogger writes hash-chained JSONL audit records safely across concurrent goroutines.
type AuditLogger struct {
	mu       sync.Mutex
	file     *os.File
	seq      uint64
	prevHash string
}

// NewAuditLogger opens or creates a 0600 JSONL audit log, resuming the hash chain if existing entries are present.
func NewAuditLogger(path string) (*AuditLogger, error) {
	if strings.TrimSpace(path) == "" {
		return &AuditLogger{prevHash: genesisHash}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir audit log dir: %w", err)
	}

	var seq uint64
	prev := genesisHash
	if _, err := os.Stat(path); err == nil {
		count, lastHash, vErr := verifyAuditFileInternal(path)
		if vErr != nil {
			return nil, fmt.Errorf("existing audit log failed integrity check: %w", vErr)
		}
		seq = uint64(count)
		if lastHash != "" {
			prev = lastHash
		}
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &AuditLogger{
		file:     f,
		seq:      seq,
		prevHash: prev,
	}, nil
}

// Log appends a hash-chained audit entry. Never pass raw secret values in reason.
func (a *AuditLogger) Log(direction, method, toolName, decision, ruleID, reason string) error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	a.seq++
	entry := AuditEntry{
		Seq:       a.seq,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Direction: direction,
		Method:    method,
		ToolName:  toolName,
		Decision:  decision,
		RuleID:    ruleID,
		Reason:    reason,
		PrevHash:  a.prevHash,
	}
	entry.EntryHash = computeEntryHash(entry)
	a.prevHash = entry.EntryHash

	if a.file == nil {
		return nil
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = a.file.Write(b)
	return err
}

// Close flushes and closes the underlying audit log file.
func (a *AuditLogger) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		return err
	}
	return nil
}

// VerifyAuditChain mathematically verifies every sequence number and SHA-256 chain link in a JSONL audit log.
func VerifyAuditChain(path string) (int, error) {
	count, _, err := verifyAuditFileInternal(path)
	return count, err
}

func verifyAuditFileInternal(path string) (int, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var expectedSeq uint64 = 1
	expectedPrev := genesisHash
	count := 0

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return count, "", fmt.Errorf("line %d: malformed JSON: %w", expectedSeq, err)
		}
		if e.Seq != expectedSeq {
			return count, "", fmt.Errorf("sequence gap/tampering at line %d: expected seq %d, got %d", expectedSeq, expectedSeq, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return count, "", fmt.Errorf("chain broken at seq %d: expected prev_hash %s, got %s", e.Seq, expectedPrev, e.PrevHash)
		}
		wantHash := computeEntryHash(e)
		if e.EntryHash != wantHash {
			return count, "", fmt.Errorf("tampered entry detected at seq %d: hash mismatch", e.Seq)
		}
		expectedPrev = e.EntryHash
		expectedSeq++
		count++
	}
	if err := sc.Err(); err != nil {
		return count, "", err
	}
	if count == 0 {
		return 0, genesisHash, nil
	}
	return count, expectedPrev, nil
}

// ErrAuditChainBroken is returned when audit log verification fails.
var ErrAuditChainBroken = errors.New("audit log hash chain verification failed")
