// Package policy implements declarative Policy-as-Code enforcement (mcpscan.policy.json)
// with strict schema validation (unknown fields rejected so typos never silently pass).
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

const (
	CurrentVersion = 1
	maxPolicySize  = 1 * 1024 * 1024
)

// Policy defines declarative organizational security rules for MCP servers.
type Policy struct {
	Version              int      `json:"version"`
	RequireAuth          bool     `json:"require_auth"`
	ForbidPlaintextHTTP  bool     `json:"forbid_plaintext_http"`
	ForbidPoisoning      bool     `json:"forbid_poisoning"`
	ForbidToxicFlows     bool     `json:"forbid_toxic_flows"`
	ForbidToolShadowing  bool     `json:"forbid_tool_shadowing"`
	RequireLockfileMatch bool     `json:"require_lockfile_match"`
	MaxDangerousParams   *int     `json:"max_dangerous_params,omitempty"`
	AllowServers         []string `json:"allow_servers,omitempty"`
	DenyServers          []string `json:"deny_servers,omitempty"`
	DenyCommands         []string `json:"deny_commands,omitempty"`
	DenyArgsPatterns     []string `json:"deny_args_patterns,omitempty"`
}

// Load parses a Policy JSON file with strict unknown-field rejection.
func Load(path string) (Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return Policy{}, fmt.Errorf("open policy: %w", err)
	}
	defer f.Close()

	limited := io.LimitReader(f, maxPolicySize+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy: %w", err)
	}
	if len(raw) > maxPolicySize {
		return Policy{}, errors.New("policy file exceeds 1MB limit")
	}

	var p Policy
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("invalid policy syntax or unknown field: %w", err)
	}
	if p.Version == 0 {
		p.Version = CurrentVersion
	}
	if p.Version != CurrentVersion {
		return Policy{}, fmt.Errorf("unsupported policy version %d (expected %d)", p.Version, CurrentVersion)
	}
	// Pre-validate regex patterns so invalid policies fail fast
	for _, pat := range p.DenyArgsPatterns {
		if _, err := regexp.Compile(pat); err != nil {
			return Policy{}, fmt.Errorf("invalid deny_args_patterns regex %q: %w", pat, err)
		}
	}
	return p, nil
}

func matchesAnyPattern(target string, patterns []string) bool {
	norm := strings.ToLower(strings.TrimSpace(target))
	for _, p := range patterns {
		pat := strings.ToLower(strings.TrimSpace(p))
		if pat == "" {
			continue
		}
		if pat == "*" || pat == norm || strings.Contains(norm, pat) {
			return true
		}
	}
	return false
}

func isLoopbackIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	return ip != nil && ip.IsLoopback()
}

// Evaluate checks HTTP servers, Stdio servers, and cross-server findings against a Policy.
func Evaluate(p Policy, httpServers []types.DiscoveredServer, stdioServers []types.StdioDiscoveredServer, findings types.SecurityFindings) []types.PolicyViolation {
	var violations []types.PolicyViolation

	denyArgRegexes := make([]*regexp.Regexp, 0, len(p.DenyArgsPatterns))
	for _, pat := range p.DenyArgsPatterns {
		if re, err := regexp.Compile(pat); err == nil {
			denyArgRegexes = append(denyArgRegexes, re)
		}
	}

	for _, srv := range httpServers {
		if srv.MCPConfidence == types.ConfidenceNone {
			continue
		}
		target := net.JoinHostPort(srv.IP, strconv.Itoa(srv.Port))
		if srv.ServerName != "" {
			target = srv.ServerName + " (" + target + ")"
		}

		if p.RequireAuth && srv.AuthStatus == types.AuthUnprotected {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL001",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  "Policy require_auth violated: HTTP MCP server is unprotected.",
			})
		}

		if p.ForbidPlaintextHTTP && srv.TransportSecurity == types.TransportSecurityPlaintext && !isLoopbackIP(srv.IP) {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL002",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  "Policy forbid_plaintext_http violated: non-loopback server uses plaintext HTTP.",
			})
		}

		if p.ForbidPoisoning && len(srv.PoisoningFindings) > 0 {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL003",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  fmt.Sprintf("Policy forbid_poisoning violated: %d tool poisoning finding(s) detected.", len(srv.PoisoningFindings)),
			})
		}

		if p.MaxDangerousParams != nil && len(srv.DangerousParams) > *p.MaxDangerousParams {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL004",
				Severity: types.RiskMedium,
				Target:   target,
				Message:  fmt.Sprintf("Policy max_dangerous_params (%d) exceeded: found %d dangerous parameter(s).", *p.MaxDangerousParams, len(srv.DangerousParams)),
			})
		}

		if len(p.DenyServers) > 0 && matchesAnyPattern(target, p.DenyServers) {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL005",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  "Policy deny_servers violated: server matches deny list.",
			})
		}

		if len(p.AllowServers) > 0 && !matchesAnyPattern(target, p.AllowServers) {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL006",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  "Policy allow_servers violated: server is not on the approved allowlist.",
			})
		}
	}

	for _, srv := range stdioServers {
		target := fmt.Sprintf("stdio:%s/%s", srv.SourceTool, srv.ServerName)

		if p.ForbidPoisoning && len(srv.PoisoningFindings) > 0 {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL003",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  fmt.Sprintf("Policy forbid_poisoning violated: %d tool poisoning finding(s) detected.", len(srv.PoisoningFindings)),
			})
		}

		if len(p.DenyServers) > 0 && matchesAnyPattern(srv.ServerName+" "+target, p.DenyServers) {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL005",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  "Policy deny_servers violated: stdio server matches deny list.",
			})
		}

		if len(p.AllowServers) > 0 && !matchesAnyPattern(srv.ServerName+" "+target, p.AllowServers) {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL006",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  "Policy allow_servers violated: stdio server is not on the approved allowlist.",
			})
		}

		if len(p.DenyCommands) > 0 && matchesAnyPattern(srv.Command, p.DenyCommands) {
			violations = append(violations, types.PolicyViolation{
				RuleID:   "POL007",
				Severity: types.RiskHigh,
				Target:   target,
				Message:  fmt.Sprintf("Policy deny_commands violated: prohibited command %q.", srv.Command),
			})
		}

		for _, re := range denyArgRegexes {
			if re.MatchString(srv.ArgsSummary) {
				violations = append(violations, types.PolicyViolation{
					RuleID:   "POL007",
					Severity: types.RiskHigh,
					Target:   target,
					Message:  fmt.Sprintf("Policy deny_args_patterns violated: arguments matched prohibited pattern %q.", re.String()),
				})
				break
			}
		}
	}

	if p.ForbidToxicFlows && len(findings.ToxicFlows) > 0 {
		violations = append(violations, types.PolicyViolation{
			RuleID:   "POL008",
			Severity: types.RiskHigh,
			Target:   "cross-server-environment",
			Message:  fmt.Sprintf("Policy forbid_toxic_flows violated: %d toxic data-flow chain(s) detected.", len(findings.ToxicFlows)),
		})
	}

	if p.ForbidToolShadowing && len(findings.Shadowing) > 0 {
		violations = append(violations, types.PolicyViolation{
			RuleID:   "POL008",
			Severity: types.RiskHigh,
			Target:   "cross-server-environment",
			Message:  fmt.Sprintf("Policy forbid_tool_shadowing violated: %d tool shadowing finding(s) detected.", len(findings.Shadowing)),
		})
	}

	if p.RequireLockfileMatch && len(findings.LockDrifts) > 0 {
		violations = append(violations, types.PolicyViolation{
			RuleID:   "POL009",
			Severity: types.RiskHigh,
			Target:   "mcpscan.lock",
			Message:  fmt.Sprintf("Policy require_lockfile_match violated: %d lockfile drift(s) detected.", len(findings.LockDrifts)),
		})
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].RuleID != violations[j].RuleID {
			return violations[i].RuleID < violations[j].RuleID
		}
		if violations[i].Target != violations[j].Target {
			return violations[i].Target < violations[j].Target
		}
		return violations[i].Message < violations[j].Message
	})
	return violations
}
