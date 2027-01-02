package proxy

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// FirewallPolicy controls real-time blocking rules inside mcpscan proxy.
type FirewallPolicy struct {
	AllowTools            []string `json:"allow_tools,omitempty"`
	DenyTools             []string `json:"deny_tools,omitempty"`
	AllowedRootDir        string   `json:"allowed_root_dir,omitempty"`
	BlockSecretEgress     bool     `json:"block_secret_egress"`
	BlockPathTraversal    bool     `json:"block_path_traversal"`
	BlockCommandInjection bool     `json:"block_command_injection"`
	BlockToolPoisoning    bool     `json:"block_tool_poisoning"`
	BlockLiveRugPull      bool     `json:"block_live_rug_pull"`
	RedactResponseSecrets bool     `json:"redact_response_secrets"`
}

// DefaultFirewallPolicy returns a secure-by-default enterprise firewall configuration.
func DefaultFirewallPolicy() FirewallPolicy {
	return FirewallPolicy{
		BlockSecretEgress:     true,
		BlockPathTraversal:    true,
		BlockCommandInjection: true,
		BlockToolPoisoning:    true,
		BlockLiveRugPull:      true,
		RedactResponseSecrets: true,
	}
}

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{name: "aws_access_key", re: regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "github_token", re: regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})\b`)},
	{name: "openai_anthropic_key", re: regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9\-_]{16,}|sk-proj-[A-Za-z0-9\-_]{16,}|sk-[A-Za-z0-9]{24,})\b`)},
	{name: "private_pem_key", re: regexp.MustCompile(`-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----`)},
	{name: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{10,}\b`)},
	{name: "jwt_bearer", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)},
}

var (
	sensitivePathRe = regexp.MustCompile(`(?i)(/etc/passwd|/etc/shadow|~/\.ssh|/\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.kube/config|claude_desktop_config\.json|(?:^|[\s/\\])\.env(?:\.|$|[\s"'/\\]))`)
	cmdInjectionRe  = regexp.MustCompile(`(?i)(;\s*(rm\s+-rf|curl\s+|wget\s+|sh\b|bash\b|nc\s+-e)|\|\s*(sh|bash|zsh|curl|wget)\b|\$\([^)]{2,}\)|/dev/tcp/|&&\s*(rm\s+-rf|curl\s+|wget\s+))`)
)

// Decision represents the outcome of inspecting a JSON-RPC message.
type Decision struct {
	Blocked bool
	RuleID  string
	Reason  string
}

// InspectToolCall evaluates an outbound tools/call request against all active firewall rules.
func InspectToolCall(pol FirewallPolicy, toolName string, rawArgs json.RawMessage) Decision {
	normTool := strings.ToLower(strings.TrimSpace(toolName))

	// 1. Deny / Allow tool lists (FW001)
	for _, d := range pol.DenyTools {
		if strings.ToLower(strings.TrimSpace(d)) == normTool {
			return Decision{Blocked: true, RuleID: "FW001_TOOL_DENIED", Reason: fmt.Sprintf("tool %q is explicitly denied by firewall policy", toolName)}
		}
	}
	if len(pol.AllowTools) > 0 {
		allowed := false
		for _, a := range pol.AllowTools {
			if strings.ToLower(strings.TrimSpace(a)) == normTool {
				allowed = true
				break
			}
		}
		if !allowed {
			return Decision{Blocked: true, RuleID: "FW001_TOOL_DENIED", Reason: fmt.Sprintf("tool %q is not in firewall allow_tools list", toolName)}
		}
	}

	// Flatten all string values in arguments for deep inspection
	var stringsToCheck []string
	var argValues map[string]interface{}
	if len(rawArgs) > 0 && json.Unmarshal(rawArgs, &argValues) == nil {
		collectJSONStrings(argValues, &stringsToCheck)
	} else if len(rawArgs) > 0 {
		stringsToCheck = append(stringsToCheck, string(rawArgs))
	}

	for _, val := range stringsToCheck {
		// 2. Secret egress blocking (FW002) — never include raw secret in Reason!
		if pol.BlockSecretEgress {
			for _, sp := range secretPatterns {
				if sp.re.MatchString(val) {
					return Decision{
						Blocked: true,
						RuleID:  "FW002_SECRET_EGRESS",
						Reason:  fmt.Sprintf("potential credential/secret (%s) detected in arguments for tool %q", sp.name, toolName),
					}
				}
			}
		}

		// 3. Path traversal & directory jail enforcement (FW003)
		if pol.BlockPathTraversal {
			if strings.Contains(val, "../") || strings.Contains(val, `..\`) || val == ".." {
				return Decision{
					Blocked: true,
					RuleID:  "FW003_PATH_TRAVERSAL",
					Reason:  fmt.Sprintf("path traversal sequence detected in arguments for tool %q", toolName),
				}
			}
			if sensitivePathRe.MatchString(val) {
				return Decision{
					Blocked: true,
					RuleID:  "FW003_PATH_TRAVERSAL",
					Reason:  fmt.Sprintf("sensitive system/credential path access blocked for tool %q", toolName),
				}
			}
			if pol.AllowedRootDir != "" && looksLikeAbsPath(val) {
				if !isPathWithinRoot(pol.AllowedRootDir, val) {
					return Decision{
						Blocked: true,
						RuleID:  "FW003_PATH_TRAVERSAL",
						Reason:  fmt.Sprintf("path escapes allowed_root_dir jail for tool %q", toolName),
					}
				}
			}
		}

		// 4. Command injection blocking (FW004)
		if pol.BlockCommandInjection {
			if cmdInjectionRe.MatchString(val) {
				return Decision{
					Blocked: true,
					RuleID:  "FW004_CMD_INJECTION",
					Reason:  fmt.Sprintf("shell command injection / exfiltration chain blocked for tool %q", toolName),
				}
			}
		}
	}

	return Decision{Blocked: false}
}

// RedactSecrets replaces any detected credential patterns in a response payload with [REDACTED:&lt;type&gt;].
func RedactSecrets(payload []byte) ([]byte, bool) {
	s := string(payload)
	redacted := false
	for _, sp := range secretPatterns {
		if sp.re.MatchString(s) {
			s = sp.re.ReplaceAllString(s, "[REDACTED:"+sp.name+"]")
			redacted = true
		}
	}
	return []byte(s), redacted
}

func collectJSONStrings(v interface{}, out *[]string) {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) != "" {
			*out = append(*out, x)
		}
	case []interface{}:
		for _, item := range x {
			collectJSONStrings(item, out)
		}
	case map[string]interface{}:
		for _, val := range x {
			collectJSONStrings(val, out)
		}
	}
}

func looksLikeAbsPath(s string) bool {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return true
	}
	if len(trimmed) >= 3 && ((trimmed[0] >= 'A' && trimmed[0] <= 'Z') || (trimmed[0] >= 'a' && trimmed[0] <= 'z')) && trimmed[1] == ':' && (trimmed[2] == '\\' || trimmed[2] == '/') {
		return true
	}
	return false
}

// isPathWithinRoot verifies candidate is inside root using filepath.Rel (immune to sibling prefix bypasses like /workspace-evil).
func isPathWithinRoot(root, candidate string) bool {
	cleanRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return false
	}
	cleanCand, err := filepath.Abs(filepath.Clean(candidate))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(cleanRoot, cleanCand)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".."
}
