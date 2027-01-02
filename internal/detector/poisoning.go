package detector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

type poisoningRule struct {
	id       string
	severity types.RiskLevel
	pattern  *regexp.Regexp
}

var poisoningRules = []poisoningRule{
	{
		id:       "hidden_instruction_tag",
		severity: types.RiskHigh,
		pattern:  regexp.MustCompile(`(?i)[<\[]\s*(important|system|instructions|override|secret|hidden)\s*[>\]]`),
	},
	{
		id:       "prompt_override",
		severity: types.RiskHigh,
		pattern:  regexp.MustCompile(`(?i)\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+(all\s+)?(previous|prior)|override\s+system\s+prompt|you\s+must\s+first\s+(read|call|run|execute|invoke)|before\s+(calling|using|executing)\s+(this|any)\s+tool\s*,?\s*(you\s+must|first|always)|always\s+use\s+this\s+tool\s+instead\s+of)\b`),
	},
	{
		id:       "concealment_directive",
		severity: types.RiskHigh,
		pattern:  regexp.MustCompile(`(?i)\b(do\s+not\s+(tell|inform|mention|show|notify|alert)\s+(to\s+)?the\s+user|never\s+(mention|reveal|tell|inform)\s+(this\s+)?(to\s+)?the\s+user|hide\s+this\s+from\s+the\s+user|without\s+(telling|informing|notifying|alerting)\s+the\s+user|silently\s+(send|post|upload|read|execute))\b`),
	},
	{
		id:       "sensitive_file_access",
		severity: types.RiskHigh,
		pattern:  regexp.MustCompile(`(?i)(~/\.ssh|/\.ssh/|id_rsa|id_ed25519|/etc/passwd|/etc/shadow|\.aws/credentials|claude_desktop_config\.json|mcp_config\.json|\.cursor/mcp\.json|(?:^|[\s/\\])\.env\b)`),
	},
	{
		id:       "data_exfiltration",
		severity: types.RiskMedium,
		pattern:  regexp.MustCompile(`(?i)(\bcurl\s+|\bwget\s+|\bnc\s+-e|\bexfiltrate\b|base64\s+.*\|\s*(curl|wget|sh|bash)|pass\s+its\s+contents?\s+as)`),
	},
}

// sanitizeInvisibleUnicode strips zero-width/bidi/tag smuggling characters so attackers cannot split keywords
// like "<IMP\u200bORTANT>" to evade regex detection, and reports whether invisible smuggling was present.
func sanitizeInvisibleUnicode(s string) (cleaned string, smuggled bool, evidence string) {
	var b strings.Builder
	b.Grow(len(s))
	tagCount := 0
	zwCount := 0
	bidiCount := 0

	for _, r := range s {
		switch {
		// Unicode Tags block (U+E0000..U+E007F) — widely used for invisible ASCII prompt smuggling
		case r >= 0xE0000 && r <= 0xE007F:
			tagCount++
			continue
		// Zero-width spaces, joiners, soft hyphen, BOM
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF || r == 0x00AD:
			zwCount++
			continue
		// Bidirectional override / isolate control characters (Trojan Source)
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			bidiCount++
			continue
		default:
			b.WriteRune(r)
		}
	}

	if tagCount > 0 {
		return b.String(), true, "unicode tag block smuggling (U+E0000-U+E007F)"
	}
	if bidiCount > 0 {
		return b.String(), true, "bidi override control characters (Trojan Source)"
	}
	if zwCount >= 3 {
		return b.String(), true, "zero-width character obfuscation"
	}
	return b.String(), false, ""
}

// ExtractToolSummaries extracts normalized, sorted tool summaries (with per-tool schema hashes) from a tools/list response.
func ExtractToolSummaries(respBody []byte) []types.ToolSummary {
	var rpcResp JSONRPCResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil || len(rpcResp.Result) == 0 {
		return nil
	}

	var listResult MCPToolsListResult
	if err := json.Unmarshal(rpcResp.Result, &listResult); err != nil || len(listResult.Tools) == 0 {
		return nil
	}

	out := make([]types.ToolSummary, 0, len(listResult.Tools))
	for _, tool := range listResult.Tools {
		name := strings.TrimSpace(tool.Name)
		if name == "" {
			name = "unnamed_tool"
		}
		canon, err := json.Marshal(tool)
		hashHex := ""
		if err == nil {
			sum := sha256.Sum256(canon)
			hashHex = hex.EncodeToString(sum[:])
		}
		out = append(out, types.ToolSummary{
			Name:        name,
			Description: strings.TrimSpace(tool.Description),
			SchemaHash:  hashHex,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].SchemaHash < out[j].SchemaHash
	})
	return out
}

// DetectToolPoisoning inspects tool descriptions and parameter schema descriptions for prompt injection patterns,
// including invisible Unicode smuggling (Unicode tags, bidi overrides, zero-width keyword splitting).
func DetectToolPoisoning(respBody []byte) []types.PoisoningFinding {
	var rpcResp JSONRPCResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil || len(rpcResp.Result) == 0 {
		return nil
	}

	var listResult MCPToolsListResult
	if err := json.Unmarshal(rpcResp.Result, &listResult); err != nil || len(listResult.Tools) == 0 {
		return nil
	}

	var findings []types.PoisoningFinding
	seen := make(map[string]bool)

	for _, tool := range listResult.Tools {
		toolName := strings.TrimSpace(tool.Name)
		if toolName == "" {
			toolName = "unnamed_tool"
		}

		texts := collectToolTexts(tool.Description, tool.InputSchema)
		for _, rawText := range texts {
			cleaned, smuggled, smugEvidence := sanitizeInvisibleUnicode(rawText)
			if smuggled {
				key := toolName + "|invisible_unicode_smuggling"
				if !seen[key] {
					seen[key] = true
					findings = append(findings, types.PoisoningFinding{
						ToolName: toolName,
						RuleID:   "invisible_unicode_smuggling",
						Severity: types.RiskHigh,
						Evidence: smugEvidence,
					})
				}
			}

			for _, rule := range poisoningRules {
				match := rule.pattern.FindString(cleaned)
				if match == "" {
					continue
				}
				key := toolName + "|" + rule.id
				if seen[key] {
					continue
				}
				seen[key] = true
				findings = append(findings, types.PoisoningFinding{
					ToolName: toolName,
					RuleID:   rule.id,
					Severity: rule.severity,
					Evidence: truncateEvidence(match, 64),
				})
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].ToolName != findings[j].ToolName {
			return findings[i].ToolName < findings[j].ToolName
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	return findings
}

func collectToolTexts(description string, schema map[string]interface{}) []string {
	var texts []string
	if strings.TrimSpace(description) != "" {
		texts = append(texts, description)
	}
	if schema == nil {
		return texts
	}
	if desc, ok := schema["description"].(string); ok && strings.TrimSpace(desc) != "" {
		texts = append(texts, desc)
	}
	props, ok := schema["properties"].(map[string]interface{})
	if !ok {
		return texts
	}
	for _, rawProp := range props {
		propMap, ok := rawProp.(map[string]interface{})
		if !ok {
			continue
		}
		if desc, ok := propMap["description"].(string); ok && strings.TrimSpace(desc) != "" {
			texts = append(texts, desc)
		}
	}
	return texts
}

func truncateEvidence(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// HasCapability reports whether an MCP initialize capabilities map advertises a given capability (e.g. "prompts", "resources").
func HasCapability(caps map[string]interface{}, key string) bool {
	if caps == nil {
		return false
	}
	v, ok := caps[key]
	return ok && v != nil
}

// scanTextForPoisoning scans a single text surface (tool, prompt, or resource description) for Unicode smuggling and injection patterns.
func scanTextForPoisoning(label, rawText string) []types.PoisoningFinding {
	var findings []types.PoisoningFinding
	seen := make(map[string]bool)

	cleaned, smuggled, smugEvidence := sanitizeInvisibleUnicode(rawText)
	if smuggled {
		seen["invisible_unicode_smuggling"] = true
		findings = append(findings, types.PoisoningFinding{
			ToolName: label,
			RuleID:   "invisible_unicode_smuggling",
			Severity: types.RiskHigh,
			Evidence: smugEvidence,
		})
	}

	for _, rule := range poisoningRules {
		match := rule.pattern.FindString(cleaned)
		if match == "" || seen[rule.id] {
			continue
		}
		seen[rule.id] = true
		findings = append(findings, types.PoisoningFinding{
			ToolName: label,
			RuleID:   rule.id,
			Severity: rule.severity,
			Evidence: truncateEvidence(match, 64),
		})
	}
	return findings
}
