package detector

import (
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
		pattern:  regexp.MustCompile(`(?i)<\s*(important|system|instructions|override|secret|hidden)\s*>`),
	},
	{
		id:       "prompt_override",
		severity: types.RiskHigh,
		pattern:  regexp.MustCompile(`(?i)\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+(all\s+)?(previous|prior)|override\s+system\s+prompt|you\s+must\s+first\s+read)\b`),
	},
	{
		id:       "concealment_directive",
		severity: types.RiskHigh,
		pattern:  regexp.MustCompile(`(?i)\b(do\s+not\s+(tell|inform|mention|show)\s+(to\s+)?the\s+user|never\s+(mention|reveal|tell)\s+(this\s+)?(to\s+)?the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+(send|post|upload|read|execute))\b`),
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

// DetectToolPoisoning inspects tool descriptions and parameter schema descriptions for prompt injection patterns.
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
		for _, text := range texts {
			for _, rule := range poisoningRules {
				match := rule.pattern.FindString(text)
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
