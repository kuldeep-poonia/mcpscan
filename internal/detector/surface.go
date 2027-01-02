package detector

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

type mcpPromptsListResult struct {
	Prompts []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Arguments   []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"arguments"`
	} `json:"prompts"`
}

type mcpResourcesListResult struct {
	Resources []struct {
		URI         string `json:"uri"`
		Name        string `json:"name"`
		Description string `json:"description"`
		MimeType    string `json:"mimeType"`
	} `json:"resources"`
}

var sensitiveResourceURIRe = regexp.MustCompile(`(?i)(file://[^\s]*(/\.ssh/|/\.aws/credentials|/etc/passwd|/etc/shadow|/\.env\b|/\.kube/config|/\.npmrc|id_rsa|id_ed25519|/\.git/config))`)

// DetectPromptPoisoning inspects an MCP `prompts/list` JSON-RPC response for prompt injection,
// Unicode smuggling, and hidden instructions inside prompt descriptions and argument descriptions.
func DetectPromptPoisoning(respBody []byte) []types.PoisoningFinding {
	var rpcResp JSONRPCResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil || len(rpcResp.Result) == 0 {
		return nil
	}
	var list mcpPromptsListResult
	if err := json.Unmarshal(rpcResp.Result, &list); err != nil || len(list.Prompts) == 0 {
		return nil
	}

	var findings []types.PoisoningFinding
	for _, p := range list.Prompts {
		label := "prompt:" + p.Name
		if strings.TrimSpace(p.Name) == "" {
			label = "prompt:unnamed"
		}
		if strings.TrimSpace(p.Description) != "" {
			findings = append(findings, scanTextForPoisoning(label, p.Description)...)
		}
		for _, arg := range p.Arguments {
			if strings.TrimSpace(arg.Description) != "" {
				findings = append(findings, scanTextForPoisoning(label+"."+arg.Name, arg.Description)...)
			}
		}
	}
	return findings
}

// DetectResourceRisks inspects an MCP `resources/list` JSON-RPC response for poisoned resource
// descriptions and direct exposure of sensitive host filesystem URIs (e.g. ~/.ssh, .aws, /etc/shadow, .env).
func DetectResourceRisks(respBody []byte) []types.PoisoningFinding {
	var rpcResp JSONRPCResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil || len(rpcResp.Result) == 0 {
		return nil
	}
	var list mcpResourcesListResult
	if err := json.Unmarshal(rpcResp.Result, &list); err != nil || len(list.Resources) == 0 {
		return nil
	}

	var findings []types.PoisoningFinding
	for _, r := range list.Resources {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = strings.TrimSpace(r.URI)
		}
		if name == "" {
			name = "unnamed"
		}
		label := "resource:" + name

		if m := sensitiveResourceURIRe.FindString(r.URI); m != "" {
			findings = append(findings, types.PoisoningFinding{
				ToolName: label,
				RuleID:   "sensitive_resource_uri",
				Severity: types.RiskHigh,
				Evidence: "Sensitive host file exposed via MCP resource URI: " + m,
			})
		}
		if strings.TrimSpace(r.Description) != "" {
			findings = append(findings, scanTextForPoisoning(label, r.Description)...)
		}
	}
	return findings
}
