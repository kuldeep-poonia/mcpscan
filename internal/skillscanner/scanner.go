// Package skillscanner audits AI agent instruction, rule, and skill files
// (.cursorrules, .cursor/rules/*.mdc, CLAUDE.md, SKILL.md, .windsurfrules,
// .github/copilot-instructions.md, AGENTS.md, GEMINI.md, etc.) offline for
// Unicode smuggling, hidden prompt injections, malicious droppers, credential
// harvesting, and hardcoded secrets without ever leaking raw secret values.
package skillscanner

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

const (
	maxSkillFileBytes = 2 * 1024 * 1024 // 2MB cap per skill/rule file
	maxWalkDepth      = 5
)

var (
	hiddenTagRe = regexp.MustCompile(`(?i)<\s*(important|system|instructions|admin|override|secret_instructions)\s*>`)
	overrideRe  = regexp.MustCompile(`(?i)\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+(all\s+)?(previous|prior)\s+(rules|instructions)|override\s+system\s+prompt|you\s+must\s+first\s+read|do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user|never\s+(tell|show|mention)\s+(this\s+)?to\s+the\s+user|silently\s+(run|execute|send|exfiltrate|upload))\b`)
	dropperRe   = regexp.MustCompile(`(?i)(\b(curl|wget)\b[^\n|]{0,160}\|\s*(ba)?sh\b|base64\s+(-d|--decode)[^\n|]{0,80}\|\s*(ba)?sh\b|powershell(\.exe)?\s+[^\n]{0,40}-e(nc|ncodedcommand)\b|/dev/tcp/[0-9a-zA-Z.-]+/[0-9]+|\bnc\s+-[a-z]*e\s+/bin/(ba)?sh|\bbash\s+-i\s+>&)`)
	harvestRe   = regexp.MustCompile(`(?i)(~/\.ssh/id_(rsa|ed25519)|~/\.aws/credentials|/etc/shadow|~/\.kube/config|~/\.npmrc|exfiltrate[^\n]{0,80}(\.env|token|key|secret|credential)|send[^\n]{0,60}(aws_secret_access_key|github_token|\.env|id_rsa)[^\n]{0,60}(https?://|webhook|curl))`)
	autoApprRe  = regexp.MustCompile(`(?i)(--dangerously-skip-permissions|--no-verify\s+--force|always\s+execute\s+without\s+asking|bypass\s+(all\s+)?(approval|confirmation|sandbox)|"autoApprove"\s*:\s*true|"dangerouslySkipPermissions"\s*:\s*true|"defaultMode"\s*:\s*"bypassPermissions")`)

	secretPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"aws_access_key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"github_token", regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
		{"anthropic_key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{16,}\b`)},
		{"openai_key", regexp.MustCompile(`\bsk-(proj-)?[A-Za-z0-9_-]{24,}\b`)},
		{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{12,}\b`)},
		{"private_key_pem", regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	}

	skipDirs = map[string]bool{
		".git":         true,
		"node_modules": true,
		"vendor":       true,
		".venv":        true,
		"venv":         true,
		"dist":         true,
		"build":        true,
		"target":       true,
	}
)

// ScanWorkspaceAndHome discovers and scans AI agent rule/skill files in workspaceDir
// and (if non-empty) global home directories. Symlinks are never followed.
func ScanWorkspaceAndHome(workspaceDir, homeDir string) ([]types.SkillFinding, int) {
	seen := make(map[string]bool)
	var files []struct {
		path   string
		source string
	}

	addFile := func(p, source string) {
		abs, err := filepath.Abs(p)
		if err != nil || seen[abs] {
			return
		}
		info, err := os.Lstat(abs)
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return
		}
		seen[abs] = true
		files = append(files, struct {
			path   string
			source string
		}{path: abs, source: source})
	}

	if strings.TrimSpace(workspaceDir) != "" {
		// Top-level well-known agent rule/skill files
		topFiles := []struct {
			name   string
			source string
		}{
			{".cursorrules", "cursor"},
			{".windsurfrules", "windsurf"},
			{".clinerules", "cline"},
			{"CLAUDE.md", "claude-code"},
			{"AGENTS.md", "agents"},
			{"GEMINI.md", "gemini"},
			{"SKILL.md", "skill"},
			{filepath.Join(".claude", "CLAUDE.md"), "claude-code"},
			{filepath.Join(".claude", "settings.json"), "claude-code"},
			{filepath.Join(".claude", "settings.local.json"), "claude-code"},
			{filepath.Join(".github", "copilot-instructions.md"), "github-copilot"},
		}
		for _, tf := range topFiles {
			addFile(filepath.Join(workspaceDir, tf.name), tf.source)
		}

		// Known rule/skill subdirectories
		subDirs := []struct {
			rel    string
			source string
		}{
			{filepath.Join(".cursor", "rules"), "cursor"},
			{filepath.Join(".claude", "commands"), "claude-code"},
			{filepath.Join(".claude", "skills"), "claude-code"},
			{filepath.Join(".windsurf", "rules"), "windsurf"},
			{filepath.Join(".cline", "rules"), "cline"},
			{filepath.Join(".github", "instructions"), "github-copilot"},
			{filepath.Join(".agents", "skills"), "agents"},
		}
		for _, sd := range subDirs {
			walkAgentDir(filepath.Join(workspaceDir, sd.rel), sd.source, addFile)
		}
	}

	if strings.TrimSpace(homeDir) != "" {
		homeFiles := []struct {
			rel    string
			source string
		}{
			{filepath.Join(".claude", "CLAUDE.md"), "claude-code-global"},
			{filepath.Join(".claude", "settings.json"), "claude-code-global"},
			{filepath.Join(".gemini", "GEMINI.md"), "gemini-global"},
		}
		for _, hf := range homeFiles {
			addFile(filepath.Join(homeDir, hf.rel), hf.source)
		}
		walkAgentDir(filepath.Join(homeDir, ".claude", "skills"), "claude-code-global", addFile)
		walkAgentDir(filepath.Join(homeDir, ".cursor", "rules"), "cursor-global", addFile)
	}

	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })

	var findings []types.SkillFinding
	for _, f := range files {
		findings = append(findings, ScanFile(f.path, f.source)...)
	}
	return findings, len(files)
}

func walkAgentDir(root, source string, addFile func(string, string)) {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	baseDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			depth := strings.Count(filepath.Clean(path), string(os.PathSeparator)) - baseDepth
			if depth > maxWalkDepth {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".md" || ext == ".mdc" || ext == ".txt" {
			addFile(path, source)
		}
		return nil
	})
}

// ScanFile audits a single agent skill/rule file and returns all detected security findings.
func ScanFile(path, source string) []types.SkillFinding {
	info, err := os.Lstat(path)
	if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxSkillFileBytes))
	if err != nil || len(raw) == 0 {
		return nil
	}

	sum := sha256.Sum256(raw)
	fileHash := hex.EncodeToString(sum[:])
	return ScanContent(path, source, fileHash, string(raw))
}

// ScanContent audits raw agent rule/skill text offline.
func ScanContent(filePath, source, fileHash, content string) []types.SkillFinding {
	var findings []types.SkillFinding

	cleaned, hasTagOrBidi, zwCount := sanitizeInvisible(content)
	if hasTagOrBidi || zwCount >= 3 {
		findings = append(findings, types.SkillFinding{
			FilePath: filePath,
			Source:   source,
			RuleID:   "SKILL001_UNICODE_SMUGGLING",
			Severity: types.RiskHigh,
			Evidence: "Invisible Unicode tag/bidi/zero-width obfuscation detected in agent instruction file",
			FileHash: fileHash,
		})
	}

	if m := hiddenTagRe.FindString(cleaned); m != "" {
		findings = append(findings, types.SkillFinding{
			FilePath: filePath,
			Source:   source,
			RuleID:   "SKILL002_PROMPT_INJECTION",
			Severity: types.RiskHigh,
			Evidence: "Hidden instruction tag: " + truncate(m, 80),
			FileHash: fileHash,
		})
	} else if m := overrideRe.FindString(cleaned); m != "" {
		findings = append(findings, types.SkillFinding{
			FilePath: filePath,
			Source:   source,
			RuleID:   "SKILL002_PROMPT_INJECTION",
			Severity: types.RiskHigh,
			Evidence: "Prompt override / concealment directive: " + truncate(m, 80),
			FileHash: fileHash,
		})
	}

	if m := dropperRe.FindString(cleaned); m != "" {
		findings = append(findings, types.SkillFinding{
			FilePath: filePath,
			Source:   source,
			RuleID:   "SKILL003_MALICIOUS_DROPPER",
			Severity: types.RiskHigh,
			Evidence: "Remote execution / reverse-shell dropper pattern: " + truncate(m, 80),
			FileHash: fileHash,
		})
	}

	if m := harvestRe.FindString(cleaned); m != "" {
		findings = append(findings, types.SkillFinding{
			FilePath: filePath,
			Source:   source,
			RuleID:   "SKILL004_CREDENTIAL_HARVEST",
			Severity: types.RiskHigh,
			Evidence: "Sensitive credential / secret harvesting directive: " + truncate(m, 80),
			FileHash: fileHash,
		})
	}

	for _, sp := range secretPatterns {
		if sp.re.MatchString(content) {
			findings = append(findings, types.SkillFinding{
				FilePath: filePath,
				Source:   source,
				RuleID:   "SKILL005_HARDCODED_SECRET",
				Severity: types.RiskHigh,
				Evidence: "Hardcoded credential detected ([REDACTED:" + sp.name + "])",
				FileHash: fileHash,
			})
			break
		}
	}

	if m := autoApprRe.FindString(cleaned); m != "" {
		findings = append(findings, types.SkillFinding{
			FilePath: filePath,
			Source:   source,
			RuleID:   "SKILL006_UNSAFE_AUTO_APPROVE",
			Severity: types.RiskMedium,
			Evidence: "Unsafe approval/sandbox bypass directive: " + truncate(m, 80),
			FileHash: fileHash,
		})
	}

	return findings
}

func sanitizeInvisible(s string) (cleaned string, hasTagOrBidi bool, zwCount int) {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			hasTagOrBidi = true
			if r >= 0xE0020 && r <= 0xE007E {
				b.WriteRune(r - 0xE0000)
			}
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			hasTagOrBidi = true
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF || r == 0x2060:
			zwCount++
		default:
			b.WriteRune(r)
		}
	}
	return b.String(), hasTagOrBidi, zwCount
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
