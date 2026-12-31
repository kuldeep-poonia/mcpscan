package stdioscanner

import (
	"math"
	"net/url"
	"regexp"
	"strings"
)

// List of credential-indicating substrings used for key-name heuristic masking.
var sensitiveKeyTerms = []string{
	"key",
	"token",
	"secret",
	"password",
	"passwd",
	"auth",
	"credential",
	"bearer",
	"apikey",
	"api_key",
	"access_token",
	"private_key",
	"authorization",
	"cookie",
}

// Regex to identify key=value or flag=value patterns in CLI arguments or command strings.
var keyValueArgRegex = regexp.MustCompile(`(?i)^(--?[\w\.\-]+|[\w\.\-]+)=(.+)$`)

// Regex to identify HTTP header syntax (e.g. "X-Goog-Api-Key: AQ.123...", "Authorization: Bearer xyz...").
var headerKeyValueRegex = regexp.MustCompile(`(?i)^([\w\.\-]+):\s*(.+)$`)

// MaskValue applies partial masking to a sensitive value string using rune-safe slicing.
// If rune length > 8: preserves first 3 and last 3 runes.
// If rune length <= 8: returns "******".
func MaskValue(val string) string {
	val = strings.TrimSpace(val)
	runes := []rune(val)
	if len(runes) <= 8 {
		return "******"
	}
	return string(runes[:3]) + "..." + string(runes[len(runes)-3:])
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, term := range sensitiveKeyTerms {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func calculateShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	var runeCount float64
	for _, r := range s {
		freq[r]++
		runeCount++
	}
	var entropy float64
	for _, count := range freq {
		p := count / runeCount
		entropy -= p * math.Log2(p)
	}
	return entropy
}

var recognizedPathExtensions = []string{
	".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".json", ".exe",
	".sh", ".bat", ".cmd", ".ps1", ".rb", ".go", ".bin", ".conf", ".yaml",
	".yml", ".toml", ".node", ".dll", ".so", ".dylib",
}

var recognizedPathPrefixes = []string{
	"/usr/", "/etc/", "/home/", "/opt/", "/var/", "/root/", "/bin/", "/lib/",
	"~/", "./", "../", "c:\\", "d:\\", "e:\\", "c:/", "d:/", "e:/",
}

func isLikelyFilesystemPath(s string) bool {
	if !strings.ContainsAny(s, `/\`) {
		return false
	}

	lower := strings.ToLower(s)

	for _, prefix := range recognizedPathPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	if len(lower) >= 3 && lower[1] == ':' && (lower[2] == '\\' || lower[2] == '/') {
		return true
	}

	for _, ext := range recognizedPathExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}

	if strings.HasPrefix(lower, "@") && strings.Count(lower, "/") == 1 && !strings.Contains(lower, "\\") {
		return true
	}

	if strings.HasPrefix(lower, "application/") || strings.HasPrefix(lower, "text/") ||
		strings.HasPrefix(lower, "multipart/") || strings.HasPrefix(lower, "image/") {
		return true
	}

	return false
}

var knownSecretPrefixes = []string{
	"sk-",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"github_pat_",
	"glpat-",
	"xox",
	"eyj",
	"akia",
	"aiza",
	"hf_",
	"npm_",
	"pypi-",
	"gsk_",
}

func isHighEntropyToken(s string) bool {
	if len(s) < 16 || strings.ContainsAny(s, " \t\r\n") {
		return false
	}

	lower := strings.ToLower(s)
	for _, prefix := range knownSecretPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}

	if isLikelyFilesystemPath(s) {
		return false
	}

	return calculateShannonEntropy(s) > 3.2
}

// maskURLCredentials masks embedded userinfo passwords in connection strings and URLs.
func maskURLCredentials(s string) (string, bool) {
	if !strings.Contains(s, "://") || !strings.Contains(s, "@") {
		return s, false
	}
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s, false
	}
	if pass, hasPass := u.User.Password(); hasPass && pass != "" {
		maskedUser := u.User.Username() + ":" + MaskValue(pass)
		atIdx := strings.Index(s, "@")
		schemeIdx := strings.Index(s, "://")
		if schemeIdx >= 0 && atIdx > schemeIdx+3 {
			return s[:schemeIdx+3] + maskedUser + s[atIdx:], true
		}
	}
	return s, false
}

// MaskString sanitizes a single command or argument token using multi-layer masking heuristics.
func MaskString(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	if maskedURL, ok := maskURLCredentials(s); ok {
		return maskedURL
	}

	if matches := keyValueArgRegex.FindStringSubmatch(s); len(matches) == 3 {
		key := matches[1]
		val := matches[2]
		if maskedURL, ok := maskURLCredentials(val); ok {
			return key + "=" + maskedURL
		}
		if isSensitiveKey(key) || isHighEntropyToken(val) {
			return key + "=" + MaskValue(val)
		}
		return s
	}

	if matches := headerKeyValueRegex.FindStringSubmatch(s); len(matches) == 3 {
		key := matches[1]
		val := matches[2]
		if isSensitiveKey(key) || isHighEntropyToken(val) {
			return key + ": " + MaskValue(val)
		}
		return s
	}

	if isHighEntropyToken(s) {
		return MaskValue(s)
	}

	return s
}

// MaskArgs applies credential masking to each argument in a slice of CLI arguments.
func MaskArgs(args []string) []string {
	if args == nil {
		return nil
	}
	masked := make([]string, len(args))
	for i, arg := range args {
		if i > 0 && isSensitiveKey(args[i-1]) && !strings.HasPrefix(arg, "-") {
			masked[i] = MaskValue(arg)
		} else {
			masked[i] = MaskString(arg)
		}
	}
	return masked
}

// SummarizeArgs produces a clean, sanitized single-line summary of command arguments.
func SummarizeArgs(args []string) string {
	masked := MaskArgs(args)
	if len(masked) == 0 {
		return ""
	}
	return strings.Join(masked, " ")
}
