// Package types contains common data structures and models used throughout MCPScan.
package types

import "time"

// MCPConfidence represents the confidence level of MCP protocol detection.
type MCPConfidence string

const (
	ConfidenceConfirmed             MCPConfidence = "confirmed"
	ConfidenceLikely                MCPConfidence = "likely"
	ConfidenceUnverifiableProtected MCPConfidence = "unverifiable_protected"
	ConfidenceNone                  MCPConfidence = "none"
)

// AuthStatus represents the authentication status of a discovered MCP server.
type AuthStatus string

const (
	AuthProtected   AuthStatus = "protected"
	AuthUnprotected AuthStatus = "unprotected"
	AuthUnknown     AuthStatus = "unknown"
)

// AuthConfidence represents confidence in the auth status determination.
type AuthConfidence string

const (
	AuthConfidenceHigh   AuthConfidence = "high"
	AuthConfidenceMedium AuthConfidence = "medium"
	AuthConfidenceLow    AuthConfidence = "low"
)

// RiskLevel represents the security risk level of a discovered server.
type RiskLevel string

const (
	RiskHigh   RiskLevel = "HIGH"
	RiskMedium RiskLevel = "MEDIUM"
	RiskLow    RiskLevel = "LOW"
)

// TransportType represents the communication transport mechanism of an MCP server.
type TransportType string

const (
	TransportHTTP  TransportType = "http"
	TransportStdio TransportType = "stdio"
)

// TransportSecurity represents the wire encryption status of a network MCP server.
type TransportSecurity string

const (
	TransportSecurityPlaintext    TransportSecurity = "plaintext HTTP"
	TransportSecurityHTTPS        TransportSecurity = "HTTPS"
	TransportSecurityNotEvaluated TransportSecurity = "not evaluated"
)

// ScanConfig holds runtime scan parameters configured via CLI flags.
type ScanConfig struct {
	Target        string        `json:"target"`
	LocalOnly     bool          `json:"local_only"`
	Ports         string        `json:"ports"`
	Timeout       time.Duration `json:"timeout"`
	Concurrency   int           `json:"concurrency"`
	RateLimit     int           `json:"rate_limit"`
	OutputPath    string        `json:"output_path"`
	AllowPublic   bool          `json:"allow_public"`
	Format        string        `json:"format"`
	IncludeStdio  bool          `json:"include_stdio"`
	FailOn        string        `json:"fail_on,omitempty"`
	PolicyPath    string        `json:"policy_path,omitempty"`
	LockfilePath  string        `json:"lockfile_path,omitempty"`
	WriteLockPath string        `json:"write_lock_path,omitempty"`
	InspectStdio  bool          `json:"inspect_stdio,omitempty"`
	StdioTimeout  time.Duration `json:"stdio_timeout,omitempty"`
	PushURL       string        `json:"push_url,omitempty"`
	PushKey       string        `json:"-"`
	ScanSkills    bool          `json:"scan_skills,omitempty"`
}

// ScanRecord represents a single scan invocation stored in SQLite.
type ScanRecord struct {
	ID                int64     `json:"id"`
	StartedAt         time.Time `json:"started_at"`
	EndedAt           time.Time `json:"ended_at"`
	TargetRange       string    `json:"target_range"`
	TotalHostsScanned int       `json:"total_hosts_scanned"`
	ToolVersion       string    `json:"tool_version"`
}

// ToolSummary captures normalized metadata for an MCP tool exposed by a server.
type ToolSummary struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	SchemaHash  string `json:"schema_hash,omitempty"`
}

// DangerousParameter represents a tool parameter whose shape accepts unconstrained system-level inputs.
type DangerousParameter struct {
	ToolName  string `json:"tool_name"`
	ParamName string `json:"param_name"`
	ParamType string `json:"param_type"`
}

// PoisoningFinding represents a suspicious prompt injection or tool poisoning pattern in a tool definition.
type PoisoningFinding struct {
	ToolName string    `json:"tool_name"`
	RuleID   string    `json:"rule_id"`
	Severity RiskLevel `json:"severity"`
	Evidence string    `json:"evidence"`
}

// CapabilityClass represents a high-level security capability inferred for an MCP tool or server.
type CapabilityClass string

const (
	CapabilitySensitiveSource CapabilityClass = "SENSITIVE_SOURCE"
	CapabilityExternalSink    CapabilityClass = "EXTERNAL_SINK"
	CapabilityCodeExec        CapabilityClass = "CODE_EXEC"
	CapabilityUntrustedInput  CapabilityClass = "UNTRUSTED_INPUT"
)

// ToxicFlowFinding represents a dangerous cross-server data flow (e.g. Lethal Trifecta or Source -> Sink exfiltration).
type ToxicFlowFinding struct {
	ID              string    `json:"id"`
	Severity        RiskLevel `json:"severity"`
	Category        string    `json:"category"` // lethal_trifecta | exfiltration_path | untrusted_code_exec
	SourceServer    string    `json:"source_server,omitempty"`
	SourceTool      string    `json:"source_tool,omitempty"`
	SinkServer      string    `json:"sink_server,omitempty"`
	SinkTool        string    `json:"sink_tool,omitempty"`
	UntrustedServer string    `json:"untrusted_server,omitempty"`
	UntrustedTool   string    `json:"untrusted_tool,omitempty"`
	Description     string    `json:"description"`
	Remediation     string    `json:"remediation"`
}

// ShadowingFinding represents cross-server tool name collisions or description-level tool hijacking.
type ShadowingFinding struct {
	Severity RiskLevel `json:"severity"`
	Kind     string    `json:"kind"` // duplicate_tool_name | cross_tool_override
	ServerA  string    `json:"server_a"`
	ToolA    string    `json:"tool_a"`
	ServerB  string    `json:"server_b"`
	ToolB    string    `json:"tool_b"`
	Evidence string    `json:"evidence"`
}

// LockfileDrift represents a mismatch between the current scan and a committed mcpscan.lock baseline.
type LockfileDrift struct {
	ServerKey string        `json:"server_key"`
	Transport TransportType `json:"transport"`
	Kind      string        `json:"kind"` // added | removed | hash_mismatch | command_drift | auth_regression
	Severity  RiskLevel     `json:"severity"`
	Expected  string        `json:"expected,omitempty"`
	Actual    string        `json:"actual,omitempty"`
	Details   string        `json:"details"`
}

// PolicyViolation represents a declarative security policy rule failure.
type PolicyViolation struct {
	RuleID   string    `json:"rule_id"`
	Severity RiskLevel `json:"severity"`
	Target   string    `json:"target"`
	Message  string    `json:"message"`
}

// SkillFinding represents a security issue detected in an AI agent instruction, rule, or skill file.
type SkillFinding struct {
	FilePath string    `json:"file_path"`
	Source   string    `json:"source"`
	RuleID   string    `json:"rule_id"`
	Severity RiskLevel `json:"severity"`
	Evidence string    `json:"evidence"`
	FileHash string    `json:"file_hash,omitempty"`
}

// SecurityFindings aggregates cross-server, lockfile, and policy-as-code findings for reporting and CI gating.
type SecurityFindings struct {
	ToxicFlows       []ToxicFlowFinding `json:"toxic_flows,omitempty"`
	Shadowing        []ShadowingFinding `json:"tool_shadowing,omitempty"`
	LockDrifts       []LockfileDrift    `json:"lockfile_drifts,omitempty"`
	PolicyViolations []PolicyViolation  `json:"policy_violations,omitempty"`
	SkillFindings    []SkillFinding     `json:"skill_findings,omitempty"`
}

// IntegrityStatus represents the cross-scan integrity status of a server's tool definitions or config.
type IntegrityStatus string

const (
	IntegrityNew          IntegrityStatus = "new"
	IntegrityUnchanged    IntegrityStatus = "unchanged"
	IntegrityModified     IntegrityStatus = "modified"
	IntegrityReplaced     IntegrityStatus = "replaced"
	IntegrityNotEvaluated IntegrityStatus = "not evaluated"
)

// DiscoveredServer represents an identified HTTP service on an IP and port.
type DiscoveredServer struct {
	ID                 int64                `json:"id"`
	ScanID             int64                `json:"scan_id"`
	IP                 string               `json:"ip"`
	Port               int                  `json:"port"`
	EndpointPath       string               `json:"endpoint_path,omitempty"`
	ServerName         string               `json:"server_name,omitempty"`
	Transport          TransportType        `json:"transport"`
	TransportSecurity  TransportSecurity    `json:"transport_security"`
	MCPConfidence      MCPConfidence        `json:"mcp_confidence"`
	ProtocolVersion    string               `json:"protocol_version"`
	AuthStatus         AuthStatus           `json:"auth_status"`
	AuthConfidence     AuthConfidence       `json:"auth_confidence"`
	RiskLevel          RiskLevel            `json:"risk_level"`
	Tools              []ToolSummary        `json:"tools,omitempty"`
	DangerousParams    []DangerousParameter `json:"dangerous_params,omitempty"`
	PoisoningFindings  []PoisoningFinding   `json:"poisoning_findings,omitempty"`
	ToolDefinitionHash string               `json:"tool_definition_hash,omitempty"`
	IntegrityStatus    IntegrityStatus      `json:"integrity_status,omitempty"`
	PreviousObservedAt *time.Time           `json:"previous_observed_at,omitempty"`
	DetectedAt         time.Time            `json:"detected_at"`
}

// StdioDiscoveredServer represents an MCP server configured over stdio transport in a local AI tool config file.
type StdioDiscoveredServer struct {
	ID                 int64                `json:"id"`
	ScanID             int64                `json:"scan_id"`
	SourceTool         string               `json:"source_tool"`
	ConfigFile         string               `json:"config_file"`
	ServerName         string               `json:"server_name"`
	Command            string               `json:"command"`
	ArgsSummary        string               `json:"args_summary"`
	RawArgs            []string             `json:"-"`
	HasEnvBlock        bool                 `json:"has_env_block"`
	MCPConfidence      MCPConfidence        `json:"mcp_confidence"`
	ProcessMatchFound  bool                 `json:"process_match_found"`
	MatchedPID         int                  `json:"matched_pid,omitempty"`
	Tools              []ToolSummary        `json:"tools,omitempty"`
	DangerousParams    []DangerousParameter `json:"dangerous_params,omitempty"`
	PoisoningFindings  []PoisoningFinding   `json:"poisoning_findings,omitempty"`
	ToolDefinitionHash string               `json:"tool_definition_hash,omitempty"`
	ConfigHash         string               `json:"config_hash,omitempty"`
	IntegrityStatus    IntegrityStatus      `json:"integrity_status,omitempty"`
	PreviousObservedAt *time.Time           `json:"previous_observed_at,omitempty"`
	DetectedAt         time.Time            `json:"detected_at"`
}

// OpenPort represents a host IP and port that responded to TCP connect scan.
type OpenPort struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

// SummaryCounts holds calculated counts across MCP confidence categories, security risk tiers, and stdio findings.
type SummaryCounts struct {
	Confirmed           int
	Likely              int
	Unverifiable        int
	None                int
	Evaluated           int
	Unprotected         int
	Protected           int
	ProtectedLowRisk    int
	ProtectedMediumRisk int
	Unknown             int
	HighRisk            int
	MediumRisk          int
	LowRisk             int
	PoisoningTotal      int
	StdioConfirmed      int
	StdioLikely         int
	StdioTotal          int
}

// CalculateSummaryCounts evaluates slices of HTTP and Stdio server records and returns unified counts.
func CalculateSummaryCounts(httpServers []DiscoveredServer, stdioServers []StdioDiscoveredServer) SummaryCounts {
	var c SummaryCounts

	for _, s := range httpServers {
		c.PoisoningTotal += len(s.PoisoningFindings)

		switch s.MCPConfidence {
		case ConfidenceConfirmed:
			c.Confirmed++
		case ConfidenceLikely:
			c.Likely++
		case ConfidenceUnverifiableProtected:
			c.Unverifiable++
		default:
			c.None++
		}

		if s.MCPConfidence == ConfidenceNone {
			continue
		}
		c.Evaluated++

		switch s.AuthStatus {
		case AuthUnprotected:
			c.Unprotected++
		case AuthProtected:
			c.Protected++
			if s.RiskLevel == RiskLow {
				c.ProtectedLowRisk++
			} else if s.RiskLevel == RiskMedium {
				c.ProtectedMediumRisk++
			}
		default:
			c.Unknown++
		}

		switch s.RiskLevel {
		case RiskHigh:
			c.HighRisk++
		case RiskMedium:
			c.MediumRisk++
		case RiskLow:
			c.LowRisk++
		}
	}

	for _, s := range stdioServers {
		c.StdioTotal++
		c.PoisoningTotal += len(s.PoisoningFindings)
		switch s.MCPConfidence {
		case ConfidenceConfirmed:
			c.StdioConfirmed++
		case ConfidenceLikely:
			c.StdioLikely++
		}
	}

	return c
}
