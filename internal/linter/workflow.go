package linter

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

type WorkflowReport struct {
	File              string    `json:"file"`
	TriggerEvents     []string  `json:"trigger_events"`
	UsesStaticAWSKeys bool      `json:"uses_static_aws_keys"`
	UsesDirectOIDCRole bool     `json:"uses_direct_oidc_role"`
	UsesSessionGate   bool      `json:"uses_sessiongate"`
	HasAIAgentStep    bool      `json:"has_ai_agent_step"`
	RiskGrade         RiskGrade `json:"risk_grade"`
	Findings          []Finding `json:"findings"`
}

// ScanWorkflowsDir inspects GitHub Actions workflow files (.yml / .yaml) for static
// AWS credentials, broad OIDC roles, untrusted pull_request_target triggers, and
// AI agent jobs operating without scoped session guardrails.
func ScanWorkflowsDir(workflowsDir string) ([]WorkflowReport, error) {
	entries, err := os.ReadDir(workflowsDir)
	if err != nil {
		return nil, fmt.Errorf("linter: failed reading workflows dir %s: %w", workflowsDir, err)
	}

	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		lower := strings.ToLower(e.Name())
		if strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	wfRoot, err := os.OpenRoot(workflowsDir)
	if err != nil {
		return nil, fmt.Errorf("linter: failed opening workflows root %s: %w", workflowsDir, err)
	}
	defer wfRoot.Close()

	reports := make([]WorkflowReport, 0, len(files))
	for _, fname := range files {
		raw, err := readRootFile(wfRoot, fname)
		if err != nil {
			return nil, fmt.Errorf("linter: failed reading workflow %s: %w", fname, err)
		}
		reports = append(reports, AnalyzeWorkflowBytes(fname, raw))
	}
	return reports, nil
}

// AnalyzeWorkflowBytes performs static risk analysis on a single GitHub Actions workflow YAML.
func AnalyzeWorkflowBytes(fileName string, raw []byte) WorkflowReport {
	wr := WorkflowReport{
		File:      fileName,
		RiskGrade: GradeLow,
		Findings:  make([]Finding, 0),
	}

	text := string(raw)
	lower := strings.ToLower(text)

	// Detect triggers
	hasPRTarget := strings.Contains(lower, "pull_request_target")
	hasPush := strings.Contains(lower, "\n  push:") || strings.Contains(lower, "on: push") || strings.Contains(lower, "on:\n  push")
	hasPR := strings.Contains(lower, "pull_request:") || strings.Contains(lower, "pull_request\n")
	hasDispatch := strings.Contains(lower, "workflow_dispatch")
	if hasPRTarget {
		wr.TriggerEvents = append(wr.TriggerEvents, "pull_request_target")
	}
	if hasPR {
		wr.TriggerEvents = append(wr.TriggerEvents, "pull_request")
	}
	if hasPush {
		wr.TriggerEvents = append(wr.TriggerEvents, "push")
	}
	if hasDispatch {
		wr.TriggerEvents = append(wr.TriggerEvents, "workflow_dispatch")
	}

	// Detect permissions
	hasWriteAll := strings.Contains(lower, "permissions: write-all") || strings.Contains(lower, "permissions:\n  write-all")
	hasIDTokenWrite := strings.Contains(lower, "id-token: write")
	hasContentsWrite := strings.Contains(lower, "contents: write")

	// Detect AWS credential mechanisms
	usesConfigureAWS := strings.Contains(lower, "aws-actions/configure-aws-credentials")
	hasStaticAccessKey := strings.Contains(lower, "aws-access-key-id") ||
		strings.Contains(lower, "aws_access_key_id:") ||
		(strings.Contains(lower, "secrets.aws_access_key_id") && !strings.Contains(lower, "sessiongate"))
	hasStaticSecretKey := strings.Contains(lower, "aws-secret-access-key") ||
		strings.Contains(lower, "secrets.aws_secret_access_key")
	hasRoleToAssume := strings.Contains(lower, "role-to-assume")
	hasCustomAudience := strings.Contains(lower, "audience=") || strings.Contains(lower, "audience:")

	// Detect SessionGate usage (exchanging OIDC JWT at /token or using sessiongate)
	wr.UsesSessionGate = strings.Contains(lower, "/token") && strings.Contains(lower, "actions_id_token_request_url") ||
		strings.Contains(lower, "sessiongate")

	// Detect AI agent runners / LLM tool invocations in CI
	agentIndicators := []string{
		"anthropics/", "claude", "openai", "codex", "copilot", "cursor", "aider", "langchain", "swe-agent",
	}
	for _, ind := range agentIndicators {
		if strings.Contains(lower, ind) {
			wr.HasAIAgentStep = true
			break
		}
	}

	if hasStaticAccessKey || hasStaticSecretKey {
		wr.UsesStaticAWSKeys = true
		wr.Findings = append(wr.Findings, Finding{
			Target:   fileName,
			Severity: SeverityCritical,
			Code:     "WF_STATIC_AWS_KEYS",
			Message:  "Workflow references standing AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY secrets instead of ephemeral OIDC + SessionGate.",
		})
	}

	if usesConfigureAWS && hasRoleToAssume && !wr.UsesSessionGate {
		wr.UsesDirectOIDCRole = true
		wr.Findings = append(wr.Findings, Finding{
			Target:   fileName,
			Severity: SeverityHigh,
			Code:     "WF_BROAD_STATIC_OIDC_ROLE",
			Message:  "Workflow assumes an AWS IAM role directly via configure-aws-credentials without SessionGate per-task scoping or per-session /kill.",
		})
		if !hasCustomAudience {
			wr.Findings = append(wr.Findings, Finding{
				Target:   fileName,
				Severity: SeverityWarning,
				Code:     "WF_DEFAULT_OIDC_AUDIENCE",
				Message:  "OIDC role assumption lacks an explicit custom audience; set a service-specific aud claim.",
			})
		}
	}

	if hasWriteAll {
		wr.Findings = append(wr.Findings, Finding{
			Target:   fileName,
			Severity: SeverityCritical,
			Code:     "WF_PERMISSIONS_WRITE_ALL",
			Message:  "Workflow grants 'permissions: write-all', exposing repository write + OIDC minting together.",
		})
	} else if hasIDTokenWrite && hasContentsWrite {
		wr.Findings = append(wr.Findings, Finding{
			Target:   fileName,
			Severity: SeverityHigh,
			Code:     "WF_OVERBROAD_PERMISSIONS",
			Message:  "Workflow combines 'id-token: write' with 'contents: write'; downgrade contents to 'read' unless writing commits.",
		})
	}

	if hasPRTarget && (hasIDTokenWrite || usesConfigureAWS || wr.UsesStaticAWSKeys) {
		wr.Findings = append(wr.Findings, Finding{
			Target:   fileName,
			Severity: SeverityCritical,
			Code:     "WF_UNTRUSTED_PR_TARGET_CLOUD_ACCESS",
			Message:  "pull_request_target combined with OIDC/AWS credentials allows untrusted fork PRs to trigger privileged cloud actions.",
		})
	}

	if wr.HasAIAgentStep && (wr.UsesStaticAWSKeys || wr.UsesDirectOIDCRole) {
		sev := SeverityHigh
		if wr.UsesStaticAWSKeys || hasPRTarget {
			sev = SeverityCritical
		}
		wr.Findings = append(wr.Findings, Finding{
			Target:   fileName,
			Severity: sev,
			Code:     "WF_UNBOUNDED_AI_AGENT_AWS_ACCESS",
			Message:  "AI agent step executes with unscoped AWS credentials; route through SessionGate /token for parameter regex bounds and 2–5s /kill.",
		})
	}

	wr.RiskGrade = computeWorkflowGrade(wr.Findings)
	return wr
}

func computeWorkflowGrade(findings []Finding) RiskGrade {
	hasHigh := false
	hasWarn := false
	for _, f := range findings {
		if f.Severity == SeverityCritical {
			return GradeCritical
		}
		if f.Severity == SeverityHigh {
			hasHigh = true
		} else if f.Severity == SeverityWarning {
			hasWarn = true
		}
	}
	if hasHigh {
		return GradeHigh
	}
	if hasWarn {
		return GradeMedium
	}
	return GradeLow
}
