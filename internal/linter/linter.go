package linter

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Lunmii/sessiongate-lint/internal/policy"
)

func readRootFile(root *os.Root, relPath string) ([]byte, error) {
	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityWarning  Severity = "WARNING"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

type RiskGrade string

const (
	GradeLow      RiskGrade = "LOW"
	GradeMedium   RiskGrade = "MEDIUM"
	GradeHigh     RiskGrade = "HIGH"
	GradeCritical RiskGrade = "CRITICAL"
)

type Finding struct {
	Target   string   `json:"target"`
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Message  string   `json:"message"`
}

type TemplateReport struct {
	Name                            string    `json:"name"`
	File                            string    `json:"file"`
	MaxTTLSeconds                   int       `json:"max_ttl_seconds"`
	WorstCasePolicyBytes            int       `json:"worst_case_policy_bytes"`
	PolicyByteLimit                 int       `json:"policy_byte_limit"`
	WorstCaseCallsInDetectionWindow int       `json:"worst_case_calls_in_detection_window"`
	WorstCaseCallsInMaxTTL          int       `json:"worst_case_calls_in_max_ttl"`
	WorstCaseExposureWindowUSD      float64   `json:"worst_case_exposure_window_usd"`
	WorstCaseExposureTTLUSD         float64   `json:"worst_case_exposure_ttl_usd"`
	ResourceScope                   string    `json:"resource_scope"`
	ActionRiskClass                 string    `json:"action_risk_class"`
	RiskGrade                       RiskGrade `json:"risk_grade"`
	Findings                        []Finding `json:"findings"`
}

type LintReport struct {
	PoliciesDir            string           `json:"policies_dir,omitempty"`
	WorkflowsDir           string           `json:"workflows_dir,omitempty"`
	DetectionWindowSeconds int              `json:"detection_window_seconds"`
	Templates              []TemplateReport `json:"templates"`
	AuthZFindings          []Finding        `json:"authz_findings"`
	Workflows              []WorkflowReport `json:"workflows,omitempty"`
	Passed                 bool             `json:"passed"`
}

// CriticalCount returns the total number of CRITICAL findings across templates and authz mappings.
func (r *LintReport) CriticalCount() int {
	n := 0
	for _, tr := range r.Templates {
		for _, f := range tr.Findings {
			if f.Severity == SeverityCritical {
				n++
			}
		}
	}
	for _, f := range r.AuthZFindings {
		if f.Severity == SeverityCritical {
			n++
		}
	}
	return n
}

type Options struct {
	DetectionWindowSeconds int     // Default: 30 (detection + /kill + 5s IAM propagation)
	FailOnHigh             bool    // If true, HIGH findings also fail the check
	MaxExposureUSD         float64 // Optional ceiling on worst-case 30s window exposure (0 = disabled)
	WorkflowsDir           string  // Optional path to .github/workflows for zero-config CI scan
}

type serviceProfile struct {
	throttleRPS       int
	defaultUSDPerCall float64
}

// Conservative per-service AWS API throttle ceilings (requests/sec) and baseline unit costs.
var serviceThrottles = map[string]serviceProfile{
	"s3":             {throttleRPS: 5500, defaultUSDPerCall: 0.0000004}, // $0.0004 per 1,000 GETs
	"ec2":            {throttleRPS: 100, defaultUSDPerCall: 0.0},
	"iam":            {throttleRPS: 50, defaultUSDPerCall: 0.0},
	"sts":            {throttleRPS: 100, defaultUSDPerCall: 0.0},
	"rds":            {throttleRPS: 40, defaultUSDPerCall: 0.0},
	"bedrock":        {throttleRPS: 50, defaultUSDPerCall: 0.01},
	"lambda":         {throttleRPS: 1000, defaultUSDPerCall: 0.0002},
	"kms":            {throttleRPS: 1200, defaultUSDPerCall: 0.000003},
	"secretsmanager": {throttleRPS: 500, defaultUSDPerCall: 0.000005},
	"*":              {throttleRPS: 5500, defaultUSDPerCall: 0.50},
}

// Explicit conservative unit-cost overrides ($/call) for cost-bearing or mutable AWS actions.
var actionCostOverridesUSD = map[string]float64{
	"ec2:RunInstances":         0.50,
	"bedrock:InvokeModel":      0.06,
	"bedrock:InvokeModelWithResponseStream": 0.06,
	"rds:CreateDBInstance":     0.40,
	"rds:CreateDBCluster":      0.80,
	"sagemaker:CreateEndpoint": 1.20,
	"s3:PutObject":             0.000005,
	"s3:CopyObject":            0.000005,
	"s3:*":                     0.000005,
	"*:*":                      0.50,
}

var placeholderRe = regexp.MustCompile(`\$\{([a-zA-Z0-9_]+)\}`)

// LintDir evaluates all templates and authz mappings in policiesDir and returns a LintReport.
func LintDir(policiesDir string, opts Options) (*LintReport, error) {
	if opts.DetectionWindowSeconds <= 0 {
		opts.DetectionWindowSeconds = 30
	}

	report := &LintReport{
		PoliciesDir:            policiesDir,
		WorkflowsDir:           opts.WorkflowsDir,
		DetectionWindowSeconds: opts.DetectionWindowSeconds,
		Templates:              make([]TemplateReport, 0),
		AuthZFindings:          make([]Finding, 0),
		Workflows:              make([]WorkflowReport, 0),
		Passed:                 true,
	}

	if policiesDir != "" {
		templatesDir := filepath.Join(policiesDir, "templates")
		entries, err := os.ReadDir(templatesDir)
		if err != nil {
			return nil, fmt.Errorf("linter: failed reading templates dir %s: %w", templatesDir, err)
		}

		seenTemplates := make(map[string]bool)
		var fileNames []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				fileNames = append(fileNames, e.Name())
			}
		}
		sort.Strings(fileNames)

		policyRoot, err := os.OpenRoot(policiesDir)
		if err != nil {
			return nil, fmt.Errorf("linter: failed opening policies root %s: %w", policiesDir, err)
		}
		defer policyRoot.Close()

		for _, fname := range fileNames {
			fullPath := filepath.Join(templatesDir, fname)
			raw, err := readRootFile(policyRoot, filepath.Join("templates", fname))
			if err != nil {
				return nil, fmt.Errorf("linter: failed reading %s: %w", fullPath, err)
			}
			tr := lintTemplateBytes(fname, raw, opts.DetectionWindowSeconds, opts.MaxExposureUSD)
			if tr.Name != "" {
				seenTemplates[tr.Name] = true
			}
			report.Templates = append(report.Templates, tr)
		}

		// Lint authz.json if present
		if rawAuthz, err := readRootFile(policyRoot, "authz.json"); err == nil {
			report.AuthZFindings = lintAuthZBytes(rawAuthz, seenTemplates)
		} else {
			report.AuthZFindings = append(report.AuthZFindings, Finding{
				Target:   "authz.json",
				Severity: SeverityCritical,
				Code:     "AUTHZ_MISSING",
				Message:  fmt.Sprintf("Failed to read authz.json: %v", err),
			})
		}
	}

	if opts.WorkflowsDir != "" {
		wfReports, err := ScanWorkflowsDir(opts.WorkflowsDir)
		if err != nil {
			return nil, err
		}
		report.Workflows = wfReports
	}

	// Determine pass/fail
	for _, tr := range report.Templates {
		for _, f := range tr.Findings {
			if f.Severity == SeverityCritical || (opts.FailOnHigh && f.Severity == SeverityHigh) {
				report.Passed = false
			}
		}
	}
	for _, f := range report.AuthZFindings {
		if f.Severity == SeverityCritical || (opts.FailOnHigh && f.Severity == SeverityHigh) {
			report.Passed = false
		}
	}
	for _, wf := range report.Workflows {
		for _, f := range wf.Findings {
			if f.Severity == SeverityCritical || (opts.FailOnHigh && f.Severity == SeverityHigh) {
				report.Passed = false
			}
		}
	}

	return report, nil
}

func lintTemplateBytes(fileName string, raw []byte, detectionWindowSec int, maxExposureUSD float64) TemplateReport {
	tr := TemplateReport{
		File:            fileName,
		PolicyByteLimit: 2048,
		RiskGrade:       GradeLow,
		ActionRiskClass: "ReadOnly",
		ResourceScope:   "ScopedParameterARN",
		Findings:        make([]Finding, 0),
	}

	var tmpl policy.Template
	if err := json.Unmarshal(raw, &tmpl); err != nil {
		tr.RiskGrade = GradeCritical
		tr.Findings = append(tr.Findings, Finding{
			Target:   fileName,
			Severity: SeverityCritical,
			Code:     "INVALID_JSON",
			Message:  fmt.Sprintf("Template JSON parse error: %v", err),
		})
		return tr
	}

	tr.Name = tmpl.Name
	tr.MaxTTLSeconds = tmpl.MaxTTLSeconds
	if tr.Name == "" {
		tr.Findings = append(tr.Findings, Finding{
			Target:   fileName,
			Severity: SeverityCritical,
			Code:     "MISSING_NAME",
			Message:  "Template must define a non-empty 'name'",
		})
		tr.RiskGrade = GradeCritical
	}

	if tmpl.MaxTTLSeconds <= 0 || tmpl.MaxTTLSeconds > 3600 {
		sev := SeverityWarning
		if tmpl.MaxTTLSeconds > 3600 {
			sev = SeverityCritical
		}
		tr.Findings = append(tr.Findings, Finding{
			Target:   tr.Name,
			Severity: sev,
			Code:     "TTL_OUT_OF_BOUNDS",
			Message:  fmt.Sprintf("max_ttl_seconds (%d) should be between 1 and 3600", tmpl.MaxTTLSeconds),
		})
	}
	effectiveTTL := tmpl.MaxTTLSeconds
	if effectiveTTL <= 0 {
		effectiveTTL = 900
	}

	// Validate regex anchoring & find referenced placeholders
	rawPolicyBytes, _ := json.Marshal(tmpl.Policy)
	rawPolicyStr := string(rawPolicyBytes)

	referencedParams := make(map[string]bool)
	for _, match := range placeholderRe.FindAllStringSubmatch(rawPolicyStr, -1) {
		if len(match) > 1 {
			referencedParams[match[1]] = true
		}
	}

	for paramName := range referencedParams {
		if _, defined := tmpl.Parameters[paramName]; !defined {
			tr.Findings = append(tr.Findings, Finding{
				Target:   tr.Name,
				Severity: SeverityCritical,
				Code:     "UNDEFINED_PLACEHOLDER",
				Message:  fmt.Sprintf("Policy references ${%s} which is not declared in parameters", paramName),
			})
		}
	}

	// Worst-case length synthesis
	worstCasePolicy := rawPolicyStr
	for paramName, def := range tmpl.Parameters {
		if !referencedParams[paramName] {
			tr.Findings = append(tr.Findings, Finding{
				Target:   tr.Name,
				Severity: SeverityWarning,
				Code:     "UNUSED_PARAMETER",
				Message:  fmt.Sprintf("Parameter %q is declared but never referenced in policy", paramName),
			})
		}

		if def.Pattern == "" {
			tr.Findings = append(tr.Findings, Finding{
				Target:   tr.Name,
				Severity: SeverityHigh,
				Code:     "MISSING_REGEX_PATTERN",
				Message:  fmt.Sprintf("Parameter %q lacks an explicit anchored regex pattern", paramName),
			})
		} else {
			if !strings.HasPrefix(def.Pattern, "^") || !strings.HasSuffix(def.Pattern, "$") {
				tr.Findings = append(tr.Findings, Finding{
					Target:   tr.Name,
					Severity: SeverityCritical,
					Code:     "UNANCHORED_REGEX",
					Message:  fmt.Sprintf("Parameter %q pattern %q must start with ^ and end with $", paramName, def.Pattern),
				})
			} else if _, err := regexp.Compile(def.Pattern); err != nil {
				tr.Findings = append(tr.Findings, Finding{
					Target:   tr.Name,
					Severity: SeverityCritical,
					Code:     "INVALID_REGEX",
					Message:  fmt.Sprintf("Parameter %q pattern failed compilation: %v", paramName, err),
				})
			}
			if strings.Contains(def.Pattern, ".*") || strings.Contains(def.Pattern, `\*`) {
				tr.Findings = append(tr.Findings, Finding{
					Target:   tr.Name,
					Severity: SeverityHigh,
					Code:     "PERMISSIVE_REGEX_WILDCARD",
					Message:  fmt.Sprintf("Parameter %q pattern %q allows arbitrary/wildcard characters", paramName, def.Pattern),
				})
			}
		}

		maxLen := def.MaxLength
		if maxLen <= 0 {
			maxLen = 256
		}
		worstCaseVal := strings.Repeat("a", maxLen)
		worstCasePolicy = strings.ReplaceAll(worstCasePolicy, fmt.Sprintf("${%s}", paramName), worstCaseVal)
	}

	tr.WorstCasePolicyBytes = len(worstCasePolicy)
	if tr.WorstCasePolicyBytes > tr.PolicyByteLimit {
		tr.Findings = append(tr.Findings, Finding{
			Target:   tr.Name,
			Severity: SeverityCritical,
			Code:     "EXCEEDS_STS_POLICY_CAP",
			Message:  fmt.Sprintf("Worst-case rendered policy is %d bytes, exceeding AWS STS 2,048-byte session policy limit", tr.WorstCasePolicyBytes),
		})
	}

	// Statement & blast-radius analysis
	maxRPS := 0
	maxActionUSD := 0.0
	highestActionClass := "ReadOnly"
	widestScope := "ScopedParameterARN"

	for _, stmt := range tmpl.Policy.Statement {
		if !strings.EqualFold(stmt.Effect, "Allow") {
			continue
		}

		actions := flattenStrings(stmt.Action)
		resources := flattenStrings(stmt.Resource)

		for _, act := range actions {
			svc, op := splitAction(act)
			if prof, ok := serviceThrottles[svc]; ok && prof.throttleRPS > maxRPS {
				maxRPS = prof.throttleRPS
			} else if maxRPS < 100 {
				maxRPS = 100
			}

			unitUSD := estimateActionUSD(svc, op)
			if unitUSD > maxActionUSD {
				maxActionUSD = unitUSD
			}

			class := classifyAction(svc, op)
			highestActionClass = maxActionClass(highestActionClass, class)

			if act == "*" || op == "*" {
				tr.Findings = append(tr.Findings, Finding{
					Target:   tr.Name,
					Severity: SeverityCritical,
					Code:     "WILDCARD_ACTION",
					Message:  fmt.Sprintf("Wildcard IAM action %q is forbidden in scoped agent templates", act),
				})
			} else if isCredentialMintingAction(svc, op) {
				tr.Findings = append(tr.Findings, Finding{
					Target:   tr.Name,
					Severity: SeverityCritical,
					Code:     "CREDENTIAL_MINTING_ACTION",
					Message:  fmt.Sprintf("Action %q mints or retrieves out-of-band credentials that bypass SessionGate's kill switch", act),
				})
			} else if class == "PrivEsc" || class == "Destructive" {
				tr.Findings = append(tr.Findings, Finding{
					Target:   tr.Name,
					Severity: SeverityCritical,
					Code:     "HIGH_RISK_ACTION",
					Message:  fmt.Sprintf("Action %q (%s) violates Tier 1 read-only blast-radius bounds", act, class),
				})
			} else if class == "CostBearing" || class == "Mutate" {
				tr.Findings = append(tr.Findings, Finding{
					Target:   tr.Name,
					Severity: SeverityHigh,
					Code:     "MUTABLE_OR_COST_ACTION",
					Message:  fmt.Sprintf("Action %q (%s) can mutate state or incur unbounded spend", act, class),
				})
			}
		}

		for _, res := range resources {
			if res == "*" {
				widestScope = "UnboundedWildcard"
				tr.Findings = append(tr.Findings, Finding{
					Target:   tr.Name,
					Severity: SeverityCritical,
					Code:     "WILDCARD_RESOURCE",
					Message:  "Resource '*' grants unbounded scope across all resources in the Ceiling Role",
				})
			} else if strings.Contains(res, "*") && !strings.Contains(res, "${") && widestScope != "UnboundedWildcard" {
				// e.g. arn:aws:s3:::bucket/* without parameter anchoring
				if strings.HasSuffix(res, "/*") || strings.HasSuffix(res, ":*") {
					widestScope = "PrefixWildcard"
					tr.Findings = append(tr.Findings, Finding{
						Target:   tr.Name,
						Severity: SeverityHigh,
						Code:     "UNPARAMETERIZED_RESOURCE_WILDCARD",
						Message:  fmt.Sprintf("Resource %q uses a trailing wildcard without parameter scoping", res),
					})
				}
			}
		}
	}

	if maxRPS == 0 {
		maxRPS = 100
	}
	tr.WorstCaseCallsInDetectionWindow = maxRPS * detectionWindowSec
	tr.WorstCaseCallsInMaxTTL = maxRPS * effectiveTTL
	tr.WorstCaseExposureWindowUSD = roundUSD(float64(tr.WorstCaseCallsInDetectionWindow) * maxActionUSD)
	tr.WorstCaseExposureTTLUSD = roundUSD(float64(tr.WorstCaseCallsInMaxTTL) * maxActionUSD)

	if maxExposureUSD > 0 && tr.WorstCaseExposureWindowUSD > maxExposureUSD {
		tr.Findings = append(tr.Findings, Finding{
			Target:   tr.Name,
			Severity: SeverityCritical,
			Code:     "EXCEEDS_MAX_EXPOSURE_USD",
			Message:  fmt.Sprintf("Worst-case %ds exposure ($%.2f) exceeds budget ceiling ($%.2f)", detectionWindowSec, tr.WorstCaseExposureWindowUSD, maxExposureUSD),
		})
	}

	tr.ActionRiskClass = highestActionClass
	tr.ResourceScope = widestScope
	tr.RiskGrade = computeGrade(tr.Findings, highestActionClass, widestScope)

	return tr
}

func estimateActionUSD(svc, op string) float64 {
	key := svc + ":" + op
	if v, ok := actionCostOverridesUSD[key]; ok {
		return v
	}
	if svc == "*" || op == "*" {
		if v, ok := actionCostOverridesUSD[svc+":*"]; ok {
			return v
		}
		return 0.50
	}
	if prof, ok := serviceThrottles[svc]; ok {
		return prof.defaultUSDPerCall
	}
	return 0.0
}

func roundUSD(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

func lintAuthZBytes(raw []byte, knownTemplates map[string]bool) []Finding {
	findings := make([]Finding, 0)
	var cfg policy.AuthZConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		findings = append(findings, Finding{
			Target:   "authz.json",
			Severity: SeverityCritical,
			Code:     "INVALID_AUTHZ_JSON",
			Message:  fmt.Sprintf("authz.json parse error: %v", err),
		})
		return findings
	}

	for i, m := range cfg.Mappings {
		loc := fmt.Sprintf("authz_mappings[%d]", i)
		if m.Sub == "" || m.Sub == "*" {
			findings = append(findings, Finding{
				Target:   loc,
				Severity: SeverityCritical,
				Code:     "WILDCARD_SUB_MAPPING",
				Message:  "authz mapping uses wildcard or empty 'sub'; any GitHub OIDC caller could match",
			})
		}
		if m.JobWorkflowRef == "" || m.JobWorkflowRef == "*" {
			findings = append(findings, Finding{
				Target:   loc,
				Severity: SeverityHigh,
				Code:     "WILDCARD_WORKFLOW_REF",
				Message:  "authz mapping does not pin 'job_workflow_ref'",
			})
		}
		for _, tmplName := range m.AllowedManifests {
			if tmplName == "*" {
				findings = append(findings, Finding{
					Target:   loc,
					Severity: SeverityCritical,
					Code:     "WILDCARD_ALLOWED_MANIFESTS",
					Message:  "allowed_manifests must enumerate explicit template names instead of '*'",
				})
			} else if !knownTemplates[tmplName] {
				findings = append(findings, Finding{
					Target:   loc,
					Severity: SeverityCritical,
					Code:     "UNKNOWN_MANIFEST_REFERENCE",
					Message:  fmt.Sprintf("allowed_manifests references missing template %q", tmplName),
				})
			}
		}
	}
	return findings
}

func flattenStrings(v interface{}) []string {
	switch val := v.(type) {
	case string:
		return []string{val}
	case []interface{}:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return val
	default:
		return nil
	}
}

func splitAction(act string) (string, string) {
	if act == "*" {
		return "*", "*"
	}
	parts := strings.SplitN(act, ":", 2)
	if len(parts) != 2 {
		return strings.ToLower(act), ""
	}
	return strings.ToLower(parts[0]), parts[1]
}

func classifyAction(svc, op string) string {
	if svc == "*" || op == "*" {
		return "PrivEsc"
	}
	if svc == "iam" || (svc == "sts" && strings.EqualFold(op, "AssumeRole")) {
		if strings.HasPrefix(op, "Get") || strings.HasPrefix(op, "List") {
			return "ReadOnly"
		}
		return "PrivEsc"
	}
	if strings.HasPrefix(op, "Delete") || strings.HasPrefix(op, "Terminate") ||
		strings.HasPrefix(op, "Destroy") || strings.HasPrefix(op, "Drop") || strings.HasPrefix(op, "Purge") {
		return "Destructive"
	}
	if (svc == "ec2" && op == "RunInstances") ||
		(svc == "bedrock" && strings.HasPrefix(op, "Invoke")) ||
		(svc == "rds" && strings.HasPrefix(op, "Create")) {
		return "CostBearing"
	}
	if strings.HasPrefix(op, "Get") || strings.HasPrefix(op, "Describe") ||
		strings.HasPrefix(op, "List") || strings.HasPrefix(op, "Head") ||
		strings.HasPrefix(op, "Filter") || strings.HasPrefix(op, "Lookup") {
		return "ReadOnly"
	}
	return "Mutate"
}

var classRank = map[string]int{
	"ReadOnly":    1,
	"Mutate":      2,
	"CostBearing": 3,
	"Destructive": 4,
	"PrivEsc":     5,
}

func maxActionClass(a, b string) string {
	if classRank[b] > classRank[a] {
		return b
	}
	return a
}

func computeGrade(findings []Finding, actionClass, scope string) RiskGrade {
	hasCritical := false
	hasHigh := false
	for _, f := range findings {
		if f.Severity == SeverityCritical {
			hasCritical = true
		} else if f.Severity == SeverityHigh {
			hasHigh = true
		}
	}
	if hasCritical || actionClass == "PrivEsc" || actionClass == "Destructive" {
		return GradeCritical
	}
	if hasHigh || actionClass == "CostBearing" || actionClass == "Mutate" || scope == "UnboundedWildcard" {
		return GradeHigh
	}
	if scope == "PrefixWildcard" {
		return GradeMedium
	}
	return GradeLow
}

// FormatMarkdown renders a PR-friendly Markdown blast-radius report.
func (r *LintReport) FormatMarkdown() string {
	var b strings.Builder
	b.WriteString("## SessionGate Blast-Radius Linter Report\n\n")
	b.WriteString(fmt.Sprintf("- **Detection + Kill Window:** `%ds`\n", r.DetectionWindowSeconds))
	if r.Passed {
		b.WriteString("- **Overall Status:** PASS\n\n")
	} else {
		b.WriteString("- **Overall Status:** FAIL\n\n")
	}

	if len(r.Templates) > 0 {
		b.WriteString("| Template | Max TTL | Worst-Case Bytes | Calls (Window) | Exposure (Window / TTL) | Risk Grade |\n")
		b.WriteString("|---|---:|---:|---:|---:|---|\n")
		for _, t := range r.Templates {
			b.WriteString(fmt.Sprintf("| `%s` | %ds | %d / %d | %d | $%.2f / $%.2f | **%s** |\n",
				t.Name, t.MaxTTLSeconds, t.WorstCasePolicyBytes, t.PolicyByteLimit,
				t.WorstCaseCallsInDetectionWindow, t.WorstCaseExposureWindowUSD, t.WorstCaseExposureTTLUSD, t.RiskGrade))
		}
		b.WriteByte('\n')
	}

	for _, t := range r.Templates {
		if len(t.Findings) > 0 {
			b.WriteString(fmt.Sprintf("### Findings for `%s`\n", t.Name))
			for _, f := range t.Findings {
				b.WriteString(fmt.Sprintf("- **[%s]** `%s`: %s\n", f.Severity, f.Code, f.Message))
			}
			b.WriteByte('\n')
		}
	}

	if len(r.AuthZFindings) > 0 {
		b.WriteString("### `authz.json` Findings\n")
		for _, f := range r.AuthZFindings {
			b.WriteString(fmt.Sprintf("- **[%s]** `%s` (%s): %s\n", f.Severity, f.Code, f.Target, f.Message))
		}
		b.WriteByte('\n')
	}

	if len(r.Workflows) > 0 {
		b.WriteString("### GitHub Workflow Static Blast-Radius Scan\n\n")
		b.WriteString("| Workflow | Static Keys | Direct OIDC | AI Agent | SessionGate | Risk Grade |\n")
		b.WriteString("|---|---:|---:|---:|---:|---|\n")
		for _, wf := range r.Workflows {
			b.WriteString(fmt.Sprintf("| `%s` | %v | %v | %v | %v | **%s** |\n",
				wf.File, wf.UsesStaticAWSKeys, wf.UsesDirectOIDCRole, wf.HasAIAgentStep, wf.UsesSessionGate, wf.RiskGrade))
		}
		b.WriteByte('\n')
		for _, wf := range r.Workflows {
			if len(wf.Findings) > 0 {
				b.WriteString(fmt.Sprintf("#### Findings for `%s`\n", wf.File))
				for _, f := range wf.Findings {
					b.WriteString(fmt.Sprintf("- **[%s]** `%s`: %s\n", f.Severity, f.Code, f.Message))
				}
				b.WriteByte('\n')
			}
		}
	}

	return b.String()
}

// isCredentialMintingAction identifies IAM actions that mint credentials or retrieve
// long-lived secrets outside SessionGate's kill-switch control.
func isCredentialMintingAction(svc, op string) bool {
	s := strings.ToLower(strings.TrimSpace(svc))
	o := strings.ToLower(strings.TrimSpace(op))
	if s == "iam" {
		return true
	}
	switch s + ":" + o {
	case "sts:assumerole",
		"sts:getsessiontoken",
		"sts:getfederationtoken",
		"sts:assumerolewithwebidentity",
		"sts:assumerolewithsaml",
		"ecr:getauthorizationtoken",
		"ecr-public:getauthorizationtoken",
		"secretsmanager:getsecretvalue",
		"ssm:getparameter",
		"ssm:getparameters",
		"ssm:getparametersbypath",
		"cognito-identity:getcredentialsforidentity",
		"cognito-identity:getopenidtoken":
		return true
	default:
		return false
	}
}
