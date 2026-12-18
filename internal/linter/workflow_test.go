package linter

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestScanRepoWorkflowsPass(t *testing.T) {
	wfDir := filepath.Join("..", "..", ".github", "workflows")
	report, err := LintDir("", Options{
		DetectionWindowSeconds: 30,
		FailOnHigh:             true,
		WorkflowsDir:           wfDir,
	})
	if err != nil {
		t.Fatalf("LintDir with WorkflowsDir failed: %v", err)
	}
	if !report.Passed {
		t.Fatalf("expected repo workflows to pass static scan, got:\n%s", report.FormatMarkdown())
	}
	if len(report.Workflows) < 1 {
		t.Errorf("expected at least 1 repo workflow scanned, got %d", len(report.Workflows))
	}
}

func TestAnalyzeWorkflowDetectsStaticKeysAndBroadOIDC(t *testing.T) {
	t.Run("Static AWS Keys + AI Agent Flagged CRITICAL", func(t *testing.T) {
		yml := `
on:
  pull_request_target:
permissions: write-all
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
      - uses: anthropics/claude-code-action@v1
`
		wr := AnalyzeWorkflowBytes("rogue-agent.yml", []byte(yml))
		if wr.RiskGrade != GradeCritical {
			t.Errorf("expected CRITICAL risk grade, got %s", wr.RiskGrade)
		}
		if !wr.UsesStaticAWSKeys || !wr.HasAIAgentStep {
			t.Errorf("expected static keys and AI agent detection: %+v", wr)
		}

		codes := make([]string, 0, len(wr.Findings))
		for _, f := range wr.Findings {
			codes = append(codes, f.Code)
		}
		joined := strings.Join(codes, ",")
		for _, want := range []string{
			"WF_STATIC_AWS_KEYS",
			"WF_PERMISSIONS_WRITE_ALL",
			"WF_UNTRUSTED_PR_TARGET_CLOUD_ACCESS",
			"WF_UNBOUNDED_AI_AGENT_AWS_ACCESS",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing expected finding %s in %s", want, joined)
			}
		}
	})

	t.Run("Direct Broad OIDC Role Flagged HIGH", func(t *testing.T) {
		yml := `
on: [push]
permissions:
  id-token: write
  contents: read
jobs:
  deploy-agent:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/AdminCIRole
      - run: openai api chat.completions.create
`
		wr := AnalyzeWorkflowBytes("broad-oidc.yml", []byte(yml))
		if wr.RiskGrade != GradeHigh {
			t.Errorf("expected HIGH risk grade, got %s", wr.RiskGrade)
		}
		if !wr.UsesDirectOIDCRole || !wr.HasAIAgentStep {
			t.Errorf("expected direct OIDC + AI agent detection: %+v", wr)
		}
	})
}
