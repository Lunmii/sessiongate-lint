package linter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLintRepoPoliciesPass(t *testing.T) {
	policiesPath := filepath.Join("..", "..", "examples", "policies")
	report, err := LintDir(policiesPath, Options{
		DetectionWindowSeconds: 30,
		FailOnHigh:             true,
	})
	if err != nil {
		t.Fatalf("LintDir failed: %v", err)
	}
	if !report.Passed {
		t.Fatalf("expected repo baseline policies to pass strict lint, got markdown:\n%s", report.FormatMarkdown())
	}
	if len(report.Templates) < 2 {
		t.Fatalf("expected at least 2 baseline templates, got %d", len(report.Templates))
	}
	for _, tr := range report.Templates {
		if tr.RiskGrade != GradeLow {
			t.Errorf("expected template %s to have LOW risk grade, got %s", tr.Name, tr.RiskGrade)
		}
	}
}

func TestLintDetectsBlastRadiusAndHostileTemplates(t *testing.T) {
	tmp := t.TempDir()
	tmplDir := filepath.Join(tmp, "templates")
	if err := os.MkdirAll(tmplDir, 0o755); err != nil {
		t.Fatal(err)
	}

	authzJSON := `{
		"authz_mappings": [
			{
				"sub": "*",
				"job_workflow_ref": "*",
				"allowed_manifests": ["bad-template", "missing-template"],
				"ceiling_role": "arn:aws:iam::123456789012:role/Ceiling"
			}
		]
	}`
	_ = os.WriteFile(filepath.Join(tmp, "authz.json"), []byte(authzJSON), 0o644)

	badTemplate := `{
		"name": "bad-template",
		"max_ttl_seconds": 7200,
		"parameters": {
			"bucket": {
				"type": "string",
				"pattern": "[a-z]+",
				"required": true,
				"max_length": 2000
			}
		},
		"policy": {
			"Version": "2012-10-17",
			"Statement": [
				{
					"Effect": "Allow",
					"Action": ["s3:*", "ec2:RunInstances"],
					"Resource": "*"
				}
			]
		}
	}`
	_ = os.WriteFile(filepath.Join(tmplDir, "bad-template.json"), []byte(badTemplate), 0o644)

	report, err := LintDir(tmp, Options{DetectionWindowSeconds: 30})
	if err != nil {
		t.Fatalf("LintDir failed: %v", err)
	}

	if report.Passed {
		t.Fatalf("expected hostile template and wildcard authz to FAIL lint")
	}

	if len(report.Templates) != 1 {
		t.Fatalf("expected 1 template report, got %d", len(report.Templates))
	}

	tr := report.Templates[0]
	if tr.RiskGrade != GradeCritical {
		t.Errorf("expected CRITICAL risk grade, got %s", tr.RiskGrade)
	}

	md := report.FormatMarkdown()
	for _, expectedCode := range []string{
		"TTL_OUT_OF_BOUNDS",
		"UNANCHORED_REGEX",
		"WILDCARD_ACTION",
		"WILDCARD_RESOURCE",
		"MUTABLE_OR_COST_ACTION",
		"WILDCARD_SUB_MAPPING",
		"UNKNOWN_MANIFEST_REFERENCE",
	} {
		if !strings.Contains(md, expectedCode) {
			t.Errorf("expected finding code %s in report:\n%s", expectedCode, md)
		}
	}
	if tr.WorstCaseExposureWindowUSD <= 0 {
		t.Errorf("expected positive worst-case dollar exposure for cost-bearing template, got %.2f", tr.WorstCaseExposureWindowUSD)
	}
}

func TestMaxExposureUSDGate(t *testing.T) {
	tmp := t.TempDir()
	tmplDir := filepath.Join(tmp, "templates")
	_ = os.MkdirAll(tmplDir, 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "authz.json"), []byte(`{
		"authz_mappings": [{
			"sub": "repo:org/app:ref:refs/heads/main",
			"job_workflow_ref": "org/app/.github/workflows/agent.yml@refs/heads/main",
			"allowed_manifests": ["bedrock-triage"],
			"ceiling_role": "arn:aws:iam::123456789012:role/Ceiling"
		}]
	}`), 0o644)
	_ = os.WriteFile(filepath.Join(tmplDir, "bedrock-triage.json"), []byte(`{
		"name": "bedrock-triage",
		"max_ttl_seconds": 300,
		"parameters": {
			"model_id": { "type": "string", "pattern": "^anthropic\\.claude-3$", "required": true, "max_length": 40 }
		},
		"policy": {
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["bedrock:InvokeModel"],
				"Resource": "arn:aws:bedrock:us-east-1::foundation-model/${model_id}"
			}]
		}
	}`), 0o644)

	report, err := LintDir(tmp, Options{
		DetectionWindowSeconds: 30,
		MaxExposureUSD:         50.0,
	})
	if err != nil {
		t.Fatalf("LintDir failed: %v", err)
	}
	if report.Passed {
		t.Fatalf("expected template exceeding MaxExposureUSD to fail")
	}
	if !strings.Contains(report.FormatMarkdown(), "EXCEEDS_MAX_EXPOSURE_USD") {
		t.Errorf("expected EXCEEDS_MAX_EXPOSURE_USD finding, got:\n%s", report.FormatMarkdown())
	}
}

func TestCredentialMintingActionRule(t *testing.T) {
	tmp := t.TempDir()
	tmplDir := filepath.Join(tmp, "templates")
	_ = os.MkdirAll(tmplDir, 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "authz.json"), []byte(`{
		"authz_mappings": [{
			"sub": "repo:org/app:ref:refs/heads/main",
			"job_workflow_ref": "org/app/.github/workflows/agent.yml@refs/heads/main",
			"allowed_manifests": ["bad-mint"],
			"ceiling_role": "arn:aws:iam::123456789012:role/Ceiling"
		}]
	}`), 0o644)
	_ = os.WriteFile(filepath.Join(tmplDir, "bad-mint.json"), []byte(`{
		"name": "bad-mint",
		"max_ttl_seconds": 300,
		"parameters": {
			"role_name": { "type": "string", "pattern": "^[a-z0-9-]+$", "required": true, "max_length": 32 }
		},
		"policy": {
			"Version": "2012-10-17",
			"Statement": [{
				"Effect": "Allow",
				"Action": ["sts:AssumeRole", "secretsmanager:GetSecretValue", "ecr:GetAuthorizationToken"],
				"Resource": "arn:aws:iam::123456789012:role/${role_name}"
			}]
		}
	}`), 0o644)

	report, err := LintDir(tmp, Options{})
	if err != nil {
		t.Fatalf("LintDir failed: %v", err)
	}
	if report.Passed || report.CriticalCount() < 3 {
		t.Fatalf("expected >=3 CRITICAL CREDENTIAL_MINTING_ACTION findings, got passed=%v critical=%d", report.Passed, report.CriticalCount())
	}
	if !strings.Contains(report.FormatMarkdown(), "CREDENTIAL_MINTING_ACTION") {
		t.Errorf("expected CREDENTIAL_MINTING_ACTION in report:\n%s", report.FormatMarkdown())
	}
}
