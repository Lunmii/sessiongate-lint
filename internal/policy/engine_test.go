package policy

import (
	"errors"
	"strings"
	"testing"
)

func sampleTestTemplate() *Template {
	return &Template{
		Name:          "soc-triage-readonly",
		Description:   "EC2 triage read-only role",
		MaxTTLSeconds: 900,
		Parameters: map[string]ParameterDef{
			"instance_id": {
				Type:      "string",
				Pattern:   "^i-[0-9a-f]{8,17}$",
				Required:  true,
				MaxLength: 32,
			},
			"region": {
				Type:      "string",
				Pattern:   "^[a-z]{2}-[a-z]+-[0-9]$",
				Required:  false,
				MaxLength: 32,
			},
		},
		Policy: PolicyDocument{
			Version: "2012-10-17",
			Statement: []Statement{
				{
					Sid:    "EC2ReadOnly",
					Effect: "Allow",
					Action: []string{
						"ec2:DescribeInstances",
						"ec2:DescribeInstanceStatus",
					},
					Resource: "arn:aws:ec2:*:*:instance/${instance_id}",
				},
			},
		},
	}
}

func TestHostileParameterValidation(t *testing.T) {
	tmpl := sampleTestTemplate()
	if err := tmpl.Compile(); err != nil {
		t.Fatalf("failed compiling template: %v", err)
	}

	t.Run("Valid Parameter Renders Cleanly", func(t *testing.T) {
		params := map[string]interface{}{
			"instance_id": "i-1234567890abcdef0",
		}
		rendered, err := tmpl.RenderSessionPolicy(params)
		if err != nil {
			t.Fatalf("expected render to succeed, got: %v", err)
		}
		if !strings.Contains(rendered, "arn:aws:ec2:*:*:instance/i-1234567890abcdef0") {
			t.Errorf("rendered policy missing substituted instance id: %s", rendered)
		}
	})

	t.Run("Hostile: Wildcard Parameter Rejected", func(t *testing.T) {
		params := map[string]interface{}{
			"instance_id": "*",
		}
		_, err := tmpl.RenderSessionPolicy(params)
		if err == nil {
			t.Fatalf("expected wildcard to be rejected, got nil")
		}
		if !errors.Is(err, ErrParamPatternMismatch) {
			t.Errorf("expected ErrParamPatternMismatch, got: %v", err)
		}
	})

	t.Run("Hostile: Path Traversal ../ Rejected", func(t *testing.T) {
		params := map[string]interface{}{
			"instance_id": "../etc/passwd",
		}
		_, err := tmpl.RenderSessionPolicy(params)
		if err == nil {
			t.Fatalf("expected path traversal to be rejected, got nil")
		}
		if !errors.Is(err, ErrUnsafeParameterContent) && !errors.Is(err, ErrParamPatternMismatch) {
			t.Errorf("expected security rejection, got: %v", err)
		}
	})

	t.Run("Hostile: Massive Oversized Payload Rejected", func(t *testing.T) {
		// Parameter exceeds MaxLength (32 chars)
		oversized := "i-" + strings.Repeat("a", 5000)
		params := map[string]interface{}{
			"instance_id": oversized,
		}
		_, err := tmpl.RenderSessionPolicy(params)
		if err == nil {
			t.Fatalf("expected oversized payload to be rejected, got nil")
		}
		if !errors.Is(err, ErrParamOversized) {
			t.Errorf("expected ErrParamOversized, got: %v", err)
		}
	})

	t.Run("Hostile: Newline and Null Byte Injections Rejected", func(t *testing.T) {
		testCases := []string{
			"i-12345678\nAction: *",
			"i-12345678\r\nEffect: Allow",
			"i-12345678\x00malicious",
		}
		for _, hostileVal := range testCases {
			params := map[string]interface{}{
				"instance_id": hostileVal,
			}
			_, err := tmpl.RenderSessionPolicy(params)
			if err == nil {
				t.Errorf("expected rejection for %q, got nil", hostileVal)
			}
		}
	})

	t.Run("Hostile: Unanchored Regex Bypass Attempt Rejected", func(t *testing.T) {
		// Attacker attempts to sneak trailing commands
		params := map[string]interface{}{
			"instance_id": "i-1234567890abcdef0; rm -rf",
		}
		_, err := tmpl.RenderSessionPolicy(params)
		if err == nil {
			t.Fatalf("expected unanchored pattern to fail, got nil")
		}
	})

	t.Run("Missing Required Parameter Fails Safe", func(t *testing.T) {
		params := map[string]interface{}{}
		_, err := tmpl.RenderSessionPolicy(params)
		if err == nil {
			t.Fatalf("expected error on missing required parameter, got nil")
		}
		if !errors.Is(err, ErrMissingRequiredParam) {
			t.Errorf("expected ErrMissingRequiredParam, got: %v", err)
		}
	})

	t.Run("AWS Session Policy 2,048-Byte Cap Enforced", func(t *testing.T) {
		// Template with huge statements that push policy over 2048 bytes
		hugeTmpl := sampleTestTemplate()
		// create a huge action list
		var hugeActions []string
		for i := 0; i < 200; i++ {
			hugeActions = append(hugeActions, "ec2:DescribeInstancesExtraSuperLongActionNameWithLotsOfCharactersToTestLimit")
		}
		hugeTmpl.Policy.Statement[0].Action = hugeActions
		if err := hugeTmpl.Compile(); err != nil {
			t.Fatalf("compile error: %v", err)
		}

		params := map[string]interface{}{
			"instance_id": "i-1234567890abcdef0",
		}
		_, err := hugeTmpl.RenderSessionPolicy(params)
		if err == nil {
			t.Fatalf("expected policy to exceed 2048 chars, got nil")
		}
		if !strings.Contains(err.Error(), "exceeds AWS 2,048 character limit") {
			t.Errorf("expected 2048 cap error message, got: %v", err)
		}
	})
}

func TestAuthZMappings(t *testing.T) {
	engine := NewEngine()
	tmpl := sampleTestTemplate()
	_ = engine.AddTemplate(tmpl)

	engine.AddMapping(AuthZMapping{
		Sub:              "repo:my-org/backend:ref:refs/heads/main",
		JobWorkflowRef:   "my-org/backend/.github/workflows/agent.yml@refs/heads/main",
		AllowedManifests: []string{"soc-triage-readonly"},
		CeilingRole:      "arn:aws:iam::123456789012:role/CeilingRole",
	})

	t.Run("Authorized Mapping Succeeds", func(t *testing.T) {
		resolved, roleArn, err := engine.AuthorizeAndResolve(
			"repo:my-org/backend:ref:refs/heads/main",
			"my-org/backend/.github/workflows/agent.yml@refs/heads/main",
			"soc-triage-readonly",
		)
		if err != nil {
			t.Fatalf("expected authorized resolution, got: %v", err)
		}
		if resolved.Name != "soc-triage-readonly" {
			t.Errorf("template name mismatch: %s", resolved.Name)
		}
		if roleArn != "arn:aws:iam::123456789012:role/CeilingRole" {
			t.Errorf("role ARN mismatch: %s", roleArn)
		}
	})

	t.Run("Unauthorized Sub Rejected", func(t *testing.T) {
		_, _, err := engine.AuthorizeAndResolve(
			"repo:attacker-org/malicious-repo:ref:refs/heads/main",
			"my-org/backend/.github/workflows/agent.yml@refs/heads/main",
			"soc-triage-readonly",
		)
		if err == nil {
			t.Fatalf("expected unauthorized error, got nil")
		}
		if !errors.Is(err, ErrUnauthorizedTemplate) {
			t.Errorf("expected ErrUnauthorizedTemplate, got: %v", err)
		}
	})

	t.Run("Unauthorized Workflow Ref Rejected", func(t *testing.T) {
		_, _, err := engine.AuthorizeAndResolve(
			"repo:my-org/backend:ref:refs/heads/main",
			"my-org/backend/.github/workflows/untrusted_pr.yml@refs/pull/42/merge",
			"soc-triage-readonly",
		)
		if err == nil {
			t.Fatalf("expected unauthorized error on PR workflow ref, got nil")
		}
		if !errors.Is(err, ErrUnauthorizedTemplate) {
			t.Errorf("expected ErrUnauthorizedTemplate, got: %v", err)
		}
	})

	t.Run("Unknown Template Rejected", func(t *testing.T) {
		_, _, err := engine.AuthorizeAndResolve(
			"repo:my-org/backend:ref:refs/heads/main",
			"my-org/backend/.github/workflows/agent.yml@refs/heads/main",
			"non-existent-template",
		)
		if err == nil {
			t.Fatalf("expected template not found error, got nil")
		}
		if !errors.Is(err, ErrTemplateNotFound) {
			t.Errorf("expected ErrTemplateNotFound, got: %v", err)
		}
	})
}
