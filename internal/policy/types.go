package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	ErrTemplateNotFound       = errors.New("policy: template not found")
	ErrUnauthorizedTemplate   = errors.New("policy: identity not authorized for requested template")
	ErrMissingRequiredParam   = errors.New("policy: missing required parameter")
	ErrParamPatternMismatch   = errors.New("policy: parameter failed regex validation")
	ErrParamOversized         = errors.New("policy: parameter exceeds maximum allowed length")
	ErrUnsafeParameterContent = errors.New("policy: parameter contains forbidden hostile characters")
)

type AuthZConfig struct {
	Mappings []AuthZMapping `json:"authz_mappings"`
}

type AuthZMapping struct {
	Sub              string   `json:"sub"`
	JobWorkflowRef   string   `json:"job_workflow_ref"`
	AllowedManifests []string `json:"allowed_manifests"`
	CeilingRole      string   `json:"ceiling_role"`
}

type ParameterDef struct {
	Type      string `json:"type"`      // "string", "number", "boolean"
	Pattern   string `json:"pattern"`   // strict anchored regex, e.g. "^i-[0-9a-f]{8,17}$"
	Required  bool   `json:"required"`
	MaxLength int    `json:"max_length"` // default 256
	compiled  *regexp.Regexp
}

type Statement struct {
	Sid       string                 `json:"Sid,omitempty"`
	Effect    string                 `json:"Effect"`
	Action    interface{}            `json:"Action"`    // string or []string
	Resource  interface{}            `json:"Resource"`  // string or []string
	Condition map[string]interface{} `json:"Condition,omitempty"`
}

type PolicyDocument struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

type Template struct {
	Name          string                  `json:"name"`
	Description   string                  `json:"description,omitempty"`
	MaxTTLSeconds int                     `json:"max_ttl_seconds"`
	Parameters    map[string]ParameterDef `json:"parameters"`
	Policy        PolicyDocument          `json:"policy"`
}

func (t *Template) Compile() error {
	for name, def := range t.Parameters {
		if def.MaxLength <= 0 {
			def.MaxLength = 256
		}
		if def.Pattern != "" {
			// Ensure pattern is anchored
			pattern := def.Pattern
			if !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
				return fmt.Errorf("parameter %q pattern must be strictly anchored with ^ and $: got %q", name, pattern)
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("parameter %q has invalid regex %q: %w", name, pattern, err)
			}
			def.compiled = re
		}
		t.Parameters[name] = def
	}
	return nil
}

// Hostile parameter security checks
func ValidateParamValue(def ParameterDef, val string) error {
	// 1. Length check (mitigates memory exhaustion / DoS)
	maxLen := def.MaxLength
	if maxLen <= 0 {
		maxLen = 256
	}
	if len(val) > maxLen {
		return fmt.Errorf("%w: length %d exceeds max %d", ErrParamOversized, len(val), maxLen)
	}

	// 2. Hostile characters: path traversal (../), wildcard abuse (*), and JSON escape injection
	if strings.Contains(val, "../") || strings.Contains(val, "..\\") {
		return fmt.Errorf("%w: path traversal detected in parameter", ErrUnsafeParameterContent)
	}
	if strings.Contains(val, "\n") || strings.Contains(val, "\r") || strings.Contains(val, "\x00") {
		return fmt.Errorf("%w: newline or null byte detected", ErrUnsafeParameterContent)
	}

	// 3. Strict regex pattern validation (if defined)
	if def.compiled != nil {
		if !def.compiled.MatchString(val) {
			return fmt.Errorf("%w: value %q does not match pattern %q", ErrParamPatternMismatch, val, def.Pattern)
		}
	} else {
		// Default strict whitelist if no custom pattern specified: alphanumeric, hyphen, underscore, colon, slash
		defaultSafeRe := regexp.MustCompile(`^[a-zA-Z0-9_\-\.\/:]+$`)
		if !defaultSafeRe.MatchString(val) {
			return fmt.Errorf("%w: parameter contains non-whitelisted characters", ErrUnsafeParameterContent)
		}
	}

	return nil
}

// RenderSessionPolicy takes a Template and sanitized parameters, producing an IAM policy JSON string.
func (t *Template) RenderSessionPolicy(params map[string]interface{}) (string, error) {
	// Deep-marshal template policy to JSON string
	rawJSON, err := json.Marshal(t.Policy)
	if err != nil {
		return "", err
	}
	policyStr := string(rawJSON)

	// Validate & substitute all defined parameters
	for paramName, def := range t.Parameters {
		val, exists := params[paramName]
		if !exists || val == nil || val == "" {
			if def.Required {
				return "", fmt.Errorf("%w: %s", ErrMissingRequiredParam, paramName)
			}
			continue
		}

		valStr := fmt.Sprintf("%v", val)
		if err := ValidateParamValue(def, valStr); err != nil {
			return "", fmt.Errorf("param %q invalid: %w", paramName, err)
		}

		// Safe JSON-escaped string substitution
		escapedVal, err := json.Marshal(valStr)
		if err != nil {
			return "", err
		}
		// strip outer quotes for interpolation
		replacement := string(escapedVal[1 : len(escapedVal)-1])

		placeholder := fmt.Sprintf("${%s}", paramName)
		policyStr = strings.ReplaceAll(policyStr, placeholder, replacement)
	}

	// Verify no unrendered placeholders remain
	placeholderCheck := regexp.MustCompile(`\$\{[a-zA-Z0-9_]+\}`)
	if match := placeholderCheck.FindString(policyStr); match != "" {
		return "", fmt.Errorf("unrendered placeholder remaining in policy: %s", match)
	}

	// Validate that the rendered policy is valid JSON
	var checkDoc PolicyDocument
	if err := json.Unmarshal([]byte(policyStr), &checkDoc); err != nil {
		return "", fmt.Errorf("rendered policy is invalid JSON: %w", err)
	}

	// AWS IAM session policy limit check (AWS caps session policy at 2,048 characters)
	if len(policyStr) > 2048 {
		return "", fmt.Errorf("rendered session policy size %d exceeds AWS 2,048 character limit", len(policyStr))
	}

	return policyStr, nil
}
