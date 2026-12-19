package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

func readFileFromRoot(root *os.Root, relPath string) ([]byte, error) {
	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

type Engine struct {
	mu         sync.RWMutex
	commitHash string
	mappings   []AuthZMapping
	templates  map[string]*Template
}

func NewEngine() *Engine {
	return &Engine{
		templates: make(map[string]*Template),
	}
}

// LoadFromDir loads authz mappings (authz.json) and template files (*.json) from a directory.
func (e *Engine) LoadFromDir(dirPath string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	hasher := sha256.New()

	root, err := os.OpenRoot(dirPath)
	if err != nil {
		return fmt.Errorf("failed opening policy root %s: %w", dirPath, err)
	}
	defer root.Close()

	// 1. Load authz mappings
	authzFile := filepath.Join(dirPath, "authz.json")
	data, err := readFileFromRoot(root, "authz.json")
	if err != nil {
		return fmt.Errorf("failed reading authz config %s: %w", authzFile, err)
	}
	hasher.Write(data)

	var authzCfg AuthZConfig
	if err := json.Unmarshal(data, &authzCfg); err != nil {
		return fmt.Errorf("failed parsing authz config: %w", err)
	}

	// 2. Load templates from templates/ subdirectory
	templatesDir := filepath.Join(dirPath, "templates")
	entries, err := os.ReadDir(templatesDir)
	if err != nil {
		return fmt.Errorf("failed reading templates dir %s: %w", templatesDir, err)
	}

	loadedTemplates := make(map[string]*Template)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		tmplPath := filepath.Join(templatesDir, entry.Name())
		tData, err := readFileFromRoot(root, filepath.Join("templates", entry.Name()))
		if err != nil {
			return fmt.Errorf("failed reading template %s: %w", tmplPath, err)
		}
		hasher.Write(tData)

		var tmpl Template
		if err := json.Unmarshal(tData, &tmpl); err != nil {
			return fmt.Errorf("failed parsing template %s: %w", tmplPath, err)
		}

		if err := tmpl.Compile(); err != nil {
			return fmt.Errorf("failed compiling template %s: %w", tmpl.Name, err)
		}
		loadedTemplates[tmpl.Name] = &tmpl
	}

	e.mappings = authzCfg.Mappings
	e.templates = loadedTemplates
	// Record policy digest/commit hash (40-char hex prefix of SHA-256)
	e.commitHash = hex.EncodeToString(hasher.Sum(nil))[:40]

	return nil
}

// SetCommitHash overrides or sets the exact git commit hash if known from CI/git.
func (e *Engine) SetCommitHash(hash string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.commitHash = hash
}

// GetCommitHash returns the 40-character policy commit hash.
func (e *Engine) GetCommitHash() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.commitHash
}

// AddTemplate manually registers a template (useful for unit testing).
func (e *Engine) AddTemplate(tmpl *Template) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := tmpl.Compile(); err != nil {
		return err
	}
	e.templates[tmpl.Name] = tmpl
	return nil
}

// AddMapping registers an authz mapping (useful for testing).
func (e *Engine) AddMapping(m AuthZMapping) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mappings = append(e.mappings, m)
}

// AuthorizeAndResolve checks if the OIDC subject & job_workflow_ref are authorized
// for the requested template, returning the compiled Template and the mapped Ceiling Role ARN.
func (e *Engine) AuthorizeAndResolve(sub, workflowRef, templateName string) (*Template, string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	tmpl, exists := e.templates[templateName]
	if !exists {
		return nil, "", fmt.Errorf("%w: %q", ErrTemplateNotFound, templateName)
	}

	// Match mapping
	for _, m := range e.mappings {
		if matchClaim(m.Sub, sub) && matchClaim(m.JobWorkflowRef, workflowRef) {
			for _, allowed := range m.AllowedManifests {
				if allowed == templateName || allowed == "*" {
					return tmpl, m.CeilingRole, nil
				}
			}
		}
	}

	return nil, "", fmt.Errorf("%w: sub %q with workflow %q cannot vend %q", ErrUnauthorizedTemplate, sub, workflowRef, templateName)
}

func matchClaim(pattern, actual string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	return pattern == actual
}
