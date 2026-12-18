package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Lunmii/sessiongate-lint/internal/linter"
)

func main() {
	dir := flag.String("dir", "./policies", "Path to SessionGate policies directory (optional when -workflows-dir is provided)")
	workflowsDir := flag.String("workflows-dir", ".github/workflows", "Path to GitHub Actions workflows directory to scan")
	format := flag.String("format", "markdown", "Output format: markdown or json")
	windowSec := flag.Int("detection-window", 30, "Detection + kill + IAM propagation window in seconds")
	maxExposureUSD := flag.Float64("max-exposure-usd", 0, "Fail if worst-case exposure in detection window exceeds USD ceiling (0 = disabled)")
	failOnHigh := flag.Bool("fail-on-high", true, "Fail with exit code 1 on HIGH as well as CRITICAL findings")
	flag.Parse()

	policiesPath := *dir
	if policiesPath != "" {
		if _, err := os.Stat(policiesPath); os.IsNotExist(err) {
			policiesPath = ""
		}
	}

	wfPath := *workflowsDir
	if wfPath != "" {
		if _, err := os.Stat(wfPath); os.IsNotExist(err) {
			wfPath = ""
		}
	}

	if policiesPath == "" && wfPath == "" {
		fmt.Fprintln(os.Stderr, "sessiongate-lint error: neither -dir nor -workflows-dir exists")
		os.Exit(2)
	}

	report, err := linter.LintDir(policiesPath, linter.Options{
		DetectionWindowSeconds: *windowSec,
		FailOnHigh:             *failOnHigh,
		MaxExposureUSD:         *maxExposureUSD,
		WorkflowsDir:           wfPath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sessiongate-lint error: %v\n", err)
		os.Exit(2)
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	default:
		fmt.Print(report.FormatMarkdown())
	}

	if !report.Passed {
		os.Exit(1)
	}
}
