package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// ChangeClassification decides which live-integration tiers must run.
type ChangeClassification struct {
	Reason         string `json:"reason"`
	RunIntegration bool   `json:"run_integration"`
	RunIdle        bool   `json:"run_idle"`
}

var (
	nonIntegrationExact = map[string]struct{}{
		".gitignore":                        {},
		".golangci.yml":                     {},
		"CHANGELOG.md":                      {},
		"LICENSE":                           {},
		"README.md":                         {},
		"THIRD_PARTY_NOTICES.md":            {},
		"codecov.yml":                       {},
		"osv-scanner.toml":                  {},
		".github/CODE_OF_CONDUCT.md":        {},
		".github/CONTRIBUTING.md":           {},
		".github/PULL_REQUEST_TEMPLATE.md":  {},
		".github/SECURITY.md":               {},
		".github/dependabot.yml":            {},
		".github/workflows/codeql.yml":      {},
		".github/workflows/nightly.yml":     {},
		".github/workflows/osv-scanner.yml": {},
		".github/workflows/release.yml":     {},
		".github/workflows/scorecard.yml":   {},
		".github/workflows/vuln.yml":        {},
		"scripts/release-notes.sh":          {},
	}

	nonIntegrationPrefixes = []string{
		".github/ISSUE_TEMPLATE/",
		"api/",
		"docs/",
		"internal/tools/apidump/",
	}

	idleTriggerExact = map[string]struct{}{
		".github/workflows/ci.yml": {},
		"go.mod":                   {},
		"go.sum":                   {},
		"scripts/ci-image.sh":      {},
		"scripts/ts3-fixture.sh":   {},
	}

	idleTriggerPrefixes = []string{
		"ci/images/",
		"serverquery/",
		"internal/serverquery/",
		"internal/sshalgo/",
		"internal/livetest/",
		"internal/teststrict/",
		"internal/tools/ciplan/",
		"internal/tools/ts3query/",
	}
)

func normalizeRepoPath(rawPath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(rawPath), "\\", "/")

	return strings.TrimPrefix(p, "./")
}

// IsNonIntegrationPath reports whether rawPath is provably outside the
// live-integration runtime and harness boundary.
func IsNonIntegrationPath(rawPath string) bool {
	file := normalizeRepoPath(rawPath)
	if _, ok := nonIntegrationExact[file]; ok {
		return true
	}
	for _, prefix := range nonIntegrationPrefixes {
		if strings.HasPrefix(file, prefix) {
			return true
		}
	}

	return strings.HasSuffix(file, ".md")
}

// IsIdleTriggerPath reports whether rawPath can affect ServerQuery idle
// behavior, server container images, dependencies, or the CI integration
// harness.
func IsIdleTriggerPath(rawPath string) bool {
	file := normalizeRepoPath(rawPath)
	if _, ok := idleTriggerExact[file]; ok {
		return true
	}
	for _, prefix := range idleTriggerPrefixes {
		if strings.HasPrefix(file, prefix) {
			return true
		}
	}

	return false
}

// ClassifyChanges decides which live-integration tiers must run for eventName
// and changedFiles. Non-PR events and missing/empty diffs fail closed.
func ClassifyChanges(changedFiles []string, hasDiff bool, eventName string) ChangeClassification {
	if eventName != "pull_request" {
		label := eventName
		if label == "" {
			label = "(unset)"
		}

		return ChangeClassification{
			RunIntegration: true,
			RunIdle:        true,
			Reason:         fmt.Sprintf("fail-closed: event %s always runs full live integration", label),
		}
	}

	if !hasDiff || len(changedFiles) == 0 {
		return ChangeClassification{
			RunIntegration: true,
			RunIdle:        true,
			Reason:         "fail-closed: changed file list unavailable or empty",
		}
	}

	var integrationRelevant []string
	for _, file := range changedFiles {
		if !IsNonIntegrationPath(file) {
			integrationRelevant = append(integrationRelevant, file)
		}
	}
	if len(integrationRelevant) == 0 {
		return ChangeClassification{
			RunIntegration: false,
			RunIdle:        false,
			Reason:         fmt.Sprintf("all %d changed file(s) are outside live integration scope", len(changedFiles)),
		}
	}

	for _, file := range changedFiles {
		if IsIdleTriggerPath(file) {
			return ChangeClassification{
				RunIntegration: true,
				RunIdle:        true,
				Reason:         fmt.Sprintf("query/image/harness change (%s) triggers shards + idle", file),
			}
		}
	}

	return ChangeClassification{
		RunIntegration: true,
		RunIdle:        false,
		Reason: fmt.Sprintf(
			"runtime change (%s) triggers sharded integration; idle deferred to main/nightly",
			integrationRelevant[0],
		),
	}
}

func detectChangedFiles(ctx context.Context, getenv func(string) string) ([]string, bool) {
	if getenv("GITHUB_EVENT_NAME") != "pull_request" {
		return nil, false
	}
	baseRef := strings.TrimSpace(getenv("GITHUB_BASE_REF"))
	if baseRef == "" {
		return nil, false
	}
	diffSpec := "origin/" + baseRef + "...HEAD"
	//nolint:gosec // fixed git binary with origin/<baseRef>...HEAD
	cmd := exec.CommandContext(ctx, "git", "diff", "--name-only", diffSpec)
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	var files []string
	for line := range strings.Lines(string(out)) {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			files = append(files, trimmed)
		}
	}

	return files, true
}

func runChanges(ctx context.Context, getenv func(string) string, stdout, stderr io.Writer) error {
	eventName := getenv("GITHUB_EVENT_NAME")
	files, hasDiff := detectChangedFiles(ctx, getenv)
	result := ClassifyChanges(files, hasDiff, eventName)

	eventLabel := eventName
	if eventLabel == "" {
		eventLabel = "(unset)"
	}
	filesLabel := "n/a"
	if hasDiff {
		filesLabel = strconv.Itoa(len(files))
	}
	_, _ = fmt.Fprintf(
		stderr,
		"[ciplan] event=%s files=%s run_integration=%t run_idle=%t — %s\n",
		eventLabel, filesLabel, result.RunIntegration, result.RunIdle, result.Reason,
	)

	outputPath := getenv("GITHUB_OUTPUT")
	if outputPath != "" {
		return appendGitHubOutput(outputPath, result)
	}
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s\n", data)

	return err
}

func appendGitHubOutput(outputPath string, result ChangeClassification) error {
	cleanPath := filepath.Clean(outputPath)
	f, err := os.OpenFile(cleanPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open GITHUB_OUTPUT: %w", err)
	}
	_, writeErr := fmt.Fprintf(f, "run_integration=%t\nrun_idle=%t\n", result.RunIntegration, result.RunIdle)
	closeErr := f.Close()

	return errors.Join(writeErr, closeErr)
}
