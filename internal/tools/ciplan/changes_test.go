package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifyChanges_NonPREventsFailClosed(t *testing.T) {
	for _, event := range []string{"push", "schedule", "workflow_dispatch", "workflow_call", "", "unknown_event"} {
		got := ClassifyChanges([]string{"README.md"}, true, event)
		if !got.RunIntegration || !got.RunIdle {
			t.Errorf("event %q: got %+v, want RunIntegration=true RunIdle=true", event, got)
		}
	}
}

func TestClassifyChanges_MissingOrEmptyDiffFailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		files   []string
		hasDiff bool
	}{
		{name: "missing_diff", files: nil, hasDiff: false},
		{name: "empty_diff", files: []string{}, hasDiff: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyChanges(tc.files, tc.hasDiff, "pull_request")
			if !got.RunIntegration || !got.RunIdle {
				t.Fatalf("got %+v, want fail-closed RunIntegration=true RunIdle=true", got)
			}
		})
	}
}

func TestClassifyChanges_SkipsContainersOnNonRuntimePaths(t *testing.T) {
	skipped := []string{
		"README.md",
		"CHANGELOG.md",
		"LICENSE",
		"THIRD_PARTY_NOTICES.md",
		".gitignore",
		".golangci.yml",
		"codecov.yml",
		"osv-scanner.toml",
		"docs/guide.md",
		"docs/flood-control.md",
		"api/client.txt",
		"internal/tools/apidump/main.go",
		"scripts/release-notes.sh",
		".github/CONTRIBUTING.md",
		".github/ISSUE_TEMPLATE/bug.yml",
		".github/dependabot.yml",
		".github/workflows/codeql.yml",
		".github/workflows/nightly.yml",
		".github/workflows/osv-scanner.yml",
		".github/workflows/release.yml",
		".github/workflows/scorecard.yml",
		".github/workflows/vuln.yml",
		"stream/e2e/NOTES.md",
	}
	for _, file := range skipped {
		if !IsNonIntegrationPath(file) {
			t.Errorf("%q should be classified as non-integration", file)
		}
	}

	got := ClassifyChanges(skipped, true, "pull_request")
	if got.RunIntegration || got.RunIdle {
		t.Fatalf("got %+v, want RunIntegration=false RunIdle=false", got)
	}
}

func TestClassifyChanges_RunsShardsWithoutIdleForRuntimePaths(t *testing.T) {
	cases := [][]string{
		{"client/client.go"},
		{"stream/streams.go"},
		{"stream/e2e/go.mod"},
		{"file/s3/s3.go"},
		{"internal/transport/handler.go"},
		{"scripts/s3-lab.sh"},
		{"scripts/webquery-tls.sh"},
		{"README.md", "client/voice.go"},
		// Unknown new top-level files must fail closed into sharded integration.
		{"new-runtime-config.json"},
	}
	for _, files := range cases {
		got := ClassifyChanges(files, true, "pull_request")
		if !got.RunIntegration || got.RunIdle {
			t.Errorf("files=%v: got %+v, want RunIntegration=true RunIdle=false", files, got)
		}
	}
}

func TestClassifyChanges_TriggersIdleForQueryImageDepsAndHarness(t *testing.T) {
	triggers := []string{
		"serverquery/client.go",
		"serverquery/integration_idle_test.go",
		"internal/serverquery/escape.go",
		"internal/sshalgo/algos.go",
		"internal/livetest/hostkey.go",
		"internal/teststrict/strict.go",
		"internal/tools/ciplan/shards.go",
		"internal/tools/ts3query/main.go",
		"ci/images/Dockerfile.ts3",
		"ci/images/Dockerfile.ts6",
		"go.mod",
		"go.sum",
		".github/workflows/ci.yml",
		"scripts/ci-image.sh",
		"scripts/ts3-fixture.sh",
	}
	for _, file := range triggers {
		if !IsIdleTriggerPath(file) {
			t.Errorf("%q should trigger idle", file)
		}
		got := ClassifyChanges([]string{"README.md", file}, true, "pull_request")
		if !got.RunIntegration || !got.RunIdle {
			t.Errorf("file=%q: got %+v, want RunIntegration=true RunIdle=true", file, got)
		}
	}
}

func TestRunChanges_WritesGitHubOutputAndJSON(t *testing.T) {
	t.Run("github_output", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "github_output")
		env := map[string]string{
			"GITHUB_EVENT_NAME": "workflow_call",
			"GITHUB_OUTPUT":     outPath,
		}
		var stdout, stderr bytes.Buffer
		err := run(t.Context(), []string{"changes"}, func(k string) string { return env[k] }, &stdout, &stderr)
		if err != nil {
			t.Fatalf("run changes: %v", err)
		}
		data, err := os.ReadFile(outPath) //nolint:gosec // temp file created by this test
		if err != nil {
			t.Fatalf("read output: %v", err)
		}
		text := string(data)
		if !strings.Contains(text, "run_integration=true\n") || !strings.Contains(text, "run_idle=true\n") {
			t.Fatalf("unexpected GITHUB_OUTPUT content:\n%s", text)
		}
	})

	t.Run("stdout_json", func(t *testing.T) {
		env := map[string]string{"GITHUB_EVENT_NAME": "push"}
		var stdout, stderr bytes.Buffer
		err := run(t.Context(), []string{"changes"}, func(k string) string { return env[k] }, &stdout, &stderr)
		if err != nil {
			t.Fatalf("run changes: %v", err)
		}
		var got ChangeClassification
		err = json.Unmarshal(stdout.Bytes(), &got)
		if err != nil {
			t.Fatalf("unmarshal stdout %q: %v", stdout.String(), err)
		}
		if !got.RunIntegration || !got.RunIdle {
			t.Fatalf("got %+v, want RunIntegration=true RunIdle=true", got)
		}
	})
}
