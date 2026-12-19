package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
)

// SuiteStep defines one `go test` invocation executed inside an integration job.
type SuiteStep struct {
	Name       string `json:"name"`
	Package    string `json:"package"`
	Dir        string `json:"dir,omitempty"`
	Tags       string `json:"tags"`
	Run        string `json:"run"`
	Skip       string `json:"skip,omitempty"`
	Timeout    string `json:"timeout"`
	TS6Only    bool   `json:"ts6_only,omitempty"`
	NoCoverage bool   `json:"no_coverage,omitempty"`
}

// IntegrationShard is one balanced parallel runner slice in the CI matrix.
type IntegrationShard struct {
	Name        string      `json:"name"`
	Steps       []SuiteStep `json:"steps"`
	NeedsS3     bool        `json:"needs_s3"`
	NeedsHTTPS  bool        `json:"needs_https"`
	RunInstance bool        `json:"run_instance"`
}

// MatrixEntry is the compact JSON item emitted for GitHub Actions matrix expansion.
type MatrixEntry struct {
	Name        string `json:"name"`
	NeedsS3     bool   `json:"needs_s3"`
	NeedsHTTPS  bool   `json:"needs_https"`
	RunInstance bool   `json:"run_instance"`
}

var (
	errUnknownShard  = errors.New("unknown integration shard")
	errUnknownFamily = errors.New("server family must be ts3 or ts6")
	errUnknownMode   = errors.New("run mode must be shard, instance, or idle")
	errShardsUsage   = errors.New("usage: ciplan shards <matrix|run> [flags]")
)

// IdleStep runs the 300-second ServerQuery idle-timeout contract verification in
// its own parallel job so it never slows down the fast integration shards.
var IdleStep = SuiteStep{
	Name:    "query-idle",
	Package: "./serverquery",
	Tags:    "integration integration_idle",
	Run:     "^TestQuerySessionIdle",
	Timeout: "1500s",
}

// InstanceStep runs the destructive ServerQuery instance lifecycle tests
// (permission reset, virtual server lifecycle, snapshot deploy, process stop)
// alone at the end of the designated shard.
var InstanceStep = SuiteStep{
	Name:    "query-instance",
	Package: "./serverquery",
	Tags:    "integration",
	Run:     "^TestInstance",
	Timeout: "300s",
}

// Shards partitions every non-idle, non-instance live integration test across
// four balanced runners (~100-125s each on both TS3 and TS6).
//
// shards_test.go parses the AST of every Go test file in the repository
// (including stream/e2e) and proves that every integration-tagged test matches
// exactly one step across Shards, IdleStep, and InstanceStep, and that zero
// non-integration unit tests match any step.
var Shards = []IntegrationShard{
	{
		Name: "client-core",
		Steps: []SuiteStep{
			{
				Name:    "client-core",
				Package: "./client",
				Tags:    "integration",
				Run:     "^(TestIntegration_|TestLive_)",
				Skip:    "^TestIntegration_(Reconnect|NoReconnect)",
				Timeout: "300s",
			},
			{
				Name:    "query-files-events",
				Package: "./serverquery",
				Tags:    "integration",
				Run:     "^Test(QueryFiles_|VoiceFiles_|QueryEvents_)",
				Timeout: "300s",
			},
		},
	},
	{
		Name: "client-voice",
		Steps: []SuiteStep{
			{
				Name:    "client-voice",
				Package: "./client",
				Tags:    "integration integration_voice",
				Run:     "^TestIntegration_(VoiceReceiver|VoiceRelay|X5_)",
				Timeout: "300s",
			},
			{
				Name:    "stream",
				Package: "./stream",
				Tags:    "integration",
				Run:     "^TestLive_",
				Timeout: "300s",
			},
			{
				Name:       "stream-e2e",
				Package:    "./...",
				Dir:        "stream/e2e",
				Tags:       "integration",
				Run:        "^TestLive_",
				Timeout:    "120s",
				TS6Only:    true,
				NoCoverage: true,
			},
		},
	},
	{
		Name:       "query-core",
		NeedsHTTPS: true,
		Steps: []SuiteStep{
			{
				Name:    "client-reconnect",
				Package: "./client",
				Tags:    "integration",
				Run:     "^(TestIntegration_(Reconnect|NoReconnect)|TestDefaultShouldRetry_TransientIsRetried$)",
				Timeout: "300s",
			},
			{
				Name:    "query-core",
				Package: "./serverquery",
				Tags:    "integration",
				Run: "^Test(QueryAdmin_|Query_|QueryCustom_|QueryWeb_|QueryGuest_|" +
					"QueryNoGuest_|QueryHTTPS_|QueryReconnect_|VoiceDatabaseByUID$)",
				Timeout: "300s",
			},
		},
	},
	{
		Name:        "query-ops",
		NeedsS3:     true,
		RunInstance: true,
		Steps: []SuiteStep{
			{
				Name:    "query-ops",
				Package: "./serverquery",
				Tags:    "integration",
				Run:     "^Test(QuerySession_|QueryMulti_|VoiceMulti_|QueryLateRows_)",
				Timeout: "300s",
			},
			{
				Name:    "file-s3",
				Package: "./file/s3",
				Tags:    "integration",
				Run:     "^TestLive_",
				Timeout: "300s",
			},
		},
	},
}

// ShardByName looks up an integration shard by name.
func ShardByName(name string) (IntegrationShard, error) {
	names := make([]string, 0, len(Shards))
	for _, shard := range Shards {
		if shard.Name == name {
			return shard, nil
		}
		names = append(names, shard.Name)
	}

	return IntegrationShard{}, fmt.Errorf("%w %q; expected one of %s", errUnknownShard, name, strings.Join(names, ", "))
}

// MatrixPayload returns the compact matrix entries for GitHub Actions.
func MatrixPayload() []MatrixEntry {
	out := make([]MatrixEntry, 0, len(Shards))
	for _, shard := range Shards {
		out = append(out, MatrixEntry{
			Name:        shard.Name,
			NeedsS3:     shard.NeedsS3,
			NeedsHTTPS:  shard.NeedsHTTPS,
			RunInstance: shard.RunInstance,
		})
	}

	return out
}

// BuildGoTestArgs constructs the `go test` arguments for step.
func BuildGoTestArgs(step SuiteStep, coverProfile string) []string {
	args := []string{
		"test", "-v", "-race", "-count=1", "-p", "1",
		"-tags", step.Tags,
		"-timeout", step.Timeout,
		"-run", step.Run,
	}
	if step.Skip != "" {
		args = append(args, "-skip", step.Skip)
	}
	if coverProfile != "" && !step.NoCoverage {
		args = append(args, "-covermode=atomic", "-coverpkg=./...", "-coverprofile="+coverProfile)
	}
	args = append(args, step.Package)

	return args
}

func runShards(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errShardsUsage
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "matrix":
		data, err := json.Marshal(MatrixPayload())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "%s\n", data)

		return err
	case "run":
		return runShardsExec(ctx, rest, stdout, stderr)
	default:
		return fmt.Errorf("%w: unknown subcommand %q", errShardsUsage, sub)
	}
}

func runShardsExec(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("shards run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := fs.String("mode", "shard", "execution mode: shard, instance, or idle")
	shardName := fs.String("shard", "", "shard name when --mode=shard")
	family := fs.String("family", "", "server family: ts3 or ts6")
	coverDir := fs.String("cover-dir", "", "optional directory for per-step coverage profiles")
	err := fs.Parse(args)
	if err != nil {
		return err
	}
	if *family != "ts3" && *family != "ts6" {
		return fmt.Errorf("%w: got %q", errUnknownFamily, *family)
	}

	steps, err := resolveSteps(*mode, *shardName)
	if err != nil {
		return err
	}

	return executeSteps(ctx, steps, *family, *coverDir, stdout, stderr)
}

func resolveSteps(mode, shardName string) ([]SuiteStep, error) {
	switch mode {
	case "shard":
		shard, err := ShardByName(shardName)
		if err != nil {
			return nil, err
		}

		return shard.Steps, nil
	case "instance":
		return []SuiteStep{InstanceStep}, nil
	case "idle":
		return []SuiteStep{IdleStep}, nil
	default:
		return nil, fmt.Errorf("%w: got %q", errUnknownMode, mode)
	}
}

func executeSteps(
	ctx context.Context,
	steps []SuiteStep,
	family, coverDir string,
	stdout, stderr io.Writer,
) error {
	for _, step := range steps {
		if step.TS6Only && family != "ts6" {
			_, _ = fmt.Fprintf(stderr, "[ciplan] skipping TS6-only step %s on %s\n", step.Name, family)

			continue
		}
		coverProfile := ""
		if coverDir != "" && !step.NoCoverage {
			coverProfile = filepath.Join(coverDir, "cover-"+step.Name+".txt")
		}
		goArgs := BuildGoTestArgs(step, coverProfile)
		_, _ = fmt.Fprintf(stderr, "[ciplan] running step %s: go %s\n", step.Name, strings.Join(goArgs, " "))
		//nolint:gosec // fixed go binary with manifest-controlled test args
		cmd := exec.CommandContext(ctx, "go", goArgs...)
		if step.Dir != "" {
			cmd.Dir = step.Dir
		}
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		err := cmd.Run()
		if err != nil {
			return fmt.Errorf("step %s failed: %w", step.Name, err)
		}
	}

	return nil
}
