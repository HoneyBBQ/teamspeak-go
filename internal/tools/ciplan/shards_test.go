package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type discoveredTest struct {
	buildExpr     constraint.Expr
	relFile       string
	pkgDir        string
	name          string
	isIntegration bool
}

type compiledStep struct {
	runRe      *regexp.Regexp
	skipRe     *regexp.Regexp
	tags       map[string]bool
	targetDir  string
	label      string
	step       SuiteStep
	shardIndex int
	recursive  bool
	isShard    bool
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		modPath := filepath.Join(dir, "go.mod")
		data, readErr := os.ReadFile(modPath) //nolint:gosec // walking upward to locate root go.mod in tests
		if readErr == nil && strings.Contains(string(data), "module github.com/honeybbq/teamspeak-go\n") {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate repository root go.mod")
		}
		dir = parent
	}
}

func exprMentionsTag(expr constraint.Expr, tag string) bool {
	if expr == nil {
		return false
	}
	switch node := expr.(type) {
	case *constraint.TagExpr:
		return node.Tag == tag
	case *constraint.NotExpr:
		return exprMentionsTag(node.X, tag)
	case *constraint.AndExpr:
		return exprMentionsTag(node.X, tag) || exprMentionsTag(node.Y, tag)
	case *constraint.OrExpr:
		return exprMentionsTag(node.X, tag) || exprMentionsTag(node.Y, tag)
	default:
		return false
	}
}

func parseBuildConstraint(file *ast.File) constraint.Expr {
	for _, group := range file.Comments {
		if group.Pos() >= file.Package {
			break
		}
		for _, c := range group.List {
			if constraint.IsGoBuild(c.Text) {
				expr, err := constraint.Parse(c.Text)
				if err == nil {
					return expr
				}
			}
		}
	}

	return nil
}

func isTopLevelTestFunc(decl ast.Decl) (string, bool) {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok || fn.Recv != nil {
		return "", false
	}
	name := fn.Name.Name
	if !strings.HasPrefix(name, "Test") || name == "TestMain" {
		return "", false
	}
	if fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
		return "", false
	}

	return name, true
}

func discoverAllTests(t *testing.T, repoRoot string) []discoveredTest {
	t.Helper()
	fset := token.NewFileSet()
	var out []discoveredTest

	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "testdata" {
				return filepath.SkipDir
			}

			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, relErr := filepath.Rel(repoRoot, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		pkgDir := filepath.ToSlash(filepath.Dir(rel))

		file, parseErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if parseErr != nil {
			return parseErr
		}
		expr := parseBuildConstraint(file)
		isInt := exprMentionsTag(expr, "integration")

		for _, decl := range file.Decls {
			name, ok := isTopLevelTestFunc(decl)
			if !ok {
				continue
			}
			out = append(out, discoveredTest{
				relFile:       rel,
				pkgDir:        pkgDir,
				name:          name,
				buildExpr:     expr,
				isIntegration: isInt,
			})
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk repo tests: %v", err)
	}

	return out
}

func compileAllSteps(t *testing.T) []compiledStep {
	t.Helper()
	var steps []compiledStep

	compileOne := func(step SuiteStep, label string, isShard bool, shardIdx int) compiledStep {
		runRe, err := regexp.Compile(step.Run)
		if err != nil {
			t.Fatalf("step %s invalid -run regex %q: %v", label, step.Run, err)
		}
		var skipRe *regexp.Regexp
		if step.Skip != "" {
			skipRe, err = regexp.Compile(step.Skip)
			if err != nil {
				t.Fatalf("step %s invalid -skip regex %q: %v", label, step.Skip, err)
			}
		}
		tags := map[string]bool{}
		for tag := range strings.FieldsSeq(step.Tags) {
			tags[tag] = true
		}
		targetDir, recursive := resolveStepTarget(step)

		return compiledStep{
			step:       step,
			label:      label,
			runRe:      runRe,
			skipRe:     skipRe,
			tags:       tags,
			targetDir:  targetDir,
			recursive:  recursive,
			isShard:    isShard,
			shardIndex: shardIdx,
		}
	}

	for i, shard := range Shards {
		for _, step := range shard.Steps {
			steps = append(steps, compileOne(step, shard.Name+"/"+step.Name, true, i))
		}
	}
	steps = append(steps, compileOne(IdleStep, "idle/"+IdleStep.Name, false, -1))
	steps = append(steps, compileOne(InstanceStep, "instance/"+InstanceStep.Name, false, -1))

	return steps
}

func resolveStepTarget(step SuiteStep) (string, bool) {
	pkg := strings.TrimPrefix(step.Package, "./")
	recursive := false
	if pkg == "..." {
		pkg = ""
		recursive = true
	} else if trimmed, ok := strings.CutSuffix(pkg, "/..."); ok {
		pkg = trimmed
		recursive = true
	}
	dir := strings.TrimPrefix(filepath.ToSlash(step.Dir), "./")
	switch {
	case dir == "" && pkg == "":
		return ".", recursive
	case dir == "":
		return pkg, recursive
	case pkg == "":
		return dir, recursive
	default:
		return dir + "/" + pkg, recursive
	}
}

func (c compiledStep) matchesTest(dt discoveredTest) bool {
	if c.recursive {
		if c.targetDir != "." && dt.pkgDir != c.targetDir && !strings.HasPrefix(dt.pkgDir, c.targetDir+"/") {
			return false
		}
	} else if dt.pkgDir != c.targetDir {
		return false
	}
	if dt.buildExpr != nil && !dt.buildExpr.Eval(func(tag string) bool { return c.tags[tag] }) {
		return false
	}
	if !c.runRe.MatchString(dt.name) {
		return false
	}
	if c.skipRe != nil && c.skipRe.MatchString(dt.name) {
		return false
	}

	return true
}

func TestShards_ExactASTPartitionAndZeroUnitLeakage(t *testing.T) {
	repoRoot := findRepoRoot(t)
	allTests := discoverAllTests(t, repoRoot)
	steps := compileAllSteps(t)

	stepMatches := make(map[string]int, len(steps))
	integrationCount := 0
	s3Owners := map[string]struct{}{}
	httpsOwners := map[string]struct{}{}

	for _, dt := range allTests {
		var matched []string
		for _, cs := range steps {
			if !cs.matchesTest(dt) {
				continue
			}
			matched = append(matched, cs.label)
			stepMatches[cs.label]++
			if cs.isShard && dt.relFile == "file/s3/s3_integration_test.go" {
				s3Owners[Shards[cs.shardIndex].Name] = struct{}{}
			}
			if cs.isShard && dt.relFile == "serverquery/integration_https_test.go" {
				httpsOwners[Shards[cs.shardIndex].Name] = struct{}{}
			}
		}

		if dt.isIntegration {
			integrationCount++
			if len(matched) == 0 {
				t.Errorf("integration test %s (%s) is not matched by any shard, idle, or instance step", dt.name, dt.relFile)
			} else if len(matched) > 1 {
				t.Errorf("integration test %s (%s) matched multiple steps: %v", dt.name, dt.relFile, matched)
			}
		} else if len(matched) > 0 {
			t.Errorf("non-integration unit test %s (%s) leaked into integration step(s): %v", dt.name, dt.relFile, matched)
		}
	}

	if integrationCount == 0 {
		t.Fatal("discovered zero integration tests; AST scan is broken")
	}
	for _, cs := range steps {
		if stepMatches[cs.label] == 0 {
			t.Errorf("step %s matched zero integration tests on disk", cs.label)
		}
	}

	verifyInfraFlags(t, s3Owners, httpsOwners)
}

func verifyInfraFlags(t *testing.T, s3Owners, httpsOwners map[string]struct{}) {
	t.Helper()
	var s3Shards, httpsShards, instanceShards []string
	for _, shard := range Shards {
		if shard.NeedsS3 {
			s3Shards = append(s3Shards, shard.Name)
		}
		if shard.NeedsHTTPS {
			httpsShards = append(httpsShards, shard.Name)
		}
		if shard.RunInstance {
			instanceShards = append(instanceShards, shard.Name)
		}
	}

	if len(s3Shards) != 1 || len(s3Owners) != 1 {
		t.Fatalf("expected exactly one S3 shard (%v) owning file/s3 (%v)", s3Shards, s3Owners)
	}
	if _, ok := s3Owners[s3Shards[0]]; !ok {
		t.Fatalf("NeedsS3 is set on %q, but file/s3 tests are in %v", s3Shards[0], s3Owners)
	}

	if len(httpsShards) != 1 || len(httpsOwners) != 1 {
		t.Fatalf("expected exactly one HTTPS shard (%v) owning integration_https_test.go (%v)", httpsShards, httpsOwners)
	}
	if _, ok := httpsOwners[httpsShards[0]]; !ok {
		t.Fatalf("NeedsHTTPS is set on %q, but HTTPS tests are in %v", httpsShards[0], httpsOwners)
	}

	if len(instanceShards) != 1 {
		t.Fatalf("expected exactly one shard with RunInstance=true, got %v", instanceShards)
	}
}

func TestShards_MatrixAndLookup(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := run(t.Context(), []string{"shards", "matrix"}, os.Getenv, &stdout, &stderr)
	if err != nil {
		t.Fatalf("shards matrix: %v", err)
	}
	var matrix []MatrixEntry
	err = json.Unmarshal(stdout.Bytes(), &matrix)
	if err != nil {
		t.Fatalf("unmarshal matrix: %v", err)
	}
	if len(matrix) != len(Shards) {
		t.Fatalf("matrix length %d != shards length %d", len(matrix), len(Shards))
	}

	seenShards := map[string]struct{}{}
	seenSteps := map[string]struct{}{}
	for i, entry := range matrix {
		if entry.Name != Shards[i].Name {
			t.Errorf("matrix[%d].Name = %q, want %q", i, entry.Name, Shards[i].Name)
		}
		if _, dup := seenShards[entry.Name]; dup {
			t.Errorf("duplicate shard name %q", entry.Name)
		}
		seenShards[entry.Name] = struct{}{}

		shard, lookupErr := ShardByName(entry.Name)
		if lookupErr != nil {
			t.Errorf("ShardByName(%q): %v", entry.Name, lookupErr)
		}
		for _, step := range shard.Steps {
			if _, dup := seenSteps[step.Name]; dup {
				t.Errorf("duplicate step name %q", step.Name)
			}
			seenSteps[step.Name] = struct{}{}
		}
	}

	_, err = ShardByName("nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent shard")
	}
}

func TestShards_BuildArgsAndResolveSteps(t *testing.T) {
	args := BuildGoTestArgs(Shards[0].Steps[0], "/tmp/cover.txt")
	for _, want := range []string{"-race", "-count=1", "-tags", "-skip", "-coverprofile=/tmp/cover.txt", "./client"} {
		if !slices.Contains(args, want) {
			t.Errorf("BuildGoTestArgs missing %q in %v", want, args)
		}
	}
	e2eArgs := BuildGoTestArgs(Shards[1].Steps[2], "/tmp/ignored.txt")
	if slices.Contains(e2eArgs, "-coverprofile=/tmp/ignored.txt") {
		t.Errorf("NoCoverage step should omit -coverprofile: %v", e2eArgs)
	}

	idleSteps, err := resolveSteps("idle", "")
	if err != nil || len(idleSteps) != 1 || idleSteps[0].Name != IdleStep.Name {
		t.Errorf("resolveSteps(idle) = (%v, %v)", idleSteps, err)
	}
	instanceSteps, err := resolveSteps("instance", "")
	if err != nil || len(instanceSteps) != 1 || instanceSteps[0].Name != InstanceStep.Name {
		t.Errorf("resolveSteps(instance) = (%v, %v)", instanceSteps, err)
	}
	_, err = resolveSteps("bogus", "")
	if err == nil {
		t.Error("expected error for unknown run mode")
	}
	var stdout, stderr bytes.Buffer
	err = run(t.Context(), []string{"shards", "run", "--mode", "idle", "--family", "ts5"}, os.Getenv, &stdout, &stderr)
	if err == nil {
		t.Error("expected error for invalid server family")
	}
}
