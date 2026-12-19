package teststrict

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

type recordingTB struct {
	testing.TB

	skippedWith string
	failedWith  string
	skipped     bool
	failed      bool
}

func (*recordingTB) Helper() {}

func (r *recordingTB) Skip(args ...any) {
	r.skipped = true
	r.skippedWith = fmt.Sprint(args...)
}

func (r *recordingTB) Fatal(args ...any) {
	r.failed = true
	r.failedWith = fmt.Sprint(args...)
}

func TestStrictDisabledSkipsFreely(t *testing.T) {
	t.Setenv(EnvStrict, "")
	t.Setenv(EnvMatrix, "")

	if Enabled() {
		t.Fatal("Enabled() = true, want false when unset")
	}
	for _, cat := range []Category{
		CategoryEnvMissing,
		CategoryFixtureMissing,
		CategoryS3,
		CategoryStreamTS6,
		Category("unknown-category"),
	} {
		err := Check(cat, "missing locally")
		if err != nil {
			t.Errorf("Check(%q) = %v, want nil outside strict CI", cat, err)
		}
	}

	t.Setenv(EnvStrict, "0")
	if Enabled() {
		t.Fatal("Enabled() = true, want false when TEAMSPEAK_CI_STRICT=0")
	}
}

func TestStrictRejectsMissingOrInvalidMatrix(t *testing.T) {
	t.Setenv(EnvStrict, "1")

	for _, raw := range []string{"", "ts5", "unknown", "  "} {
		t.Setenv(EnvMatrix, raw)
		_, err := ActiveMatrix()
		if !errors.Is(err, ErrInvalidMatrix) {
			t.Errorf("ActiveMatrix() with %q = %v, want ErrInvalidMatrix", raw, err)
		}
		err = Check(CategoryS3, "no s3")
		if !errors.Is(err, ErrInvalidMatrix) {
			t.Errorf("Check() with matrix %q = %v, want ErrInvalidMatrix", raw, err)
		}
	}
}

func TestStrictNormalizesMatrixCase(t *testing.T) {
	t.Setenv(EnvStrict, "1")
	t.Setenv(EnvMatrix, " TS6 ")

	got, err := ActiveMatrix()
	if err != nil || got != MatrixTS6 {
		t.Fatalf("ActiveMatrix() = (%q, %v), want (%q, nil)", got, err, MatrixTS6)
	}
}

func TestStrictTS3Allowlist(t *testing.T) {
	t.Setenv(EnvStrict, "1")
	t.Setenv(EnvMatrix, "ts3")

	allowed := []Category{
		CategoryS3,
		CategoryStreamTS6,
		CategoryTS6Only,
		CategoryTransportMismatch,
		CategoryPuzzleOptIn,
		CategoryDestructiveOptIn,
		CategoryX5OptIn,
	}
	for _, cat := range allowed {
		err := Check(cat, "expected on ts3")
		if err != nil {
			t.Errorf("Check(%q) on ts3 = %v, want nil", cat, err)
		}
	}

	forbidden := []Category{
		CategoryEnvMissing,
		CategoryFixtureMissing,
		CategoryTS3Only,
		CategoryTCPQueryOnly,
		CategoryStreamStopRace,
		Category("bogus"),
	}
	for _, cat := range forbidden {
		err := Check(cat, "should fail on ts3")
		if !errors.Is(err, ErrUnexpectedSkip) {
			t.Errorf("Check(%q) on ts3 = %v, want ErrUnexpectedSkip", cat, err)
		}
	}
}

func TestStrictTS6Allowlist(t *testing.T) {
	t.Setenv(EnvStrict, "1")
	t.Setenv(EnvMatrix, "ts6")

	allowed := []Category{
		CategoryTS3Only,
		CategoryTCPQueryOnly,
		CategoryTransportMismatch,
		CategoryPuzzleOptIn,
		CategoryDestructiveOptIn,
		CategoryX5OptIn,
		CategoryStreamStopRace,
	}
	for _, cat := range allowed {
		err := Check(cat, "expected on ts6")
		if err != nil {
			t.Errorf("Check(%q) on ts6 = %v, want nil", cat, err)
		}
	}

	forbidden := []Category{
		CategoryEnvMissing,
		CategoryFixtureMissing,
		CategoryS3,
		CategoryStreamTS6,
		CategoryTS6Only,
		Category("bogus"),
	}
	for _, cat := range forbidden {
		err := Check(cat, "should fail on ts6")
		if !errors.Is(err, ErrUnexpectedSkip) {
			t.Errorf("Check(%q) on ts6 = %v, want ErrUnexpectedSkip", cat, err)
		}
	}
}

func TestNeverAllowlistsMissingEnvOrFixture(t *testing.T) {
	for _, matrix := range []Matrix{MatrixTS3, MatrixTS6, Matrix("other")} {
		for _, cat := range []Category{CategoryEnvMissing, CategoryFixtureMissing} {
			if Allowed(matrix, cat) {
				t.Errorf("Allowed(%q, %q) = true, want false", matrix, cat)
			}
		}
	}
}

func TestSkipAndSkipfDispatch(t *testing.T) {
	t.Setenv(EnvStrict, "1")
	t.Setenv(EnvMatrix, "ts6")

	// Disallowed category must call Fatal and never Skip.
	rec := &recordingTB{TB: t}
	Skipf(rec, CategoryEnvMissing, "missing %s", "TEAMSPEAK_ADDR")
	if !rec.failed || rec.skipped {
		t.Fatalf("disallowed Skipf: failed=%t skipped=%t, want failed=true skipped=false", rec.failed, rec.skipped)
	}
	if !strings.Contains(rec.failedWith, "TEAMSPEAK_ADDR") ||
		!strings.Contains(rec.failedWith, string(CategoryEnvMissing)) {
		t.Errorf("disallowed failure message = %q, want env var and category", rec.failedWith)
	}

	// Allowlisted category must call Skip with the formatted reason and never Fatal.
	rec = &recordingTB{TB: t}
	Skipf(rec, CategoryTS3Only, "only on %s", "TS3")
	if rec.failed || !rec.skipped {
		t.Fatalf("allowed Skipf: failed=%t skipped=%t, want failed=false skipped=true", rec.failed, rec.skipped)
	}
	if rec.skippedWith != "only on TS3" {
		t.Errorf("skippedWith = %q, want %q", rec.skippedWith, "only on TS3")
	}

	// Outside strict CI, even CategoryEnvMissing skips normally.
	t.Setenv(EnvStrict, "")
	rec = &recordingTB{TB: t}
	Skip(rec, CategoryEnvMissing, "TEAMSPEAK_ADDR not set")
	if rec.failed || !rec.skipped || rec.skippedWith != "TEAMSPEAK_ADDR not set" {
		t.Fatalf("local Skip: failed=%t skipped=%t msg=%q", rec.failed, rec.skipped, rec.skippedWith)
	}
}
