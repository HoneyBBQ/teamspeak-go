// Package teststrict enforces a CI zero-silent-skip gate for live integration
// tests.
//
// Locally (when TEAMSPEAK_CI_STRICT is unset or not "1"), live integration
// tests skip normally when fixture environment variables are absent or a
// server family does not support a feature.
//
// In CI (TEAMSPEAK_CI_STRICT=1), TEAMSPEAK_CI_MATRIX ("ts3" or "ts6") selects
// an explicit allowlist of skip categories that are genuinely inapplicable to
// that matrix leg. Every other skip — a missing fixture variable, missing
// server permissions, or an unexpected skip category — fails the test loudly
// instead of passing silently with zero assertions.
package teststrict

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Environment variables controlling strict CI skip enforcement.
const (
	// EnvStrict enables strict skip enforcement when set to "1".
	EnvStrict = "TEAMSPEAK_CI_STRICT"
	// EnvMatrix names the active CI server family ("ts3" or "ts6").
	EnvMatrix = "TEAMSPEAK_CI_MATRIX"
)

// Matrix identifies the TeamSpeak server family of a CI matrix leg.
type Matrix string

// Supported CI matrix families.
const (
	MatrixTS3 Matrix = "ts3"
	MatrixTS6 Matrix = "ts6"
)

// Category classifies why a live integration test wants to skip.
type Category string

// Named skip categories evaluated against the active CI matrix allowlist.
const (
	// CategoryS3 marks TS6 S3 file transfer tests (unavailable on TS3).
	CategoryS3 Category = "s3"
	// CategoryStreamTS6 marks TS6 screen-share / WebRTC signalling tests
	// (unavailable on TS3).
	CategoryStreamTS6 Category = "stream-ts6"
	// CategoryTS6Only marks TS6-only features (banfind, bans notifications,
	// guest ServerQuery).
	CategoryTS6Only Category = "ts6-only"
	// CategoryTS3Only marks TS3-only behavior (no-streams refusal, no-guest
	// refusal, no-banfind refusal).
	CategoryTS3Only Category = "ts3-only"
	// CategoryTCPQueryOnly marks raw TCP 10011 ServerQuery tests (dropped in
	// TS6).
	CategoryTCPQueryOnly Category = "tcp-query-only"
	// CategoryTransportMismatch marks per-transport branches inside a
	// multi-transport test (e.g. WebQuery lacks push events, ordering, and
	// transfer-port file commands; voice variants run once beside SSH; TS3
	// WebQuery has no instance level).
	CategoryTransportMismatch Category = "transport-mismatch"
	// CategoryPuzzleOptIn marks the opt-in high-puzzle flood test
	// (TEAMSPEAK_EXPECT_PUZZLE_LEVEL).
	CategoryPuzzleOptIn Category = "puzzle-opt-in"
	// CategoryDestructiveOptIn marks destructive instance tests
	// (TEAMSPEAK_QUERY_DESTRUCTIVE, TEAMSPEAK_QUERY_STOP_INSTANCE) and
	// commands that would mutate shared fixture admin credentials.
	CategoryDestructiveOptIn Category = "destructive-opt-in"
	// CategoryX5OptIn marks long opt-in X5 voice measurement tests
	// (X5=1, X5_WRAP_FULL=1).
	CategoryX5OptIn Category = "x5-opt-in"
	// CategoryStreamStopRace marks the inherent timing race on TS6 when an
	// out-of-channel stream-stop arrives before a stale watch check.
	CategoryStreamStopRace Category = "stream-stop-race"
	// CategoryEnvMissing marks a missing fixture/server environment variable.
	// Never allowlisted under TEAMSPEAK_CI_STRICT=1.
	CategoryEnvMissing Category = "env-missing"
	// CategoryFixtureMissing marks missing server state, groups, channels, or
	// insufficient permissions. Never allowlisted under TEAMSPEAK_CI_STRICT=1.
	CategoryFixtureMissing Category = "fixture-missing"
)

var (
	// ErrInvalidMatrix indicates TEAMSPEAK_CI_MATRIX is missing or unrecognized
	// while TEAMSPEAK_CI_STRICT=1 is active.
	ErrInvalidMatrix = errors.New("invalid CI matrix")
	// ErrUnexpectedSkip indicates a test attempted a skip category that is not
	// allowlisted for the active CI matrix leg.
	ErrUnexpectedSkip = errors.New("unexpected skip in strict CI")
)

var allowlist = map[Matrix]map[Category]bool{
	MatrixTS3: {
		CategoryS3:                true,
		CategoryStreamTS6:         true,
		CategoryTS6Only:           true,
		CategoryTransportMismatch: true,
		CategoryPuzzleOptIn:       true,
		CategoryDestructiveOptIn:  true,
		CategoryX5OptIn:           true,
	},
	MatrixTS6: {
		CategoryTS3Only:           true,
		CategoryTCPQueryOnly:      true,
		CategoryTransportMismatch: true,
		CategoryPuzzleOptIn:       true,
		CategoryDestructiveOptIn:  true,
		CategoryX5OptIn:           true,
		CategoryStreamStopRace:    true,
	},
}

// Enabled reports whether strict CI skip enforcement (TEAMSPEAK_CI_STRICT=1)
// is active.
func Enabled() bool {
	return os.Getenv(EnvStrict) == "1"
}

// ActiveMatrix resolves TEAMSPEAK_CI_MATRIX ("ts3" or "ts6") or returns an
// error wrapping ErrInvalidMatrix when missing or unrecognized.
func ActiveMatrix() (Matrix, error) {
	raw := os.Getenv(EnvMatrix)
	switch Matrix(strings.ToLower(strings.TrimSpace(raw))) {
	case MatrixTS3:
		return MatrixTS3, nil
	case MatrixTS6:
		return MatrixTS6, nil
	default:
		return "", fmt.Errorf("[%s=1] %w: %s must be %q or %q (got %q)",
			EnvStrict, ErrInvalidMatrix, EnvMatrix, MatrixTS3, MatrixTS6, raw)
	}
}

// Allowed reports whether category is explicitly allowlisted to skip on matrix.
func Allowed(matrix Matrix, category Category) bool {
	return allowlist[matrix][category]
}

// Check evaluates whether skipping under category is permitted in the current
// environment. Outside TEAMSPEAK_CI_STRICT=1 it always returns nil. Under
// TEAMSPEAK_CI_STRICT=1 it returns an error if TEAMSPEAK_CI_MATRIX is missing
// or invalid, or if category is not allowlisted for the active matrix leg.
func Check(category Category, reason string) error {
	if !Enabled() {
		return nil
	}
	matrix, err := ActiveMatrix()
	if err != nil {
		return err
	}
	if Allowed(matrix, category) {
		return nil
	}

	return fmt.Errorf("[%s=1] %w in %q matrix leg (category=%q): %s",
		EnvStrict, ErrUnexpectedSkip, matrix, category, reason)
}

// Skip replaces tb.Skip in live integration tests. Outside strict CI it skips
// unconditionally. Under TEAMSPEAK_CI_STRICT=1 it skips only when category is
// allowlisted for TEAMSPEAK_CI_MATRIX; otherwise it fails the test loudly.
func Skip(tb testing.TB, category Category, reason string) {
	tb.Helper()
	err := Check(category, reason)
	if err != nil {
		tb.Fatal(err)

		return
	}
	tb.Skip(reason)
}

// Skipf formats reason and delegates to Skip.
func Skipf(tb testing.TB, category Category, format string, args ...any) {
	tb.Helper()
	Skip(tb, category, fmt.Sprintf(format, args...))
}
