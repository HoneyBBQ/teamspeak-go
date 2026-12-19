// Command ciplan computes fail-closed CI path filters and balanced live
// integration test shards for GitHub Actions.
//
//	ciplan changes
//	ciplan shards matrix
//	ciplan shards run --shard <name> --family <ts3|ts6> [--cover-dir <dir>]
//	ciplan shards run --mode <instance|idle> --family <ts3|ts6> [--cover-dir <dir>]
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

var errUsage = errors.New("usage: ciplan <changes|shards> [args]")

func main() {
	err := run(context.Background(), os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ciplan:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "changes":
		return runChanges(ctx, getenv, stdout, stderr)
	case "shards":
		return runShards(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("%w: unknown subcommand %q", errUsage, args[0])
	}
}
