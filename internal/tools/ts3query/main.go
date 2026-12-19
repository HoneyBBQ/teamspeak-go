// Command ts3query talks raw TeamSpeak ServerQuery TCP and checks protocol-level
// readiness of TeamSpeak 3 and TeamSpeak 6 query listeners.
//
// It exists so scripts/ts3-fixture.sh and GitHub Actions do not need external
// netcat packages or fixed sleeps:
//
//	ts3query send --host 127.0.0.1 --port 10011 [--timeout 10s] < commands.txt
//	ts3query wait --timeout 60s raw:127.0.0.1:10011 ssh:127.0.0.1:10022 http:127.0.0.1:10080
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	defaultSendTimeout  = 10 * time.Second
	defaultWaitTimeout  = 60 * time.Second
	defaultWaitInterval = 250 * time.Millisecond
	defaultProbeTimeout = 2 * time.Second
	sshClientBanner     = "SSH-2.0-ready\r\n"
	bannerReadLimit     = 256
)

var (
	errUsage        = errors.New("usage: ts3query <send|wait> [flags]")
	errMissingPort  = errors.New("--port is required")
	errNoStatus     = errors.New("ServerQuery closed without returning an error status")
	errTruncated    = errors.New("ServerQuery closed before answering all commands")
	errWaitTargets  = errors.New("at least one wait target is required")
	errTargetFormat = errors.New("wait target must be <raw|ssh|http>:<addr>")
	errWaitTimeout  = errors.New("ServerQuery target did not answer in time")
	errBadBanner    = errors.New("unexpected protocol banner")
)

func main() {
	err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ts3query:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "send":
		return runSend(ctx, args[1:], stdin, stdout, stderr)
	case "wait":
		return runWait(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("%w: unknown subcommand %q", errUsage, args[0])
	}
}

func runSend(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "127.0.0.1", "ServerQuery host")
	port := fs.String("port", "", "ServerQuery TCP port")
	timeout := fs.Duration("timeout", defaultSendTimeout, "overall dial, write, and read timeout")
	err := fs.Parse(args)
	if err != nil {
		return err
	}
	if *port == "" {
		return errMissingPort
	}

	payload, err := io.ReadAll(stdin)
	if err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}

	return sendRaw(ctx, net.JoinHostPort(*host, *port), payload, *timeout, stdout)
}

// countCommands counts non-empty ServerQuery command lines in payload and
// reports whether the last non-empty command is "quit".
func countCommands(payload []byte) (int, bool) {
	count := 0
	last := ""
	for line := range strings.Lines(string(payload)) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		count++
		last = trimmed
	}

	return count, strings.EqualFold(last, "quit")
}

// sendRaw sends payload to addr over raw ServerQuery TCP, copying the reply to
// stdout. It returns as soon as the server closes the connection or emits the
// final "error id=" status line for a payload ending in "quit".
func sendRaw(ctx context.Context, addr string, payload []byte, timeout time.Duration, stdout io.Writer) error {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}
	err = conn.SetDeadline(time.Now().Add(timeout))
	if err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}
	_, err = conn.Write(payload)
	if err != nil {
		return fmt.Errorf("write payload: %w", err)
	}

	expectedErrors, endsWithQuit := countCommands(payload)

	return readRawResponse(conn, stdout, expectedErrors, endsWithQuit)
}

func readRawResponse(r io.Reader, stdout io.Writer, expectedErrors int, endsWithQuit bool) error {
	br := bufio.NewReader(r)
	statusCount := 0
	hadNonZeroError := false
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			_, werr := stdout.Write(line)
			if werr != nil {
				return fmt.Errorf("write stdout: %w", werr)
			}
			ok, nonZero := parseErrorStatus(line)
			if ok {
				statusCount++
				hadNonZeroError = hadNonZeroError || nonZero
			}
			if endsWithQuit && expectedErrors > 0 && statusCount >= expectedErrors {
				return nil
			}
		}
		if err != nil {
			return finishRawRead(err, statusCount, expectedErrors, endsWithQuit, hadNonZeroError)
		}
	}
}

func finishRawRead(err error, statusCount, expectedErrors int, endsWithQuit, hadNonZeroError bool) error {
	if hadNonZeroError {
		return nil
	}
	minRequired := max(expectedErrors, 1)
	if endsWithQuit && expectedErrors > 1 {
		minRequired = expectedErrors - 1
	}
	peerClosed := errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
	if peerClosed && statusCount >= minRequired {
		return nil
	}
	if errors.Is(err, io.EOF) {
		if statusCount == 0 {
			return errNoStatus
		}

		return fmt.Errorf("%w: got %d of at least %d status lines", errTruncated, statusCount, minRequired)
	}

	return fmt.Errorf("read response after %d/%d statuses: %w", statusCount, expectedErrors, err)
}

func parseErrorStatus(line []byte) (bool, bool) {
	trimmed := bytes.TrimSpace(line)
	rest, ok := bytes.CutPrefix(trimmed, []byte("error id="))
	if !ok {
		return false, false
	}
	code, _, _ := bytes.Cut(rest, []byte(" "))

	return true, !bytes.Equal(code, []byte("0"))
}

func runWait(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("wait", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", defaultWaitTimeout, "maximum wait per target")
	interval := fs.Duration("interval", defaultWaitInterval, "retry interval between probes")
	probeTimeout := fs.Duration("probe-timeout", defaultProbeTimeout, "timeout for each individual probe")
	err := fs.Parse(args)
	if err != nil {
		return err
	}
	targets := fs.Args()
	if len(targets) == 0 {
		return errWaitTargets
	}

	for _, rawTarget := range targets {
		target, err := parseWaitTarget(rawTarget)
		if err != nil {
			return err
		}
		elapsed, err := waitForTarget(ctx, target, *timeout, *interval, *probeTimeout)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "ServerQuery %s answered after %s\n", rawTarget, elapsed.Round(time.Millisecond))
		if err != nil {
			return err
		}
	}

	return nil
}

type waitTarget struct {
	kind string
	addr string
}

func parseWaitTarget(raw string) (waitTarget, error) {
	kind, addr, ok := strings.Cut(raw, ":")
	if !ok || addr == "" {
		return waitTarget{}, fmt.Errorf("%w: %q", errTargetFormat, raw)
	}
	switch kind {
	case "raw", "ssh", "http":
		return waitTarget{kind: kind, addr: addr}, nil
	default:
		return waitTarget{}, fmt.Errorf("%w: unsupported kind %q", errTargetFormat, kind)
	}
}

func waitForTarget(
	ctx context.Context,
	target waitTarget,
	timeout, interval, probeTimeout time.Duration,
) (time.Duration, error) {
	start := time.Now()
	deadline := start.Add(timeout)
	var lastErr error

	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, fmt.Errorf("%w (%s:%s after %s): %w", errWaitTimeout, target.kind, target.addr, timeout, lastErr)
		}
		stepTimeout := min(probeTimeout, remaining)
		err := probeTarget(ctx, target, stepTimeout)
		if err == nil {
			return time.Since(start), nil
		}
		lastErr = err

		sleepFor := min(interval, time.Until(deadline))
		if sleepFor <= 0 {
			return 0, fmt.Errorf("%w (%s:%s after %s): %w", errWaitTimeout, target.kind, target.addr, timeout, lastErr)
		}
		timer := time.NewTimer(sleepFor)
		select {
		case <-ctx.Done():
			timer.Stop()

			return 0, ctx.Err()
		case <-timer.C:
		}
	}
}

func probeTarget(ctx context.Context, target waitTarget, timeout time.Duration) error {
	switch target.kind {
	case "raw":
		return probeRawBanner(ctx, target.addr, timeout)
	case "ssh":
		return probeSSHBanner(ctx, target.addr, timeout)
	case "http":
		return probeHTTP(ctx, target.addr, timeout)
	default:
		return fmt.Errorf("%w: %q", errTargetFormat, target.kind)
	}
}

func probeRawBanner(ctx context.Context, addr string, timeout time.Duration) error {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	err = conn.SetDeadline(time.Now().Add(timeout))
	if err != nil {
		return err
	}
	buf := make([]byte, bannerReadLimit)
	n, err := conn.Read(buf)
	if n > 0 && bytes.Contains(buf[:n], []byte("TS3")) {
		return nil
	}
	if err != nil {
		return err
	}

	return fmt.Errorf("%w: got %q on raw port %s", errBadBanner, string(buf[:n]), addr)
}

// probeSSHBanner sends the client SSH identification string before reading:
// TeamSpeak 3's libssh waits for the client banner before sending its own.
func probeSSHBanner(ctx context.Context, addr string, timeout time.Duration) error {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	err = conn.SetDeadline(time.Now().Add(timeout))
	if err != nil {
		return err
	}
	_, err = io.WriteString(conn, sshClientBanner)
	if err != nil {
		return err
	}
	buf := make([]byte, bannerReadLimit)
	n, err := conn.Read(buf)
	if n > 0 && bytes.HasPrefix(buf[:n], []byte("SSH-")) {
		return nil
	}
	if err != nil {
		return err
	}

	return fmt.Errorf("%w: got %q on ssh port %s", errBadBanner, string(buf[:n]), addr)
}

func probeHTTP(ctx context.Context, addr string, timeout time.Duration) error {
	targetURL := addr
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = "http://" + addr + "/1/version"
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	return nil
}
