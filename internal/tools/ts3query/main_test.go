package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	return ln
}

func startFakeTS3Server(t *testing.T, ln net.Listener, stop <-chan struct{}) {
	t.Helper()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "TS3\n\rWelcome to the TeamSpeak 3 ServerQuery interface.\n\r")
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			switch {
			case strings.HasPrefix(line, "login "):
				_, _ = io.WriteString(conn, "error id=0 msg=ok\n\r")
			case line == "serverinfo":
				_, _ = io.WriteString(conn, "virtualserver_default_server_group=8\n\rerror id=0 msg=ok\n\r")
			case line == "quit":
				_, _ = io.WriteString(conn, "error id=0 msg=ok\n\r")
				// Deliberately linger to verify sendRaw closes immediately
				// once it sees the final error status line after quit.
				select {
				case <-stop:
				case <-time.After(5 * time.Second):
				}

				return
			}
		}
	}()
}

func TestSendRaw_MultiCommandAndQuitClosesImmediately(t *testing.T) {
	ln := listenLocal(t)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	startFakeTS3Server(t, ln, stop)

	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var stdout, stderr bytes.Buffer
	start := time.Now()
	err = run(
		t.Context(),
		[]string{"send", "--host", host, "--port", port, "--timeout", "2s"},
		strings.NewReader("login serveradmin secret\r\nserverinfo\r\nquit\r\n"),
		&stdout,
		&stderr,
	)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("run send failed: %v (stderr=%q)", err, stderr.String())
	}
	if elapsed > time.Second {
		t.Fatalf("send waited too long (%s); expected immediate return after quit status", elapsed)
	}
	out := stdout.String()
	if !strings.Contains(out, "virtualserver_default_server_group=8") {
		t.Fatalf("missing serverinfo body in output: %q", out)
	}
	if strings.Count(out, "error id=0 msg=ok") != 3 {
		t.Fatalf("expected 3 ok status lines, got output: %q", out)
	}
}

func TestSendRaw_FailsOnEmptyOrBannerOnlyClose(t *testing.T) {
	cases := []struct {
		name    string
		payload string
	}{
		{name: "zero_bytes", payload: ""},
		{name: "banner_only_no_status", payload: "TS3\n\rWelcome\n\r"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln := listenLocal(t)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				if tc.payload != "" {
					_, _ = io.WriteString(conn, tc.payload)
				}
				_ = conn.Close()
			}()

			var stdout bytes.Buffer
			err := sendRaw(t.Context(), ln.Addr().String(), []byte("version\r\nquit\r\n"), time.Second, &stdout)
			if err == nil {
				t.Fatalf("expected error for %s, got nil (stdout=%q)", tc.name, stdout.String())
			}
		})
	}
}

func TestSendRaw_ReturnsServerRefusalErrorLine(t *testing.T) {
	ln := listenLocal(t)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "TS3\n\rerror id=524 msg=client\\sis\\sflooding\n\r")
		_ = conn.Close()
	}()

	var stdout bytes.Buffer
	err := sendRaw(t.Context(), ln.Addr().String(), []byte("instanceedit\r\nquit\r\n"), time.Second, &stdout)
	if err != nil {
		t.Fatalf("expected nil transport error when server returned error id=524, got %v", err)
	}
	if !strings.Contains(stdout.String(), "error id=524") {
		t.Fatalf("expected error id=524 in stdout, got %q", stdout.String())
	}
}

func TestSendRaw_FailsOnMidBatchEOFAfterOKStatus(t *testing.T) {
	ln := listenLocal(t)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "TS3\n\r")
		sc := bufio.NewScanner(conn)
		// Drain incoming commands so Close sends a clean FIN rather than RST,
		// but only answer login and use 1 before dropping the connection.
		answered := 0
		for sc.Scan() {
			if answered < 2 {
				_, _ = io.WriteString(conn, "error id=0 msg=ok\n\r")
				answered++
			}
			if strings.TrimSpace(sc.Text()) == "quit" {
				return
			}
		}
	}()

	var stdout bytes.Buffer
	payload := []byte("login serveradmin secret\r\nuse 1\r\nserverinfo\r\nquit\r\n")
	err := sendRaw(t.Context(), ln.Addr().String(), payload, time.Second, &stdout)
	if !errors.Is(err, errTruncated) {
		t.Fatalf("expected errTruncated on mid-batch EOF after error id=0, got %v", err)
	}
}

func TestSendRaw_SucceedsWhenQuitClosesAfterAllCommandsAnswered(t *testing.T) {
	ln := listenLocal(t)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "TS3\n\r")
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "quit" {
				return
			}
			if line == "serverinfo" {
				_, _ = io.WriteString(conn, "virtualserver_default_server_group=8\n\r")
			}
			_, _ = io.WriteString(conn, "error id=0 msg=ok\n\r")
		}
	}()

	var stdout bytes.Buffer
	payload := []byte("login serveradmin secret\r\nuse 1\r\nserverinfo\r\nquit\r\n")
	err := sendRaw(t.Context(), ln.Addr().String(), payload, time.Second, &stdout)
	if err != nil {
		t.Fatalf("expected nil error when server closes cleanly on quit after answering all commands, got %v", err)
	}
}

func TestWait_RawRetriesUntilBannerArrives(t *testing.T) {
	ln := listenLocal(t)
	var attempts atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if attempts.Add(1) < 3 {
				// Simulate Docker port proxy accepting TCP before ts3server binds.
				_ = conn.Close()

				continue
			}
			_, _ = io.WriteString(conn, "TS3\n\rWelcome\n\r")
			_ = conn.Close()
		}
	}()

	var stdout, stderr bytes.Buffer
	err := run(
		t.Context(),
		[]string{"wait", "--timeout", "3s", "--interval", "25ms", "--probe-timeout", "200ms", "raw:" + ln.Addr().String()},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("wait raw failed: %v", err)
	}
	if attempts.Load() < 3 {
		t.Fatalf("expected at least 3 attempts before banner arrived, got %d", attempts.Load())
	}
	if !strings.Contains(stdout.String(), "answered after") {
		t.Fatalf("expected readiness summary on stdout, got %q", stdout.String())
	}
}

func TestWait_SSHRequiresClientIdentificationFirst(t *testing.T) {
	ln := listenLocal(t)
	gotClientBanner := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// Like TS3's libssh: read client identification BEFORE sending server banner.
		line, readErr := bufio.NewReader(conn).ReadString('\n')
		if readErr != nil {
			return
		}
		gotClientBanner <- line
		if strings.HasPrefix(line, "SSH-2.0-") {
			_, _ = io.WriteString(conn, "SSH-2.0-libssh_0.10.6\r\n")
		}
	}()

	var stdout, stderr bytes.Buffer
	err := run(
		t.Context(),
		[]string{"wait", "--timeout", "3s", "--interval", "25ms", "--probe-timeout", "500ms", "ssh:" + ln.Addr().String()},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("wait ssh failed: %v", err)
	}
	select {
	case banner := <-gotClientBanner:
		if banner != sshClientBanner {
			t.Fatalf("client sent %q, want %q", banner, sshClientBanner)
		}
	default:
		t.Fatal("server never received client SSH banner")
	}
}

func TestWait_HTTPSucceedsOnNon200Status(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	addr := strings.TrimPrefix(srv.URL, "http://")
	var stdout, stderr bytes.Buffer
	err := run(
		t.Context(),
		[]string{"wait", "--timeout", "2s", "--interval", "25ms", "--probe-timeout", "500ms", "http:" + addr},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("wait http failed: %v", err)
	}
}

func TestWait_TimesOutAndValidatesTargets(t *testing.T) {
	ln := listenLocal(t)
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	var stdout, stderr bytes.Buffer
	err := run(
		t.Context(),
		[]string{"wait", "--timeout", "150ms", "--interval", "25ms", "--probe-timeout", "50ms", "raw:" + closedAddr},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err == nil {
		t.Fatal("expected timeout error on closed port, got nil")
	}

	badErr := run(t.Context(), []string{"wait", "invalid-spec"}, strings.NewReader(""), &stdout, &stderr)
	if badErr == nil {
		t.Fatal("expected error for invalid wait target")
	}
	badSub := run(t.Context(), []string{"unknown"}, strings.NewReader(""), &stdout, &stderr)
	if badSub == nil {
		t.Fatal("expected error for unknown subcommand")
	}
}
