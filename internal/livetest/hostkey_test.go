package livetest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func startFakeSSHServer(t *testing.T, dropFirst int32) (string, ssh.PublicKey, *atomic.Int32) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var accepts atomic.Int32
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			n := accepts.Add(1)
			go func(c net.Conn, attempt int32) {
				defer func() { _ = c.Close() }()
				if attempt <= dropFirst {
					return
				}
				srvConn, _, _, hsErr := ssh.NewServerConn(c, cfg)
				if hsErr == nil {
					_ = srvConn.Close()
				}
			}(conn, n)
		}
	}()

	return ln.Addr().String(), signer.PublicKey(), &accepts
}

func fastProbeTimers(t *testing.T) {
	t.Helper()
	origRetry, origTeardown := probeRetryDelay, probeTeardown
	probeRetryDelay = 5 * time.Millisecond
	probeTeardown = 0
	t.Cleanup(func() {
		probeRetryDelay = origRetry
		probeTeardown = origTeardown
	})
}

func TestPresentedHostKeyMemoizesPerAddress(t *testing.T) {
	fastProbeTimers(t)
	addr, wantKey, accepts := startFakeSSHServer(t, 0)

	for i := range 5 {
		got := PresentedHostKey(t, addr)
		if !bytes.Equal(got.Marshal(), wantKey.Marshal()) {
			t.Fatalf("call %d: key mismatch", i)
		}
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("server accepted %d connections, want 1 memoized probe", got)
	}
}

func TestPresentedHostKeyRetriesTransientEOF(t *testing.T) {
	fastProbeTimers(t)
	addr, wantKey, accepts := startFakeSSHServer(t, 2)

	got := PresentedHostKey(t, addr)
	if !bytes.Equal(got.Marshal(), wantKey.Marshal()) {
		t.Fatal("key mismatch after transient EOF retries")
	}
	if n := accepts.Load(); n != 3 {
		t.Fatalf("server accepted %d connections, want 3 (2 dropped + 1 succeeded)", n)
	}
	// A subsequent call must reuse the cached key without re-dialing.
	_ = PresentedHostKey(t, addr)
	if n := accepts.Load(); n != 3 {
		t.Fatalf("server accepted %d connections after caching, want 3", n)
	}
}

func TestKnownHostsForEnvOverrideAndGeneratedFile(t *testing.T) {
	fastProbeTimers(t)
	addr, wantKey, accepts := startFakeSSHServer(t, 0)

	t.Run("env override skips probe", func(t *testing.T) {
		custom := WriteKnownHosts(t, addr, wantKey)
		t.Setenv(EnvSSHKnownHosts, custom)
		if got := KnownHostsFor(t, addr); got != custom {
			t.Fatalf("KnownHostsFor = %q, want %q", got, custom)
		}
		if n := accepts.Load(); n != 0 {
			t.Fatalf("env override still probed server %d times", n)
		}
	})

	t.Run("probes once and writes valid known_hosts", func(t *testing.T) {
		t.Setenv(EnvSSHKnownHosts, "")
		first := KnownHostsFor(t, addr)
		second := KnownHostsFor(t, addr)
		if n := accepts.Load(); n != 1 {
			t.Fatalf("server accepted %d probes across two KnownHostsFor calls, want 1", n)
		}
		for _, path := range []string{first, second} {
			cb, err := knownhosts.New(path)
			if err != nil {
				t.Fatalf("knownhosts.New(%q): %v", path, err)
			}
			tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
			if err != nil {
				t.Fatalf("ResolveTCPAddr: %v", err)
			}
			err = cb(addr, tcpAddr, wantKey)
			if err != nil {
				t.Errorf("callback rejected presented key from %q: %v", path, err)
			}
		}
	})
}
