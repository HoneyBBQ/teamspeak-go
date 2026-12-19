// Package livetest holds what the live tests of more than one package share.
package livetest

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/honeybbq/teamspeak-go/internal/sshalgo"
)

// EnvSSHKnownHosts is a known_hosts file to verify the SSH host key against,
// when the caller has one. Without it the tests record the key the server
// presents and verify against that, so the check itself is always exercised;
// there is deliberately no way to accept any key.
const EnvSSHKnownHosts = "TEAMSPEAK_QUERY_SSH_KNOWN_HOSTS"

// errKeyRecorded ends the probe dial once the host key has been captured,
// before any authentication: the check runs first, which is the point.
var errKeyRecorded = errors.New("the host key has been recorded")

// Probe timing knobs. A TeamSpeak 3 server that is still tearing down an
// aborted SSH handshake accepts the next connection and drops it immediately
// with EOF (0–3 ms window on TS3 3.13.x), so the process probes each address
// once, retries transient dial EOFs, and waits briefly after the one-time
// probe closes before returning the key to callers.
var (
	probeAttempts   = 3
	probeDialWait   = 5 * time.Second
	probeRetryDelay = 150 * time.Millisecond
	probeTeardown   = 50 * time.Millisecond
)

type hostKeySlot struct {
	key ssh.PublicKey
	mu  sync.Mutex
}

var (
	hostKeyMu    sync.Mutex
	hostKeyCache = make(map[string]*hostKeySlot)
)

func slotFor(addr string) *hostKeySlot {
	hostKeyMu.Lock()
	defer hostKeyMu.Unlock()
	slot, ok := hostKeyCache[addr]
	if !ok {
		slot = &hostKeySlot{}
		hostKeyCache[addr] = slot
	}

	return slot
}

func probeOnce(addr string) (ssh.PublicKey, error) {
	var key ssh.PublicKey
	probe := &ssh.ClientConfig{
		User: "probe",
		Auth: []ssh.AuthMethod{ssh.Password("")},
		// The same preference the client has, or a TeamSpeak 3 server's
		// signature is refused before the key can be read.
		HostKeyAlgorithms: sshalgo.HostKeyAlgorithms(),
		HostKeyCallback: func(_ string, _ net.Addr, presented ssh.PublicKey) error {
			key = presented

			return errKeyRecorded
		},
		Timeout: probeDialWait,
	}
	// The dial is expected to fail — the callback refuses the key — which is
	// what ends the probe after the key has been captured.
	conn, err := ssh.Dial("tcp", addr, probe)
	if conn != nil {
		_ = conn.Close()
	}

	return key, err
}

func presentedHostKey(tb testing.TB, addr string) (ssh.PublicKey, bool) {
	tb.Helper()
	slot := slotFor(addr)
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.key != nil {
		return slot.key, false
	}

	var lastErr error
	for attempt := 1; attempt <= probeAttempts; attempt++ {
		key, err := probeOnce(addr)
		if key != nil {
			// Let the server finish closing the aborted probe handshake before
			// the caller immediately dials its real SSH session.
			if probeTeardown > 0 {
				time.Sleep(probeTeardown)
			}
			slot.key = key

			return key, true
		}
		lastErr = err
		if attempt < probeAttempts && probeRetryDelay > 0 {
			time.Sleep(time.Duration(attempt) * probeRetryDelay)
		}
	}
	tb.Fatalf("the server at %s presented no host key (last error: %v)", addr, lastErr)

	return nil, false
}

// PresentedHostKey returns the host key the server at addr presents, memoized
// per address for the lifetime of the test process so repeated SSH tests do
// not repeatedly open and abort SSH handshakes against TeamSpeak 3's libssh.
func PresentedHostKey(t *testing.T, addr string) ssh.PublicKey {
	t.Helper()
	key, _ := presentedHostKey(t, addr)

	return key
}

// WriteKnownHosts writes a known_hosts file holding key for the host at addr,
// in a directory the test owns.
func WriteKnownHosts(t *testing.T, addr string, key ssh.PublicKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	err := os.WriteFile(path, []byte(knownhosts.Line([]string{addr}, key)+"\n"), 0o600)
	if err != nil {
		t.Fatalf("writing known_hosts: %v", err)
	}

	return path
}

// KnownHostsFor returns the known_hosts file an SSH test verifies against: the
// one the caller named, or one recorded from the server itself. The host key
// probe is memoized per address across tests so the server is probed once per
// process. There is no path that accepts any key, so the check is exercised
// either way.
func KnownHostsFor(t *testing.T, addr string) string {
	t.Helper()
	if path := os.Getenv(EnvSSHKnownHosts); path != "" {
		return path
	}

	key, probed := presentedHostKey(t, addr)
	if probed {
		t.Logf("verifying %s against the key it presented: %s", addr, ssh.FingerprintSHA256(key))
	}

	return WriteKnownHosts(t, addr, key)
}
