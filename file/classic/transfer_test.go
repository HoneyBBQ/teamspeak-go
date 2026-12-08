package classic_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/file/classic"
)

const (
	testKey  = "itRNdsIOvcBiBg/Xj4Ge51ZSrsShHuid"
	traceKey = "secret-transfer-key-123"
)

var (
	errMustNotDial  = errors.New("must not dial")
	errTestRefused  = errors.New("refused")
	errTraceRefused = errors.New("refused")
)

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

var _ classic.Dialer = (*net.Dialer)(nil)

func pipeDialer(t *testing.T) (classic.Dialer, net.Conn) {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})

	return dialerFunc(func(context.Context, string, string) (net.Conn, error) { return client, nil }), server
}

func viaDialer(d classic.Dialer) classic.TransferOptions {
	return classic.TransferOptions{Dialer: d}
}

func idleOptions(d classic.Dialer) classic.TransferOptions {
	return classic.TransferOptions{Dialer: d, IdleTimeout: 50 * time.Millisecond}
}

func requireIdleError(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, classic.ErrTransfer) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, want ErrTransfer wrapping os.ErrDeadlineExceeded", err)
	}
}

type transferServer struct {
	t      *testing.T
	serve  func(conn net.Conn)
	rows   map[string][]map[string]string
	errs   map[string]error
	host   string
	dialed []string
	sent   []string
}

func (s *transferServer) Send(_ context.Context, req teamspeak.Request) ([]map[string]string, error) {
	s.sent = append(s.sent, req.Command())

	return s.rows[req.Command()], s.errs[req.Command()]
}

func (s *transferServer) RemoteHost() string { return s.host }

func (s *transferServer) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	s.dialed = append(s.dialed, network+" "+addr)
	server, client := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		key := make([]byte, len(testKey))
		_, err := io.ReadFull(server, key)
		if err != nil || string(key) != testKey {
			s.t.Errorf("the transfer key was %q, %v", key, err)

			return
		}
		s.serve(server)
	}()

	return client, nil
}

func newTransferServer(t *testing.T, host string) *transferServer {
	t.Helper()

	return &transferServer{t: t, host: host, rows: map[string][]map[string]string{}, errs: map[string]error{}}
}

func serveUpload(server net.Conn, want int, delay time.Duration) <-chan []byte {
	done := make(chan []byte, 1)
	go func() {
		_, _ = io.ReadFull(server, make([]byte, len("key")))
		got := make([]byte, want)
		n, _ := io.ReadFull(server, got)
		time.Sleep(delay)
		_ = server.Close()
		done <- got[:n]
	}()

	return done
}

func TestUpload_NegotiatesAndSendsUsingRemoteHostAndOverrides(t *testing.T) {
	srv := newTransferServer(t, "ts.example")
	srv.rows["ftinitupload"] = []map[string]string{{
		"clientftfid": "1", "serverftfid": "2", "ftkey": testKey, "port": "30033", "seekpos": "0", "proto": "0",
	}}
	srv.rows["ftgetfileinfo"] = []map[string]string{{"name": "a.txt", "size": "5", "datetime": "0", "type": "1"}}
	var got []byte
	done := make(chan struct{})
	srv.serve = func(conn net.Conn) {
		got = make([]byte, 5)
		_, _ = io.ReadFull(conn, got)
		close(done)
	}

	f := classic.New(srv, classic.Options{Transfer: classic.TransferOptions{Dialer: srv}})
	err := f.Upload(t.Context(), 5, "docs/a.txt", []byte("hello"), classic.UploadOptions{Overwrite: true})
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if string(got) != "hello" {
		t.Errorf("the server received %q, want hello", got)
	}
	if len(srv.dialed) != 1 || srv.dialed[0] != "tcp ts.example:30033" {
		t.Errorf("dialed %v, want tcp ts.example:30033", srv.dialed)
	}

	// Explicit Transfer.Host overrides RemoteHost, and IPv6 bare hosts bracket cleanly.
	srv.host = "ignored.example"
	srv.dialed = nil
	done = make(chan struct{})
	f6 := classic.New(srv, classic.Options{Transfer: classic.TransferOptions{Host: "::1", Dialer: srv}})
	err = f6.Upload(t.Context(), 5, "docs/a.txt", []byte("hello"), classic.UploadOptions{Overwrite: true})
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if len(srv.dialed) != 1 || srv.dialed[0] != "tcp [::1]:30033" {
		t.Errorf("IPv6 dialed %v, want tcp [::1]:30033", srv.dialed)
	}
}

func TestUpload_DialsTheConnectionsHostIgnoringWireIP(t *testing.T) {
	srv := newTransferServer(t, "ts.example")
	srv.rows["ftinitupload"] = []map[string]string{{
		"clientftfid": "1", "serverftfid": "2", "ftkey": testKey, "port": "30033", "ip": "10.0.0.7",
	}}
	srv.rows["ftgetfileinfo"] = []map[string]string{{"name": "a", "size": "1", "datetime": "0", "type": "1"}}
	srv.serve = func(conn net.Conn) { _, _ = io.ReadFull(conn, make([]byte, 1)) }

	err := classic.New(srv, classic.Options{}).Upload(t.Context(), 5, "/a", []byte("x"),
		classic.UploadOptions{Transfer: classic.TransferOptions{Dialer: srv}})
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.dialed) != 1 || srv.dialed[0] != "tcp ts.example:30033" {
		t.Errorf("dialed %v, want the connection's host", srv.dialed)
	}
}

func TestUpload_ARefusalIsTheServersAndNothingIsDialled(t *testing.T) {
	srv := newTransferServer(t, "h")
	srv.errs["ftinitupload"] = &teamspeak.ServerError{Code: errcode.PermissionsClientInsufficient}

	err := classic.New(srv, classic.Options{}).Upload(t.Context(), 5, "/a", []byte("x"),
		classic.UploadOptions{Transfer: classic.TransferOptions{Dialer: srv}})
	if !errors.Is(err, errcode.PermissionsClientInsufficient) || len(srv.dialed) != 0 {
		t.Errorf("err = %v, dialed %v, want the refusal and no dial", err, srv.dialed)
	}
}

func TestDownload_NegotiatesAndReturnsTheBytes(t *testing.T) {
	srv := newTransferServer(t, "ts.example")
	srv.rows["ftinitdownload"] = []map[string]string{{
		"clientftfid": "1", "serverftfid": "2", "ftkey": testKey, "port": "30033", "size": "5",
	}}
	srv.serve = func(conn net.Conn) { _, _ = conn.Write([]byte("hello")) }

	got, err := classic.New(srv, classic.Options{}).Download(t.Context(), 5, "/a.txt",
		classic.DownloadOptions{Transfer: classic.TransferOptions{Dialer: srv}})
	if err != nil || !bytes.Equal(got, []byte("hello")) {
		t.Errorf("got %q, %v, want hello", got, err)
	}
	if len(srv.dialed) != 1 || srv.dialed[0] != "tcp ts.example:30033" {
		t.Errorf("dialed %v", srv.dialed)
	}
}

func TestDownload_RefusesAFileOverTheLimitBeforeDialling(t *testing.T) {
	srv := newTransferServer(t, "h")
	srv.rows["ftinitdownload"] = []map[string]string{{
		"clientftfid": "1", "serverftfid": "2", "ftkey": testKey, "port": "30033", "size": "100",
	}}

	got, err := classic.New(srv, classic.Options{MaxSize: 99}).Download(t.Context(), 5, "/big",
		classic.DownloadOptions{Transfer: classic.TransferOptions{Dialer: srv}})
	if !errors.Is(err, classic.ErrTransfer) || got != nil || len(srv.dialed) != 0 {
		t.Errorf("got %q, %v, dialed %v, want ErrTransfer and no dial", got, err, srv.dialed)
	}
	if want := []string{"ftinitdownload", "ftstop"}; !slices.Equal(srv.sent, want) {
		t.Errorf("commands = %v, want %v", srv.sent, want)
	}
}

func TestDownload_ShortFileIsAnError(t *testing.T) {
	srv := newTransferServer(t, "h")
	srv.rows["ftinitdownload"] = []map[string]string{{
		"clientftfid": "1", "serverftfid": "2", "ftkey": testKey, "port": "30033", "size": "5",
	}}
	srv.serve = func(conn net.Conn) { _, _ = conn.Write([]byte("hel")) }

	got, err := classic.New(srv, classic.Options{}).Download(t.Context(), 5, "/a",
		classic.DownloadOptions{Transfer: classic.TransferOptions{Dialer: srv}})
	if !errors.Is(err, io.ErrUnexpectedEOF) || got != nil {
		t.Errorf("got %q, %v, want io.ErrUnexpectedEOF", got, err)
	}
}

func TestDownload_ARefusalIsTheServers(t *testing.T) {
	srv := newTransferServer(t, "h")
	srv.errs["ftinitdownload"] = &teamspeak.ServerError{Code: errcode.FileNotFound}

	_, err := classic.New(srv, classic.Options{}).Download(t.Context(), 5, "/a", classic.DownloadOptions{})
	if !errors.Is(err, errcode.FileNotFound) {
		t.Errorf("err = %v, want FileNotFound", err)
	}
}

func TestDial_UsesSuppliedDialerAndRespectsDeadline(t *testing.T) {
	var asked []string
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	go func() {
		buf := make([]byte, 64)
		_, _ = server.Read(buf)
	}()

	dialer := dialerFunc(func(_ context.Context, network, addr string) (net.Conn, error) {
		asked = append(asked, network+" "+addr)

		return client, nil
	})
	conn, err := classic.Dial(t.Context(), "transfer.example", 30033, "the-key", viaDialer(dialer))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if len(asked) != 1 || asked[0] != "tcp transfer.example:30033" {
		t.Errorf("asked %v, want [tcp transfer.example:30033]", asked)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	blocking := dialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("dialer got a context with no deadline")
		}
		<-ctx.Done()

		return nil, ctx.Err()
	})
	_, err = classic.Dial(ctx, "transfer.example", 30033, "k", viaDialer(blocking))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}

	canceled, stop := context.WithCancel(t.Context())
	stop()
	_, err = classic.Dial(canceled, "127.0.0.1", 9, "k", classic.TransferOptions{})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, classic.ErrTransfer) {
		t.Fatalf("err = %v, want context.Canceled and ErrTransfer", err)
	}
}

func TestDial_ErrorsWrapErrTransfer(t *testing.T) {
	boom := errTestRefused
	dialer := dialerFunc(func(context.Context, string, string) (net.Conn, error) { return nil, boom })
	_, err := classic.Dial(t.Context(), "h", 1, "key", viaDialer(dialer))
	if !errors.Is(err, classic.ErrTransfer) || !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if want := "file transfer: dial h:1: refused"; err.Error() != want {
		t.Errorf("err = %q, want %q", err, want)
	}
}

func TestTransferData_CancellationAndSizes(t *testing.T) {
	t.Run("DownloadData stops when cancelled", func(t *testing.T) {
		dialer, server := pipeDialer(t)
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			_, _ = io.ReadFull(server, make([]byte, len("key")))
			_, _ = server.Write([]byte("partial"))
			cancel()
		}()
		var got bytes.Buffer
		info := &classic.DownloadInfo{FileTransferKey: "key", Port: 30033, Size: 1 << 20}
		err := classic.DownloadData(ctx, "h", info, &got, viaDialer(dialer))
		if !errors.Is(err, context.Canceled) || !errors.Is(err, classic.ErrTransfer) || got.String() != "partial" {
			t.Fatalf("err = %v, dest = %q", err, got.String())
		}
	})

	t.Run("UploadData stops when cancelled", func(t *testing.T) {
		dialer, server := pipeDialer(t)
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			_, _ = io.ReadFull(server, make([]byte, 16))
			cancel()
		}()
		info := &classic.UploadInfo{FileTransferKey: "key", Port: 30033, Size: 1 << 20}
		err := classic.UploadData(ctx, "h", info, bytes.NewReader(make([]byte, 1<<20)), viaDialer(dialer))
		if !errors.Is(err, context.Canceled) || !errors.Is(err, classic.ErrTransfer) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("DownloadData fails on excess and short data", func(t *testing.T) {
		dialer, server := pipeDialer(t)
		go func() {
			_, _ = io.ReadFull(server, make([]byte, len("key")))
			_, _ = server.Write([]byte("0123456789"))
			_ = server.Close()
		}()
		var got bytes.Buffer
		err := classic.DownloadData(t.Context(), "h", &classic.DownloadInfo{FileTransferKey: "key", Port: 30033, Size: 4},
			&got, viaDialer(dialer))
		if !errors.Is(err, classic.ErrTransfer) || got.String() != "0123" {
			t.Fatalf("excess: err = %v, dest = %q", err, got.String())
		}

		dialer2, server2 := pipeDialer(t)
		go func() {
			_, _ = io.ReadFull(server2, make([]byte, len("key")))
			_, _ = server2.Write([]byte("012"))
			_ = server2.Close()
		}()
		err = classic.DownloadData(t.Context(), "h", &classic.DownloadInfo{FileTransferKey: "key", Port: 30033, Size: 10},
			io.Discard, viaDialer(dialer2))
		if !errors.Is(err, classic.ErrTransfer) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("short: err = %v", err)
		}
	})
}

func TestTransferData_IdleTimeouts(t *testing.T) {
	d1, s1 := pipeDialer(t)
	go func() {
		_, _ = io.ReadFull(s1, make([]byte, len("key")))
		_, _ = s1.Write([]byte("part"))
	}()
	requireIdleError(t, classic.DownloadData(t.Context(), "h",
		&classic.DownloadInfo{FileTransferKey: "key", Port: 30033, Size: 10}, io.Discard, idleOptions(d1)))

	d2, s2 := pipeDialer(t)
	go func() { _, _ = io.ReadFull(s2, make([]byte, len("key"))) }()
	requireIdleError(t, classic.UploadData(t.Context(), "h",
		&classic.UploadInfo{FileTransferKey: "key", Port: 30033, Size: 4},
		bytes.NewReader([]byte("data")), idleOptions(d2)))

	d3, _ := pipeDialer(t)
	_, err := classic.Dial(t.Context(), "h", 30033, "key", idleOptions(d3))
	requireIdleError(t, err)

	d4, s4 := pipeDialer(t)
	go func() {
		_, _ = io.ReadFull(s4, make([]byte, len("key")))
		time.Sleep(150 * time.Millisecond)
		_, _ = s4.Write([]byte("late"))
		_ = s4.Close()
	}()
	err = classic.DownloadData(t.Context(), "h",
		&classic.DownloadInfo{FileTransferKey: "key", Port: 30033, Size: 4},
		io.Discard, classic.TransferOptions{Dialer: d4, IdleTimeout: -1})
	if err != nil {
		t.Fatalf("negative idle timeout err = %v", err)
	}
}

func TestUploadData_ExactSizeAndCloseSemantics(t *testing.T) {
	t.Run("UploadData waits for server close", func(t *testing.T) {
		dialer, server := pipeDialer(t)
		done := serveUpload(server, 5, 150*time.Millisecond)
		start := time.Now()
		err := classic.UploadData(t.Context(), "h", &classic.UploadInfo{FileTransferKey: "key", Port: 1, Size: 5},
			strings.NewReader("hello"), viaDialer(dialer))
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed < 120*time.Millisecond {
			t.Errorf("returned after %v, before server closed", elapsed)
		}
		if got := <-done; string(got) != "hello" {
			t.Errorf("server got %q", got)
		}
	})

	t.Run("UploadData fails when server never closes or closes early", func(t *testing.T) {
		d1, s1 := pipeDialer(t)
		go func() { _, _ = io.Copy(io.Discard, s1) }()
		requireIdleError(t, classic.UploadData(t.Context(), "h",
			&classic.UploadInfo{FileTransferKey: "key", Port: 1, Size: 5}, strings.NewReader("hello"), idleOptions(d1)))

		d2, s2 := pipeDialer(t)
		go func() {
			_, _ = io.ReadFull(s2, make([]byte, len("key")+10))
			_ = s2.Close()
		}()
		err := classic.UploadData(t.Context(), "h", &classic.UploadInfo{FileTransferKey: "key", Port: 1, Size: 1 << 20},
			bytes.NewReader(make([]byte, 1<<20)), viaDialer(d2))
		if !errors.Is(err, classic.ErrTransfer) {
			t.Fatalf("early close err = %v", err)
		}
	})

	t.Run("UploadData rejects short and long readers", func(t *testing.T) {
		d1, s1 := pipeDialer(t)
		done1 := serveUpload(s1, 10, 0)
		err := classic.UploadData(t.Context(), "h", &classic.UploadInfo{FileTransferKey: "key", Port: 1, Size: 10},
			strings.NewReader("hello"), viaDialer(d1))
		if !errors.Is(err, classic.ErrTransfer) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("short reader err = %v", err)
		}
		if got := <-done1; string(got) != "hello" {
			t.Errorf("server got %q", got)
		}

		d2, s2 := pipeDialer(t)
		done2 := serveUpload(s2, 100, 0)
		err = classic.UploadData(t.Context(), "h", &classic.UploadInfo{FileTransferKey: "key", Port: 1, Size: 5},
			strings.NewReader("hello-and-more"), viaDialer(d2))
		if !errors.Is(err, classic.ErrTransfer) || !strings.Contains(err.Error(), "longer than the declared size") {
			t.Fatalf("long reader err = %v", err)
		}
		if got := <-done2; string(got) != "hello" {
			t.Errorf("server got %q, want only declared bytes", got)
		}
	})
}

func TestTransferData_SeekAndResume(t *testing.T) {
	t.Run("SeekPosition and port validation before dialling", func(t *testing.T) {
		dialled := false
		dialer := dialerFunc(func(context.Context, string, string) (net.Conn, error) {
			dialled = true

			return nil, errMustNotDial
		})
		err := classic.UploadData(t.Context(), "h",
			&classic.UploadInfo{FileTransferKey: "key", Port: 1, Size: 10, SeekPosition: 11},
			strings.NewReader(""), viaDialer(dialer))
		if !errors.Is(err, classic.ErrTransfer) {
			t.Errorf("upload seek>size err = %v", err)
		}
		err = classic.DownloadData(t.Context(), "h",
			&classic.DownloadInfo{FileTransferKey: "key", Port: 1, Size: 10, SeekPosition: 11},
			io.Discard, viaDialer(dialer))
		if !errors.Is(err, classic.ErrTransfer) {
			t.Errorf("download seek>size err = %v", err)
		}
		_, err = classic.Dial(t.Context(), "h", 0, "key", viaDialer(dialer))
		if !errors.Is(err, classic.ErrTransfer) {
			t.Errorf("port 0 err = %v", err)
		}
		if dialled {
			t.Error("dialled despite invalid seek or port")
		}
	})

	t.Run("Resume and seekpos end-to-end", func(t *testing.T) {
		srv := newTransferServer(t, "h")
		srv.rows["ftinitupload"] = []map[string]string{{
			"clientftfid": "1", "serverftfid": "2", "ftkey": testKey, "port": "30033", "seekpos": "3",
		}}
		srv.rows["ftgetfileinfo"] = []map[string]string{{"name": "a", "size": "5", "datetime": "0", "type": "1"}}
		var got []byte
		srv.serve = func(conn net.Conn) {
			got = make([]byte, 2)
			_, _ = io.ReadFull(conn, got)
		}
		err := classic.New(srv, classic.Options{}).Upload(t.Context(), 5, "/a", []byte("hello"),
			classic.UploadOptions{Resume: true, Transfer: classic.TransferOptions{Dialer: srv}})
		if err != nil || string(got) != "lo" {
			t.Errorf("resume err = %v, got %q", err, got)
		}

		srv2 := newTransferServer(t, "h")
		srv2.rows["ftinitdownload"] = []map[string]string{{
			"clientftfid": "1", "serverftfid": "2", "ftkey": testKey, "port": "30033", "size": "10",
		}}
		srv2.serve = func(conn net.Conn) { _, _ = conn.Write([]byte("456789")) }
		got2, err := classic.New(srv2, classic.Options{}).Download(t.Context(), 5, "/a",
			classic.DownloadOptions{SeekPosition: 4, MaxSize: 6, Transfer: classic.TransferOptions{Dialer: srv2}})
		if err != nil || string(got2) != "456789" {
			t.Errorf("seek download err = %v, got %q", err, got2)
		}
	})
}

type transferRecorder struct {
	order    []string
	infos    []string
	progress []classic.ProgressInfo
	done     []classic.DoneInfo
	failed   []classic.FailedInfo
	dialDone []classic.DialDoneInfo
	mu       sync.Mutex
}

func (r *transferRecorder) note(name string, info any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.order = append(r.order, name)
	r.infos = append(r.infos, fmt.Sprintf("%+v %#v %v", info, info, info))
}

func (r *transferRecorder) trace() *classic.Trace {
	return &classic.Trace{
		DialStart: func(i classic.DialStartInfo) { r.note("DialStart", i) },
		DialDone: func(i classic.DialDoneInfo) {
			r.note("DialDone", i)
			r.dialDone = append(r.dialDone, i)
		},
		Progress: func(i classic.ProgressInfo) {
			r.note("Progress", i)
			r.progress = append(r.progress, i)
		},
		Done: func(i classic.DoneInfo) {
			r.note("Done", i)
			r.done = append(r.done, i)
		},
		Failed: func(i classic.FailedInfo) {
			r.note("Failed", i)
			r.failed = append(r.failed, i)
		},
	}
}

func (r *transferRecorder) requireKeyAbsent(t *testing.T) {
	t.Helper()
	for _, s := range r.infos {
		if strings.Contains(s, traceKey) {
			t.Errorf("the transfer key is in an info: %s", s)
		}
	}
}

func (r *transferRecorder) count(name string) int {
	n := 0
	for _, o := range r.order {
		if o == name {
			n++
		}
	}

	return n
}

func tracedOptions(dialer classic.Dialer, trace *classic.Trace) classic.TransferOptions {
	return classic.TransferOptions{Dialer: dialer, Trace: trace}
}

type closeRecorder struct {
	net.Conn

	closed *bool
}

func (c *closeRecorder) Close() error {
	*c.closed = true

	return c.Conn.Close()
}

//nolint:cyclop,funlen,gocyclo // checks every property of one transfer
func TestTrace_DownloadOrderCoalescedProgressAndFailures(t *testing.T) {
	dialer, server := pipeDialer(t)
	const size = 300 << 10
	go func() {
		_, _ = io.ReadFull(server, make([]byte, len(traceKey)))
		chunk := make([]byte, 4<<10)
		for sent := 0; sent < size; sent += len(chunk) {
			_, _ = server.Write(chunk)
		}
		_ = server.Close()
	}()
	rec := &transferRecorder{}
	info := &classic.DownloadInfo{FileTransferKey: traceKey, Port: 30033, Size: size}

	var got bytes.Buffer
	err := classic.DownloadData(t.Context(), "transfer.example", info, &got, tracedOptions(dialer, rec.trace()))
	if err != nil {
		t.Fatalf("DownloadData: %v", err)
	}
	if rec.order[0] != "DialStart" || rec.order[1] != "DialDone" || rec.order[len(rec.order)-1] != "Done" {
		t.Fatalf("order = %v", rec.order)
	}
	if rec.count("Failed") != 0 || rec.count("Done") != 1 {
		t.Errorf("order = %v", rec.order)
	}
	last := rec.progress[len(rec.progress)-1]
	if last.Bytes != size || last.Total != size {
		t.Errorf("final Progress = %+v", last)
	}
	if n := len(rec.progress); n > size/(64<<10)+2 || n < 2 {
		t.Errorf("%d Progress calls for %d bytes", n, size)
	}
	if rec.done[0].Bytes != size || rec.done[0].Duration <= 0 || got.Len() != size {
		t.Errorf("Done = %+v, len = %d", rec.done[0], got.Len())
	}
	if rec.dialDone[0].Addr != "transfer.example:30033" || rec.dialDone[0].LocalAddr == "" {
		t.Errorf("DialDone = %+v", rec.dialDone[0])
	}
	rec.requireKeyAbsent(t)

	// Dial failure reports StageDial.
	failing := dialerFunc(func(context.Context, string, string) (net.Conn, error) { return nil, errTraceRefused })
	rec = &transferRecorder{}
	err = classic.UploadData(t.Context(), "h", &classic.UploadInfo{FileTransferKey: traceKey, Port: 1},
		strings.NewReader("x"), tracedOptions(failing, rec.trace()))
	if !errors.Is(err, errTraceRefused) || rec.failed[0].Stage != classic.StageDial {
		t.Errorf("dial fail: err = %v, failed = %+v", err, rec.failed)
	}
	rec.requireKeyAbsent(t)

	// Hook panic closes connection before propagating.
	d2, s2 := pipeDialer(t)
	go func() {
		_, _ = io.ReadFull(s2, make([]byte, len(traceKey)))
		_, _ = s2.Write([]byte("data"))
		_ = s2.Close()
	}()
	var closed bool
	wrapped := dialerFunc(func(ctx context.Context, n, a string) (net.Conn, error) {
		c, err := d2.DialContext(ctx, n, a)

		return &closeRecorder{Conn: c, closed: &closed}, err
	})
	trace := &classic.Trace{Done: func(classic.DoneInfo) { panic("hook boom") }}
	func() {
		defer func() {
			if r := recover(); r != "hook boom" {
				t.Errorf("recovered %v", r)
			}
		}()
		_ = classic.DownloadData(t.Context(), "h", &classic.DownloadInfo{FileTransferKey: traceKey, Port: 1, Size: 4},
			io.Discard, tracedOptions(wrapped, trace))
	}()
	if !closed {
		t.Error("connection was not closed before hook panic propagated")
	}
}
