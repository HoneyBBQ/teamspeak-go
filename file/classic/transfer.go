package classic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"time"

	"github.com/honeybbq/teamspeak-go/internal/ftdial"
)

const (
	// defaultIdleTimeout is TransferOptions.IdleTimeout when zero.
	defaultIdleTimeout = 30 * time.Second
	// transferChunk bounds each Write so the idle deadline is renewed during
	// large single-buffer uploads.
	transferChunk = 32 << 10
	// dialTimeout bounds the default dialer's connect.
	dialTimeout = 10 * time.Second
	// progressStep is how many bytes move between Progress reports.
	progressStep = 64 << 10
)

// Dialer opens the TCP connection a classic file transfer runs over.
//
// It matches net.Dialer and golang.org/x/net/proxy's ContextDialer so either
// can be passed directly. network is always "tcp".
type Dialer interface {
	// DialContext connects to address over network, as net.Dialer.DialContext
	// does.
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// TransferOptions configure [Dial], [UploadData], [DownloadData] and the data
// plane of [Files]. The zero value dials directly with a 30-second idle
// timeout.
type TransferOptions struct {
	// Dialer opens the TCP connection; nil uses a net.Dialer with a 10-second
	// timeout.
	Dialer Dialer
	// Trace, when set, reports the milestones of the call.
	Trace *Trace
	// Host overrides the peer host dialled by bound [Files] methods when
	// non-empty; ignored by standalone [Dial], [UploadData] and [DownloadData]
	// which take host explicitly.
	Host string
	// IdleTimeout is the longest a transfer may go without moving any byte.
	// Zero means 30 seconds; a negative value disables it.
	IdleTimeout time.Duration
}

func (o TransferOptions) idle() time.Duration {
	switch {
	case o.IdleTimeout == 0:
		return defaultIdleTimeout
	case o.IdleTimeout < 0:
		return 0
	}

	return o.IdleTimeout
}

type idleConn struct {
	conn net.Conn
	idle time.Duration
}

func (c idleConn) Read(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(c.idle))
	}

	return c.conn.Read(p)
}

func (c idleConn) Write(p []byte) (int, error) {
	total := 0
	for {
		chunk := p[total:min(len(p), total+transferChunk)]
		if c.idle > 0 {
			_ = c.conn.SetWriteDeadline(time.Now().Add(c.idle))
		}
		n, err := c.conn.Write(chunk)
		total += n
		if err != nil || total >= len(p) {
			return total, err
		}
	}
}

var (
	errTooMuchData   = errors.New("the server sent more data than the announced size")
	errTooMuchUpload = errors.New("the data is longer than the declared size")
)

func bytesToMove(size, seekPosition uint64) (uint64, error) {
	if seekPosition > size {
		return 0, fmt.Errorf("%w: the transfer starts at %d, outside a file of %d bytes",
			ErrTransfer, seekPosition, size)
	}
	if size-seekPosition > math.MaxInt64 {
		return 0, fmt.Errorf("%w: %d bytes are more than a transfer can move", ErrTransfer, size-seekPosition)
	}

	return size - seekPosition, nil
}

type sizedWriter struct {
	w       io.Writer
	size    uint64
	written uint64
}

func (s *sizedWriter) Write(p []byte) (int, error) {
	room := s.size - s.written
	if uint64(len(p)) > room {
		n, err := s.w.Write(p[:room])
		s.written += uint64(n) //nolint:gosec // n is never negative
		if err != nil {
			return n, err
		}

		return n, errTooMuchData
	}
	n, err := s.w.Write(p)
	s.written += uint64(n) //nolint:gosec // n is never negative

	return n, err
}

// DialStartInfo describes the [Trace.DialStart] milestone.
type DialStartInfo struct {
	// Addr is the host:port of the file transfer port about to be dialled.
	Addr string
}

// DialDoneInfo describes the [Trace.DialDone] milestone.
type DialDoneInfo struct {
	// Addr is the host:port of the file transfer port.
	Addr string
	// LocalAddr is the host:port of the local end of the connection, or ""
	// when the connection does not say.
	LocalAddr string
	// Duration is the time since DialStart.
	Duration time.Duration
}

// ProgressInfo describes the [Trace.Progress] milestone.
type ProgressInfo struct {
	// Bytes is how many bytes have moved so far.
	Bytes int64
	// Total is how many bytes the transfer will move (Size less SeekPosition).
	Total int64
}

// DoneInfo describes the [Trace.Done] milestone.
type DoneInfo struct {
	// Bytes is how many bytes moved.
	Bytes int64
	// Duration is the time since DialStart.
	Duration time.Duration
}

// Stage is where a classic file transfer failed.
type Stage string

const (
	// StageDial is connecting and sending the transfer key.
	StageDial Stage = "dial"
	// StageTransfer is moving the file data.
	StageTransfer Stage = "transfer"
)

// FailedInfo describes the [Trace.Failed] milestone.
type FailedInfo struct {
	// Err is the error the call returns.
	Err error
	// Stage is where the transfer failed: "dial" or "transfer".
	Stage Stage
	// Bytes is how many bytes had moved.
	Bytes int64
	// Duration is the time since DialStart.
	Duration time.Duration
}

// Trace observes one call of [UploadData], [DownloadData] or [Dial]. Every
// hook is optional and runs synchronously on the calling goroutine; the file
// transfer key is never passed to any hook.
type Trace struct {
	// DialStart is called before the file transfer port is dialled.
	DialStart func(DialStartInfo)
	// DialDone is called when the connection is open and the transfer key sent.
	DialDone func(DialDoneInfo)
	// Progress is called while data moves, at most once per 64 KiB and once
	// more with the final count.
	Progress func(ProgressInfo)
	// Done is called when the transfer is about to return success.
	Done func(DoneInfo)
	// Failed is called when the transfer is about to return an error.
	Failed func(FailedInfo)
}

type transferRun struct {
	start time.Time
	trace Trace
	total int64
	moved int64
	last  int64
}

func newTransferRun(opts TransferOptions, total uint64) *transferRun {
	r := &transferRun{start: time.Now(), total: math.MaxInt64}
	if total <= math.MaxInt64 {
		r.total = int64(total)
	}
	if opts.Trace != nil {
		r.trace = *opts.Trace
	}

	return r
}

func (r *transferRun) dial(
	ctx context.Context, host string, port uint16, key string, opts TransferOptions,
) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if port == 0 {
		return nil, fmt.Errorf("%w: dial %s: the file transfer port is 0, not 1 to 65535", ErrTransfer, addr)
	}
	if r.trace.DialStart != nil {
		r.trace.DialStart(DialStartInfo{Addr: addr})
	}
	conn, err := dialRaw(ctx, addr, key, opts)
	if err != nil {
		return nil, err
	}
	if r.trace.DialDone != nil {
		returned := false
		defer func() {
			if !returned {
				_ = conn.Close()
			}
		}()
		localAddr := ""
		if a := conn.LocalAddr(); a != nil {
			localAddr = a.String()
		}
		r.trace.DialDone(DialDoneInfo{Addr: addr, LocalAddr: localAddr, Duration: time.Since(r.start)})
		returned = true
	}

	return conn, nil
}

func (r *transferRun) failed(stage Stage, err error) error {
	if r.trace.Failed != nil {
		r.trace.Failed(FailedInfo{Err: err, Stage: stage, Bytes: r.moved, Duration: time.Since(r.start)})
	}

	return err
}

func (r *transferRun) finish() {
	r.progress(true)
	if r.trace.Done != nil {
		r.trace.Done(DoneInfo{Bytes: r.moved, Duration: time.Since(r.start)})
	}
}

func (r *transferRun) progress(final bool) {
	if r.trace.Progress == nil || (!final && r.moved-r.last < progressStep) {
		return
	}
	r.last = r.moved
	r.trace.Progress(ProgressInfo{Bytes: r.moved, Total: r.total})
}

type countingReader struct {
	r   io.Reader
	run *transferRun
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.run.moved += int64(n)
	c.run.progress(false)

	return n, err
}

type countingWriter struct {
	w   io.Writer
	run *transferRun
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.run.moved += int64(n)
	c.run.progress(false)

	return n, err
}

// Dial opens TCP to the TeamSpeak file-transfer port and performs the ftkey
// handshake. The caller is responsible for closing the returned connection.
//
// ctx bounds the dial and the handshake, not the connection returned. Every
// error wraps [ErrTransfer]; one that ctx ended wraps ctx's error too.
func Dial(ctx context.Context, host string, port uint16, key string, opts TransferOptions) (net.Conn, error) {
	run := newTransferRun(opts, 0)
	conn, err := run.dial(ctx, host, port, key, opts)
	if err != nil {
		return nil, run.failed(StageDial, err)
	}

	return conn, nil
}

func dialRaw(ctx context.Context, addr, key string, opts TransferOptions) (net.Conn, error) {
	dialer := opts.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: dialTimeout}
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		err = fmt.Errorf("%w: dial %s: %w", ErrTransfer, addr, err)
		if ctx.Err() == nil {
			err = &ftdial.NeverConnectedError{Err: err}
		}

		return nil, err
	}

	err = runOnConn(ctx, conn, func() error {
		if idle := opts.idle(); idle > 0 {
			_ = conn.SetWriteDeadline(time.Now().Add(idle))
			defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
		}
		_, writeErr := io.WriteString(conn, key)

		return writeErr
	})
	if err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf("%w: send key: %w", ErrTransfer, err)
	}

	return conn, nil
}

// UploadData transfers data to the server using credentials from
// [Files.InitUpload]. data is the file from info.SeekPosition on and must
// yield exactly info.Size - info.SeekPosition bytes before EOF.
//
// It returns once the server has closed the transfer connection. Every error
// wraps [ErrTransfer].
func UploadData(ctx context.Context, host string, info *UploadInfo, data io.Reader, opts TransferOptions) error {
	expected, err := bytesToMove(info.Size, info.SeekPosition)
	if err != nil {
		return err
	}
	run := newTransferRun(opts, expected)
	conn, err := run.dial(ctx, host, info.Port, info.FileTransferKey, opts)
	if err != nil {
		return run.failed(StageDial, err)
	}
	defer func() { _ = conn.Close() }()

	src := data
	if run.trace.Progress != nil {
		src = countingReader{r: data, run: run}
	}
	err = runOnConn(ctx, conn, func() error {
		moving := idleConn{conn: conn, idle: opts.idle()}
		n, copyErr := io.CopyN(moving, src, int64(expected)) //nolint:gosec // bytesToMove bounds it
		if errors.Is(copyErr, io.EOF) {
			return fmt.Errorf("%d of the declared %d bytes: %w", n, expected, io.ErrUnexpectedEOF)
		}
		if copyErr != nil {
			return copyErr
		}
		var extra [1]byte
		got, readErr := io.ReadFull(data, extra[:])
		if got > 0 {
			return errTooMuchUpload
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		_, waitErr := io.Copy(io.Discard, moving)

		return waitErr
	})
	if err != nil {
		return run.failed(StageTransfer, fmt.Errorf("%w: upload: %w", ErrTransfer, err))
	}
	run.finish()

	return nil
}

// DownloadData receives data from the server using credentials from
// [Files.InitDownload], writing it to dest until the server closes the
// connection. dest is not closed. Every error wraps [ErrTransfer].
func DownloadData(ctx context.Context, host string, info *DownloadInfo, dest io.Writer, opts TransferOptions) error {
	expected, err := bytesToMove(info.Size, info.SeekPosition)
	if err != nil {
		return err
	}
	run := newTransferRun(opts, expected)
	conn, err := run.dial(ctx, host, info.Port, info.FileTransferKey, opts)
	if err != nil {
		return run.failed(StageDial, err)
	}
	defer func() { _ = conn.Close() }()

	sized := &sizedWriter{w: dest, size: expected}
	var sink io.Writer = sized
	if run.trace.Progress != nil {
		sink = countingWriter{w: sized, run: run}
	}
	err = runOnConn(ctx, conn, func() error {
		_, copyErr := io.Copy(sink, idleConn{conn: conn, idle: opts.idle()})
		if copyErr == nil && sized.written < expected {
			return fmt.Errorf("%d of %d bytes: %w", sized.written, expected, io.ErrUnexpectedEOF)
		}

		return copyErr
	})
	if err != nil {
		return run.failed(StageTransfer, fmt.Errorf("%w: download: %w", ErrTransfer, err))
	}
	run.finish()

	return nil
}

func runOnConn(ctx context.Context, conn net.Conn, op func() error) error {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	err := op()
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	return err
}
