//go:build integration

package serverquery_test

// Integration tests for the one-call file transfers and the recursive listing,
// over each query transport that reaches the file commands and over the voice
// protocol. Each makes a channel of its own, and the files in it go with it.

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/file/classic"
	"github.com/honeybbq/teamspeak-go/internal/teststrict"
	"github.com/honeybbq/teamspeak-go/serverquery"
)

// waitForFiles lists recursively until the server shows want, the sizes
// included.
func waitForFiles(
	ctx context.Context, t *testing.T, ft *classic.Files, cid teamspeak.ChannelID, want map[string]uint64,
) []classic.TreeEntry {
	t.Helper()
	var got []classic.TreeEntry
	deadline := time.Now().Add(15 * time.Second)
	for {
		var err error
		got, err = ft.ListRecursive(ctx, cid, "/", classic.RecursiveOptions{})
		if err != nil && !errors.Is(err, errcode.DatabaseEmptyResult) {
			t.Fatalf("ListRecursive: %v", err)
		}
		have := map[string]uint64{}
		for _, e := range got {
			have[e.Path] = e.Size
		}
		if reflect.DeepEqual(have, want) || time.Now().After(deadline) {
			if !reflect.DeepEqual(have, want) {
				t.Errorf("the listing = %v, want %v", have, want)
			}

			return got
		}
		time.Sleep(100 * time.Millisecond)
	}
}

//nolint:funlen // one scenario, step by step
func runFileTransfers(t *testing.T, actor *classic.Files, host string, c *serverquery.Client) {
	t.Helper()
	ctx := adminCtx(t)
	cid := scratchChannel(t, c, "ts-go-oneshot-")
	adminFT := classic.New(c, classic.Options{})
	opts := classic.UploadOptions{Overwrite: true}

	err := actor.CreateDirectory(ctx, cid, "/docs", classic.FileOptions{})
	skipOutOfScope(t, err, "CreateDirectory")
	skipUnlessAllowed(t, err, "CreateDirectory")
	if err != nil {
		t.Fatalf("CreateDirectory: %v", err)
	}
	cleanup(t, "the files", func(ctx context.Context) error {
		names := []string{"/docs", "/top.txt", "/whole.bin", "/part.bin", "/short.bin", "/long.bin", "/stopped.bin"}
		delErr := adminFT.Delete(ctx, cid, names, classic.FileOptions{})
		if delErr != nil && !errors.Is(delErr, errcode.FileNotFound) && !errors.Is(delErr, errcode.FileInvalidPath) &&
			serverCode(delErr) != 5120 {
			return delErr
		}

		return nil
	})
	err = actor.CreateDirectory(ctx, cid, "/docs/inner", classic.FileOptions{})
	if err != nil {
		t.Fatalf("CreateDirectory under it: %v", err)
	}

	big := make([]byte, 100<<10)
	for i := range big {
		big[i] = byte(i)
	}
	files := map[string][]byte{"/top.txt": []byte("hello"), "/docs/a.bin": big, "/docs/inner/b.txt": []byte("deep")}
	for path, data := range files {
		err = actor.Upload(ctx, cid, path, data, opts)
		skipUnlessAllowed(t, err, "Upload")
		if err != nil {
			t.Fatalf("Upload %s: %v", path, err)
		}
	}

	want := map[string]uint64{
		"/top.txt": 5, "/docs": 0, "/docs/a.bin": uint64(len(big)), "/docs/inner": 0, "/docs/inner/b.txt": 4,
	}
	listed := waitForFiles(ctx, t, actor, cid, want)
	index := func(path string) int {
		return slices.IndexFunc(listed, func(e classic.TreeEntry) bool { return e.Path == path })
	}
	if index("/docs") > index("/docs/a.bin") || index("/docs/inner") > index("/docs/inner/b.txt") {
		t.Errorf("the listing is %v, want each directory before its contents", listed)
	}
	for _, e := range listed {
		if e.IsDirectory != (e.Path == "/docs" || e.Path == "/docs/inner") {
			t.Errorf("%s: IsDirectory = %v", e.Path, e.IsDirectory)
		}
	}

	for path, data := range files {
		got, dlErr := actor.Download(ctx, cid, path, classic.DownloadOptions{})
		if dlErr != nil || !bytes.Equal(got, data) {
			t.Errorf("Download %s = %d bytes, %v, want the %d uploaded", path, len(got), dlErr, len(data))
		}
	}

	assertRecursiveBounds(ctx, t, actor, cid)
	assertTransferRefusals(ctx, t, actor, adminFT, cid)
	assertResumeAndSizes(ctx, t, actor, host, adminFT, cid)
	assertTransfersThatDoNotComplete(ctx, t, actor, adminFT, cid)
}

var errConnectionRefused = errors.New("connection refused")

type refusedDialer struct{}

func (refusedDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errConnectionRefused
}

type stoppingDialer struct {
	stop func()
}

func (d stoppingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	return &stoppingConn{Conn: conn, stop: d.stop}, nil
}

type stoppingConn struct {
	net.Conn

	stop   func()
	writes int
}

func (c *stoppingConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == 3 {
		c.stop()
		time.Sleep(300 * time.Millisecond)
	}

	return c.Conn.Write(p)
}

func assertTransfersThatDoNotComplete(
	ctx context.Context, t *testing.T, actor, adminFT *classic.Files, cid teamspeak.ChannelID,
) {
	t.Helper()
	data := make([]byte, 100_000)

	err := actor.Upload(ctx, cid, "/never.bin", data,
		classic.UploadOptions{Transfer: classic.TransferOptions{Dialer: refusedDialer{}}})
	if !errors.Is(err, classic.ErrTransfer) {
		t.Errorf("Upload to a refused port: %v, want ErrTransfer", err)
	}
	waitNoTransfersWithin(ctx, t, adminFT, cid, 4*time.Second)
	_, err = actor.Download(ctx, cid, "/whole.bin",
		classic.DownloadOptions{Transfer: classic.TransferOptions{Dialer: refusedDialer{}}})
	if !errors.Is(err, classic.ErrTransfer) {
		t.Errorf("Download from a refused port: %v, want ErrTransfer", err)
	}
	waitNoTransfersWithin(ctx, t, adminFT, cid, 4*time.Second)

	stop := func() {
		active, listErr := adminFT.ListActive(ctx)
		if listErr != nil {
			t.Errorf("ListActive: %v", listErr)

			return
		}
		for _, a := range active {
			if strings.HasSuffix(a.Path, "channel_"+strconv.FormatUint(uint64(cid), 10)) {
				stopErr := actor.Stop(ctx, a.ServerFileTransferID, classic.StopOptions{})
				if stopErr != nil {
					t.Errorf("Stop: %v", stopErr)
				}
			}
		}
	}
	err = actor.Upload(ctx, cid, "/stopped.bin", make([]byte, 200_000),
		classic.UploadOptions{Transfer: classic.TransferOptions{Dialer: stoppingDialer{stop: stop}}})
	if !errors.Is(err, classic.ErrTransfer) {
		t.Errorf("Upload the server stopped: %v, want ErrTransfer", err)
	}
	waitNoTransfers(ctx, t, adminFT, cid)
}

func waitNoTransfersWithin(
	ctx context.Context, t *testing.T, adminFT *classic.Files, cid teamspeak.ChannelID, within time.Duration,
) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		active, err := adminFT.ListActive(ctx)
		if err != nil && serverCode(err) != 5120 {
			t.Fatalf("ListActive: %v", err)
		}
		mine := slices.DeleteFunc(slices.Clone(active), func(a classic.ActiveTransfer) bool {
			return !strings.HasSuffix(a.Path, "channel_"+strconv.FormatUint(uint64(cid), 10))
		})
		if len(mine) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the refused transfer is still active after %v: %+v", within, mine)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func assertRecursiveBounds(ctx context.Context, t *testing.T, actor *classic.Files, cid teamspeak.ChannelID) {
	t.Helper()
	for depth, wantPaths := range map[int][]string{
		1: {"/docs", "/top.txt"},
		2: {"/docs", "/docs/a.bin", "/docs/inner", "/top.txt"},
	} {
		got, listErr := actor.ListRecursive(ctx, cid, "/", classic.RecursiveOptions{MaxDepth: depth})
		if listErr != nil {
			t.Fatalf("ListRecursive depth %d: %v", depth, listErr)
		}
		paths := make([]string, len(got))
		for i, e := range got {
			paths[i] = e.Path
		}
		slices.Sort(paths)
		if !slices.Equal(paths, wantPaths) {
			t.Errorf("depth %d: %v, want %v", depth, paths, wantPaths)
		}
	}
	below, err := actor.ListRecursive(ctx, cid, "/docs", classic.RecursiveOptions{})
	if err != nil || len(below) != 3 || below[0].Path != "/docs/a.bin" && below[0].Path != "/docs/inner" {
		t.Errorf("below /docs = %+v, %v, want its three entries with full paths", below, err)
	}
}

func assertTransferRefusals(
	ctx context.Context, t *testing.T, actor, adminFT *classic.Files, cid teamspeak.ChannelID,
) {
	t.Helper()
	err := actor.Upload(ctx, cid, "/top.txt", []byte("again"), classic.UploadOptions{})
	if !errors.Is(err, errcode.FileAlreadyExists) || serverCode(err) != 2050 {
		t.Errorf("Upload over an existing file without Overwrite: %v, want 2050", err)
	}
	_, err = actor.Download(ctx, cid, "/docs/a.bin", classic.DownloadOptions{MaxSize: 1000})
	if !errors.Is(err, classic.ErrTransfer) {
		t.Errorf("Download over the limit: %v, want ErrTransfer", err)
	}
	active, err := adminFT.ListActive(ctx)
	if err != nil && !errors.Is(err, errcode.DatabaseEmptyResult) && serverCode(err) != 5120 {
		t.Fatalf("ListActive: %v", err)
	}
	if len(active) != 0 {
		t.Errorf("after the refusals the server lists active transfers %+v, want none", active)
	}
	_, err = actor.Download(ctx, cid, "/nothing.txt", classic.DownloadOptions{})
	if !errors.Is(err, errcode.FileNotFound) || serverCode(err) != 2051 {
		t.Errorf("Download of a missing file: %v, want 2051", err)
	}
	_, err = actor.ListRecursive(ctx, cid, "/nothing", classic.RecursiveOptions{})
	if !errors.Is(err, errcode.FileNotFound) && !errors.Is(err, errcode.FileInvalidPath) && serverCode(err) != 2052 {
		t.Errorf("ListRecursive of a missing path: %v, want the server's refusal", err)
	}
}

func cutUpload(
	ctx context.Context, t *testing.T, actor *classic.Files, host string,
	cid teamspeak.ChannelID, path string, data []byte,
) {
	t.Helper()
	up, err := actor.InitUpload(ctx, cid, path, uint64(len(data)), classic.InitUploadOptions{})
	if err != nil {
		t.Fatalf("InitUpload: %v", err)
	}
	conn, err := classic.Dial(ctx, host, up.Port, up.FileTransferKey, classic.TransferOptions{})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_, err = conn.Write(data[:40_000])
	_ = conn.Close()
	if err != nil {
		t.Fatalf("writing the first part: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		info, infoErr := actor.GetInfo(ctx, cid, path, classic.FileOptions{})
		if infoErr == nil && info.Size == 40_000 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the partial file is %+v, %v, want 40000 bytes", info, infoErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func waitNoTransfers(ctx context.Context, t *testing.T, adminFT *classic.Files, cid teamspeak.ChannelID) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		active, err := adminFT.ListActive(ctx)
		if err != nil && serverCode(err) != 5120 {
			t.Fatalf("ListActive: %v", err)
		}
		mine := slices.DeleteFunc(slices.Clone(active), func(a classic.ActiveTransfer) bool {
			return !strings.HasSuffix(a.Path, "channel_"+strconv.FormatUint(uint64(cid), 10))
		})
		if len(mine) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("transfers still active in the channel: %+v", mine)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func assertResumeAndSizes(
	ctx context.Context, t *testing.T, actor *classic.Files, host string, adminFT *classic.Files, cid teamspeak.ChannelID,
) {
	t.Helper()
	data := make([]byte, 100_000)
	for i := range data {
		data[i] = byte(i * 7)
	}

	err := actor.Upload(ctx, cid, "/whole.bin", data, classic.UploadOptions{})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	info, err := actor.GetInfo(ctx, cid, "/whole.bin", classic.FileOptions{})
	if err != nil || info.Size != uint64(len(data)) {
		t.Errorf("right after Upload the file is %+v, %v, want %d bytes", info, err, len(data))
	}

	cutUpload(ctx, t, actor, host, cid, "/part.bin", data)
	err = actor.Upload(ctx, cid, "/part.bin", data, classic.UploadOptions{Resume: true})
	if err != nil {
		t.Fatalf("Upload with Resume: %v", err)
	}
	got, err := actor.Download(ctx, cid, "/part.bin", classic.DownloadOptions{})
	if err != nil || !bytes.Equal(got, data) {
		t.Errorf("the resumed file is %d bytes, %v, want the %d uploaded", len(got), err, len(data))
	}

	tail, err := actor.Download(ctx, cid, "/whole.bin", classic.DownloadOptions{SeekPosition: 40_000})
	if err != nil || !bytes.Equal(tail, data[40_000:]) {
		t.Errorf("Download from 40000 = %d bytes, %v, want the last %d", len(tail), err, len(data)-40_000)
	}

	for name, size := range map[string]int{"/short.bin": 1000, "/long.bin": 100} {
		up, initErr := actor.InitUpload(ctx, cid, name, uint64(size), classic.InitUploadOptions{})
		if initErr != nil {
			t.Fatalf("InitUpload %s: %v", name, initErr)
		}
		err = classic.UploadData(ctx, host, up, bytes.NewReader(data[:500]), classic.TransferOptions{})
		if !errors.Is(err, classic.ErrTransfer) {
			t.Errorf("UploadData of 500 bytes declared as %d: %v, want ErrTransfer", size, err)
		}
	}
	waitNoTransfers(ctx, t, adminFT, cid)
}

func TestQueryFiles_OneCallTransfers(t *testing.T) {
	forEachTransport(t, 1, func(t *testing.T, c *serverquery.Client, _ teamspeak.ServerFamily, _ string) {
		runFileTransfers(t, classic.New(c, classic.Options{}), c.RemoteHost(), c)
	})
}

func TestVoiceFiles_OneCallTransfers(t *testing.T) {
	forEachTransport(t, 1, func(t *testing.T, c *serverquery.Client, _ teamspeak.ServerFamily, transport string) {
		if transport != "ssh" {
			teststrict.Skip(t, teststrict.CategoryTransportMismatch,
				"the voice variant runs once, beside the SSH connection")
		}
		ctx := adminCtx(t)
		groups, err := c.ListServerGroups(ctx, teamspeak.ServerGroupListOptions{})
		if err != nil {
			t.Fatalf("ListServerGroups: %v", err)
		}
		i := slices.IndexFunc(groups, func(g teamspeak.ServerGroup) bool {
			return g.Type == teamspeak.GroupRegular && g.Name == "Server Admin"
		})
		if i < 0 {
			teststrict.Skip(t, teststrict.CategoryFixtureMissing,
				"no regular Server Admin group for a voice client to manage files with")
		}
		time.Sleep(1100 * time.Millisecond)
		voice := voiceClient(t, "ts-go-ft-"+strconv.FormatInt(time.Now().UnixNano()%1e6, 36))
		dbid := databaseIDOf(ctx, t, c, voice)
		err = c.AddClientToServerGroup(ctx, groups[i].ID, dbid)
		if err != nil {
			t.Fatalf("making the voice client an admin: %v", err)
		}
		cleanup(t, "the voice client's group", func(ctx context.Context) error {
			delErr := c.RemoveClientFromServerGroup(ctx, groups[i].ID, dbid)
			if errors.Is(delErr, errcode.PermissionEmptyResult) {
				return nil
			}

			return delErr
		})
		runFileTransfers(t, classic.New(voice, classic.Options{}), voice.RemoteHost(), c)
	})
}
