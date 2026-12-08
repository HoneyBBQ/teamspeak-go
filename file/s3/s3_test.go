package s3

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/internal/request"
)

var errDisk = errors.New("disk gone")

func listField(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

type s3Answer func(teamspeak.Request, string) ([]map[string]string, error)

type fakeS3Client struct {
	answer s3Answer
	uid    teamspeak.UID
	lines  []string
	reqs   []teamspeak.Request
	caps   teamspeak.ServerCapabilities
	mu     sync.Mutex
}

func (f *fakeS3Client) Send(_ context.Context, req teamspeak.Request) ([]map[string]string, error) {
	line := req.Encode(func(pw string) string {
		if pw == "" {
			return ""
		}

		return "HASH(" + pw + ")"
	})
	f.mu.Lock()
	f.lines = append(f.lines, line)
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()

	if f.answer == nil {
		return nil, nil
	}

	return f.answer(req, line)
}

func (f *fakeS3Client) ServerCapabilities() teamspeak.ServerCapabilities { return f.caps }

func (f *fakeS3Client) UID() teamspeak.UID { return f.uid }

// bareS3Client implements Client without AvatarClient.
type bareS3Client struct {
	sent []string
	caps teamspeak.ServerCapabilities
}

func (b *bareS3Client) Send(_ context.Context, req teamspeak.Request) ([]map[string]string, error) {
	b.sent = append(b.sent, req.Command())

	return nil, nil
}

func (b *bareS3Client) ServerCapabilities() teamspeak.ServerCapabilities { return b.caps }

func newS3Harness(extensions []string, answer s3Answer) (*Files, *fakeS3Client) {
	c := &fakeS3Client{
		caps: teamspeak.ServerCapabilities{
			Family:     teamspeak.ServerFamilyTS6,
			Version:    "6.0.0-beta14",
			Extensions: extensions,
		},
		uid:    "HYqkXu981igdjfxleVv2aYOmdkdumh2pFrkTSLRHG5k=",
		answer: answer,
	}

	return New(c, Options{}), c
}

func noAnswer(teamspeak.Request, string) ([]map[string]string, error) { return nil, nil }

func successAnswer(success string) s3Answer {
	return func(teamspeak.Request, string) ([]map[string]string, error) {
		return []map[string]string{{"success": success}}, nil
	}
}

func TestNewPanicsOnNilClient(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("New(nil) did not panic")
		}
	}()
	_ = New(nil, Options{})
}

func TestNormalizePath(t *testing.T) {
	for path, want := range map[string]string{
		"a.txt":       "/a.txt",
		"/a.txt":      "/a.txt",
		"dir/a b.txt": "/dir/a b.txt",
		"/dir/.hid":   "/dir/.hid",
		"a..b":        "/a..b",
	} {
		got, err := normalizePath(path)
		if err != nil || got != want {
			t.Errorf("normalizePath(%q) = %q, %v, want %q", path, got, err, want)
		}
	}
	for _, path := range []string{
		"", "/", "a/", "a//b", "//a", "/a/./b", "../a", "a/..", ".", "a\nb", "a\x00b", "a\x7fb", "a\tb",
	} {
		_, err := normalizePath(path)
		if !errors.Is(err, teamspeak.ErrInvalidCommand) {
			t.Errorf("normalizePath(%q) err = %v, want ErrInvalidCommand", path, err)
		}
	}
}

func TestParseFileList_Valid(t *testing.T) {
	got, err := parseFileList(listField(
		`{"contents":[{"key":"dir/a.txt","last_modified":"2026-11-08T19:52:49.518Z","size":2},` +
			`{"key":"/b","size":0,"last_modified":"nonsense"},{"key":"c","size":7}]}`))
	if err != nil || len(got) != 3 {
		t.Fatalf("got %+v, %v", got, err)
	}
	want := time.Date(2026, 11, 8, 19, 52, 49, 518_000_000, time.UTC)
	if got[0].Path != "/dir/a.txt" || got[0].Size != 2 || !got[0].ModifiedAt.Equal(want) {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].Path != "/b" || got[1].Size != 0 || !got[1].ModifiedAt.IsZero() {
		t.Errorf("second = %+v, want zero time", got[1])
	}
	if got[2].Path != "/c" || got[2].Size != 7 || !got[2].ModifiedAt.IsZero() {
		t.Errorf("third = %+v", got[2])
	}

	for _, field := range []string{"", listField(`{"contents":[]}`)} {
		empty, emptyErr := parseFileList(field)
		if emptyErr != nil || empty == nil || len(empty) != 0 {
			t.Errorf("parseFileList(%q) = %#v, %v", field, empty, emptyErr)
		}
	}

	unpadded := strings.TrimRight(listField(`{"contents":[{"key":"a","size":1}]}`), "=")
	got, err = parseFileList(unpadded)
	if err != nil || len(got) != 1 {
		t.Errorf("unpadded: %+v, %v", got, err)
	}
}

func TestParseFileList_Malformed(t *testing.T) {
	for name, field := range map[string]string{
		"not base64":        "!!!",
		"not json":          listField("nope"),
		"json null":         listField("null"),
		"an array":          listField(`[]`),
		"no contents":       listField(`{}`),
		"contents null":     listField(`{"contents":null}`),
		"contents a string": listField(`{"contents":"x"}`),
		"item not object":   listField(`{"contents":[1]}`),
		"item null":         listField(`{"contents":[null]}`),
		"no key":            listField(`{"contents":[{"size":1}]}`),
		"key number":        listField(`{"contents":[{"key":1,"size":1}]}`),
		"key null":          listField(`{"contents":[{"key":null,"size":1}]}`),
		"no size":           listField(`{"contents":[{"key":"a"}]}`),
		"size string":       listField(`{"contents":[{"key":"a","size":"1"}]}`),
		"size negative":     listField(`{"contents":[{"key":"a","size":-1}]}`),
		"size fraction":     listField(`{"contents":[{"key":"a","size":1.5}]}`),
	} {
		_, err := parseFileList(field)
		if !errors.Is(err, teamspeak.ErrNoData) || !strings.Contains(err.Error(), "malformed file list") {
			t.Errorf("%s: err = %v, want malformed file list wrapping ErrNoData", name, err)
		}
	}
}

func discardErr[T any](_ T, err error) error { return err }

func TestRefusesAServerWithoutTheExtensionBeforeSending(t *testing.T) {
	f, c := newS3Harness([]string{"FILETIME"}, noAnswer)
	ctx := t.Context()
	info := &UploadInfo{ChannelID: 2}

	calls := map[string]func() error{
		"InitUpload":     func() error { return discardErr(f.InitUpload(ctx, 2, "a", 1, FileOptions{})) },
		"InitDownload":   func() error { return discardErr(f.InitDownload(ctx, 2, "a", FileOptions{})) },
		"CompleteUpload": func() error { return f.CompleteUpload(ctx, info, CompleteUploadOptions{}) },
		"List":           func() error { return discardErr(f.List(ctx, 2, FileOptions{})) },
		"Delete":         func() error { return f.Delete(ctx, 2, "a", FileOptions{}) },
		"DeleteFiles":    func() error { return f.DeleteFiles(ctx, 2, []string{"a", "b"}, FileOptions{}) },
		"Rename":         func() error { return f.Rename(ctx, 2, "a", "b", FileOptions{}) },
		"RenameFiles":    func() error { return f.RenameFiles(ctx, 2, nil, FileOptions{}) },
		"Upload":         func() error { return f.Upload(ctx, 2, "a", []byte("x"), UploadOptions{}) },
		"Download":       func() error { return discardErr(f.Download(ctx, 2, "a", DownloadOptions{})) },
	}
	for name, call := range calls {
		var unsupported *UnsupportedError
		err := call()
		if !errors.As(err, &unsupported) {
			t.Errorf("%s: err = %v, want *UnsupportedError", name, err)

			continue
		}
		if unsupported.Family != teamspeak.ServerFamilyTS6 || unsupported.Version != "6.0.0-beta14" ||
			len(unsupported.Extensions) != 1 || unsupported.Extensions[0] != "FILETIME" {
			t.Errorf("%s: %+v", name, unsupported)
		}
	}
	if len(c.lines) != 0 {
		t.Errorf("sent %q, want nothing", c.lines)
	}
}

func TestUnsupportedError_Message(t *testing.T) {
	err := &UnsupportedError{Family: teamspeak.ServerFamilyTS3, Version: "3.13.8", Extensions: []string{"A", "B"}}
	want := "S3 file transfer needs a server that names s3 among its extensions; this is " +
		teamspeak.ServerFamilyTS3.String() + " (3.13.8), which names A, B"
	if err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
	unknown := &UnsupportedError{}
	want = "S3 file transfer needs a server that names s3 among its extensions; " +
		"this is an unknown server, which names none"
	if unknown.Error() != want {
		t.Errorf("Error() = %q, want %q", unknown.Error(), want)
	}
}

func TestControlCommands_Presign(t *testing.T) {
	t.Run("InitUpload sends rowed parameters, hashes password, attaches spec", func(t *testing.T) {
		f, c := newS3Harness([]string{"s3"}, func(teamspeak.Request, string) ([]map[string]string, error) {
			return []map[string]string{
				{"key": "/dir/a b.txt"},
				{"url": "https://storage.example/k?sig=1", "key": "/dir/a b.txt"},
			}, nil
		})
		info, err := f.InitUpload(t.Context(), 7, "dir/a b.txt", 42, FileOptions{Password: "secret"})
		if err != nil {
			t.Fatal(err)
		}
		want := `s3ft_getpresignedurl chid=7 chpw=HASH(secret)|key=\/dir\/a\sb.txt verb=PUT length=42`
		if c.lines[0] != want {
			t.Errorf("sent %q, want %q", c.lines[0], want)
		}
		if info.ChannelID != 7 || info.Path != "/dir/a b.txt" || info.Size != 42 ||
			info.URL != "https://storage.example/k?sig=1" {
			t.Errorf("info = %+v", info)
		}
		spec := request.Response(c.reqs[0])
		if spec == nil || spec.Correlated == nil || spec.Correlated.Key != "return_code" ||
			!spec.Declares(NotifyPresignedURLs) || spec.Correlated.EndsCommand {
			t.Errorf("presign spec = %#v", spec)
		}
	})

	t.Run("InitDownload sends GET with length=0", func(t *testing.T) {
		f, c := newS3Harness([]string{"s3"}, func(teamspeak.Request, string) ([]map[string]string, error) {
			return []map[string]string{{"url": "https://storage.example/a", "key": "/a"}}, nil
		})
		info, err := f.InitDownload(t.Context(), 3, "/a", FileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if want := `s3ft_getpresignedurl chid=3 chpw=|key=\/a verb=GET length=0`; c.lines[0] != want {
			t.Errorf("sent %q, want %q", c.lines[0], want)
		}
		if info.ChannelID != 3 || info.Path != "/a" || info.URL != "https://storage.example/a" {
			t.Errorf("info = %+v", info)
		}
	})
}

func TestControlCommands_CompleteUpload(t *testing.T) {
	success := "1"
	f, c := newS3Harness([]string{"s3"}, func(teamspeak.Request, string) ([]map[string]string, error) {
		return []map[string]string{{"success": success}}, nil
	})
	info := &UploadInfo{ChannelID: 9, Path: "/a"}
	err := f.CompleteUpload(t.Context(), info, CompleteUploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := "s3ft_upload_done_notification chid=9 chpw="; c.lines[0] != want {
		t.Errorf("sent %q, want %q", c.lines[0], want)
	}
	spec := request.Response(c.reqs[0])
	if spec == nil || spec.Correlated == nil || !spec.Correlated.EndsCommand || !spec.Declares(NotifyUploadDone) {
		t.Errorf("upload_done spec = %#v", spec)
	}

	success = "0"
	err = f.CompleteUpload(t.Context(), info, CompleteUploadOptions{})
	var failed *TransferError
	if !errors.As(err, &failed) || failed.Status != 0 || !errors.Is(err, ErrTransfer) {
		t.Errorf("err = %v, want *TransferError", err)
	}
}

func TestControlCommands_ListAndDelete(t *testing.T) {
	f, c := newS3Harness([]string{"s3"}, func(req teamspeak.Request, _ string) ([]map[string]string, error) {
		if req.Command() == CommandListFiles {
			return []map[string]string{{"b64_json": listField(`{"contents":[{"key":"a","size":3}]}`)}}, nil
		}

		return []map[string]string{{"success": "1"}}, nil
	})
	files, err := f.List(t.Context(), 5, FileOptions{})
	if err != nil || len(files) != 1 || files[0].Path != "/a" {
		t.Fatalf("List = %+v, %v", files, err)
	}
	if spec := request.Response(c.reqs[0]); spec == nil || !spec.Declares(NotifyFileList) {
		t.Errorf("list spec = %#v", spec)
	}

	err = f.Delete(t.Context(), 4, "dir/a.txt", FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := `s3ft_deletefile chid=4 chpw= key=\/dir\/a.txt`; c.lines[1] != want {
		t.Errorf("Delete sent %q, want %q", c.lines[1], want)
	}
	if spec := request.Response(c.reqs[1]); spec == nil || !spec.Correlated.EndsCommand || !spec.Declares(NotifyDelete) {
		t.Errorf("delete spec = %#v", spec)
	}

	err = f.DeleteFiles(t.Context(), 4, nil, FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	err = f.DeleteFiles(t.Context(), 4, []string{"a.txt"}, FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := `s3ft_deletefile chid=4 chpw= key=\/a.txt`; c.lines[2] != want {
		t.Errorf("single DeleteFiles sent %q, want %q", c.lines[2], want)
	}
	err = f.DeleteFiles(t.Context(), 4, []string{"a b.txt", "dir/c.txt"}, FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := `s3ft_deletefiles chid=4 chpw=|chid=4 key=\/a\sb.txt|chid=4 key=\/dir\/c.txt`; c.lines[3] != want {
		t.Errorf("batch DeleteFiles sent %q, want %q", c.lines[3], want)
	}
}

func TestControlCommands_Rename(t *testing.T) {
	f, c := newS3Harness([]string{"s3"}, successAnswer("1"))
	err := f.Rename(t.Context(), 4, "old name.txt", "dir/new.txt", FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := `s3ft_renamefile chid=4 chpw= key_old=\/old\sname.txt key_new=\/dir\/new.txt`; c.lines[0] != want {
		t.Errorf("Rename sent %q, want %q", c.lines[0], want)
	}
	renames := []Rename{{OldPath: "a", NewPath: "b c"}, {OldPath: "d", NewPath: "e/f"}}
	err = f.RenameFiles(t.Context(), 4, renames, FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantRenameBatch := `s3ft_renamefiles chid=4 chpw=|chid=4 key_old=\/a key_new=\/b\sc|` +
		`chid=4 key_old=\/d key_new=\/e\/f`
	if c.lines[1] != wantRenameBatch {
		t.Errorf("RenameFiles sent %q, want %q", c.lines[1], wantRenameBatch)
	}
}

type s3Storage struct {
	*httptest.Server

	requests []*http.Request
	bodies   [][]byte
	mu       sync.Mutex
}

func newS3Storage(t *testing.T, handler http.HandlerFunc) *s3Storage {
	t.Helper()
	s := &s3Storage{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, r)
		s.bodies = append(s.bodies, body)
		s.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(s.Close)

	return s
}

func (s *s3Storage) transfer() TransferOptions { return TransferOptions{HTTPClient: s.Client()} }

func (s *s3Storage) upload(t *testing.T, size uint64, data io.Reader) error {
	t.Helper()
	info := &UploadInfo{
		ChannelID: 1, Path: "/dir/a.txt", Size: size, URL: s.URL + "/bucket/dir/a.txt?X-Amz-Signature=secret",
	}
	_, err := UploadData(t.Context(), info, data, s.transfer())

	return err
}

func s3DownloadInfo(s *s3Storage) *DownloadInfo {
	return &DownloadInfo{ChannelID: 1, Path: "/dir/a.txt", URL: s.URL + "/bucket/dir/a.txt?X-Amz-Signature=secret"}
}

const noSuchKey = `<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>gone</Message></Error>`

func TestUploadData_PUTAndLengthValidation(t *testing.T) {
	t.Run("PUT exact signed length and read ETag", func(t *testing.T) {
		s := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("ETag", `"etag-123"`)
			w.WriteHeader(http.StatusOK)
		})
		info := &UploadInfo{
			ChannelID: 1, Path: "/dir/a.txt", Size: 5,
			URL: s.URL + "/bucket/dir/a.txt?X-Amz-Signature=secret",
		}
		res, err := UploadData(t.Context(), info, strings.NewReader("hello"), s.transfer())
		if err != nil || res.ETag != `"etag-123"` {
			t.Fatalf("res = %+v, %v", res, err)
		}
		r := s.requests[0]
		if r.Method != http.MethodPut || r.ContentLength != 5 ||
			string(s.bodies[0]) != "hello" || len(r.TransferEncoding) != 0 {
			t.Errorf("%s len=%d body=%q te=%v", r.Method, r.ContentLength, s.bodies[0], r.TransferEncoding)
		}
	})

	t.Run("zero-size PUT and length mismatches", func(t *testing.T) {
		s := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		err := s.upload(t, 0, strings.NewReader(""))
		if err != nil {
			t.Fatal(err)
		}
		err = s.upload(t, 0, strings.NewReader("x"))
		if !errors.Is(err, ErrTransfer) {
			t.Errorf("excess on 0-byte upload: err = %v", err)
		}
		err = s.upload(t, 10, strings.NewReader("short"))
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("short upload: err = %v", err)
		}
		err = s.upload(t, 3, strings.NewReader("too long"))
		if !errors.Is(err, ErrTransfer) {
			t.Errorf("long upload: err = %v", err)
		}
		broken := io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(errDisk))
		err = s.upload(t, 10, broken)
		if !errors.Is(err, errDisk) {
			t.Errorf("reader error: err = %v", err)
		}
	})
}

func TestUploadData_HTTPErrorsAndRedaction(t *testing.T) {
	s := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<Error><Code>SignatureDoesNotMatch</Code></Error>`)
	})
	err := s.upload(t, 2, strings.NewReader("ab"))
	var transfer *TransferError
	if !errors.As(err, &transfer) || transfer.Status != 403 || transfer.Code != "SignatureDoesNotMatch" ||
		!errors.Is(err, ErrTransfer) {
		t.Fatalf("err = %v", err)
	}

	// Closed storage transport error never leaks URL/signature.
	s2 := newS3Storage(t, func(http.ResponseWriter, *http.Request) {})
	info := &UploadInfo{Path: "/dir/a.txt", Size: 1, URL: s2.URL + "/bucket/k?X-Amz-Signature=supersecret"}
	s2.Close()
	_, err = UploadData(t.Context(), info, strings.NewReader("a"), s2.transfer())
	if !errors.As(err, &transfer) || transfer.Err == nil {
		t.Fatalf("closed err = %v", err)
	}
	for _, text := range []string{err.Error(), transfer.Err.Error()} {
		if strings.Contains(text, "supersecret") || strings.Contains(text, "X-Amz") || strings.Contains(text, "/bucket") {
			t.Errorf("%q leaked presigned URL", text)
		}
	}
}

func TestDownloadData_DataPlane(t *testing.T) {
	s := newS3Storage(t, func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader("0123456789"))
	})
	var out bytes.Buffer
	err := DownloadData(t.Context(), s3DownloadInfo(s), &out,
		DownloadDataOptions{Transfer: s.transfer(), SeekPosition: 4})
	if err != nil || out.String() != "456789" {
		t.Fatalf("seek 206: %q, %v", out.String(), err)
	}

	s200 := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "0123456789") })
	out.Reset()
	err = DownloadData(t.Context(), s3DownloadInfo(s200), &out,
		DownloadDataOptions{Transfer: s200.transfer(), SeekPosition: 4})
	if err != nil || out.String() != "456789" {
		t.Fatalf("seek 200 skip: %q, %v", out.String(), err)
	}

	s404 := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, noSuchKey)
	})
	var te *TransferError
	err = DownloadData(t.Context(), s3DownloadInfo(s404), io.Discard, DownloadDataOptions{Transfer: s404.transfer()})
	if !errors.As(err, &te) || te.Status != 404 || te.Code != "NoSuchKey" {
		t.Errorf("404: %v", err)
	}

	s206 := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusPartialContent) })
	err = DownloadData(t.Context(), s3DownloadInfo(s206), io.Discard, DownloadDataOptions{Transfer: s206.transfer()})
	if !errors.As(err, &te) || te.Status != 206 {
		t.Errorf("unexpected 206: %v", err)
	}
}

// Security tests: HTTPS-only default, opt-in AllowInsecureHTTP, non-HTTP(S)
// rejection without URL leakage, zero-hop 3xx redirect block, and cookie jar
// isolation without mutating the caller's *http.Client.
func TestEgressSecurity_HTTPSDefaultAndAllowHTTP(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "ok")

			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(plain.Close)

	upInfo := &UploadInfo{Path: "/a", Size: 2, URL: plain.URL + "/obj?X-Amz-Signature=leakcheck"}
	_, err := UploadData(t.Context(), upInfo, strings.NewReader("ab"), TransferOptions{HTTPClient: plain.Client()})
	if !errors.Is(err, ErrTransfer) || hits.Load() != 0 {
		t.Fatalf("http upload default: err=%v hits=%d, want rejected with 0 hits", err, hits.Load())
	}
	if strings.Contains(err.Error(), "leakcheck") {
		t.Errorf("error leaked presigned URL: %q", err.Error())
	}

	downInfo := &DownloadInfo{Path: "/a", URL: plain.URL + "/obj?X-Amz-Signature=leakcheck"}
	plainOpts := DownloadDataOptions{Transfer: TransferOptions{HTTPClient: plain.Client()}}
	err = DownloadData(t.Context(), downInfo, io.Discard, plainOpts)
	if !errors.Is(err, ErrTransfer) || hits.Load() != 0 {
		t.Fatalf("http download default: err=%v hits=%d, want rejected with 0 hits", err, hits.Load())
	}
	if strings.Contains(err.Error(), "leakcheck") {
		t.Errorf("error leaked presigned URL: %q", err.Error())
	}

	// Opt-in AllowInsecureHTTP succeeds for both upload and download.
	allow := TransferOptions{HTTPClient: plain.Client(), AllowInsecureHTTP: true}
	_, err = UploadData(t.Context(), upInfo, strings.NewReader("ab"), allow)
	if err != nil {
		t.Fatalf("AllowInsecureHTTP upload: %v", err)
	}
	var buf bytes.Buffer
	err = DownloadData(t.Context(), downInfo, &buf, DownloadDataOptions{Transfer: allow})
	if err != nil || buf.String() != "ok" {
		t.Fatalf("AllowInsecureHTTP download: %q, %v", buf.String(), err)
	}
}

func TestEgressSecurity_NonHTTPSchemesRejected(t *testing.T) {
	allow := TransferOptions{AllowInsecureHTTP: true}
	downOpts := DownloadDataOptions{Transfer: allow}
	for _, raw := range []string{
		"file:///etc/passwd?token=leakcheck",
		"data:text/plain,leakcheck",
		"ftp://storage.example/file?sig=leakcheck",
		"://bad-url/leakcheck",
		"https:///no-host?sig=leakcheck",
	} {
		_, err := UploadData(t.Context(), &UploadInfo{Path: "/a", Size: 0, URL: raw}, strings.NewReader(""), allow)
		if !errors.Is(err, ErrTransfer) {
			t.Errorf("upload %q: err = %v, want ErrTransfer", raw, err)
		}
		if err != nil && strings.Contains(err.Error(), "leakcheck") {
			t.Errorf("upload %q leaked URL in %q", raw, err.Error())
		}
		err = DownloadData(t.Context(), &DownloadInfo{Path: "/a", URL: raw}, io.Discard, downOpts)
		if !errors.Is(err, ErrTransfer) {
			t.Errorf("download %q: err = %v, want ErrTransfer", raw, err)
		}
		if err != nil && strings.Contains(err.Error(), "leakcheck") {
			t.Errorf("download %q leaked URL in %q", raw, err.Error())
		}
	}
}

func TestEgressSecurity_NoRedirects(t *testing.T) {
	var secondHopHits atomic.Int32
	secondHop := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHopHits.Add(1)
		_, _ = io.WriteString(w, "internal-metadata")
	}))
	t.Cleanup(secondHop.Close)

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secondHop.URL+"/latest/meta-data", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	// Even if the caller's http.Client explicitly permits redirects, S3 refuses them.
	callerClient := redirector.Client()
	origRedirectCalled := false
	callerClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		origRedirectCalled = true

		return nil
	}

	var te *TransferError
	err := DownloadData(t.Context(), &DownloadInfo{Path: "/a", URL: redirector.URL + "/obj?sig=secret"},
		io.Discard, DownloadDataOptions{Transfer: TransferOptions{HTTPClient: callerClient}})
	if !errors.As(err, &te) || te.Status != http.StatusFound || secondHopHits.Load() != 0 {
		t.Fatalf("download redirect: err=%v te=%+v secondHopHits=%d", err, te, secondHopHits.Load())
	}
	if origRedirectCalled {
		t.Error("caller CheckRedirect was invoked instead of being overridden")
	}

	_, err = UploadData(t.Context(), &UploadInfo{Path: "/a", Size: 2, URL: redirector.URL + "/obj?sig=secret"},
		strings.NewReader("ab"), TransferOptions{HTTPClient: callerClient})
	if !errors.As(err, &te) || te.Status != http.StatusFound || secondHopHits.Load() != 0 {
		t.Fatalf("upload redirect: err=%v te=%+v secondHopHits=%d", err, te, secondHopHits.Load())
	}
	if callerClient.CheckRedirect == nil {
		t.Error("caller HTTPClient was mutated")
	}
}

func TestEgressSecurity_NoAmbientCookies(t *testing.T) {
	var gotCookie string
	s := newS3Storage(t, func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		_, _ = io.WriteString(w, "ok")
	})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{{
		Name: "session", Value: "super-secret-cookie",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}})

	callerClient := s.Client()
	callerClient.Jar = jar

	var out bytes.Buffer
	err = DownloadData(t.Context(), s3DownloadInfo(s), &out,
		DownloadDataOptions{Transfer: TransferOptions{HTTPClient: callerClient}})
	if err != nil || out.String() != "ok" {
		t.Fatalf("download: %q, %v", out.String(), err)
	}
	if gotCookie != "" {
		t.Errorf("storage received Cookie %q, want none", gotCookie)
	}
	if callerClient.Jar != jar {
		t.Error("caller HTTPClient.Jar was mutated")
	}
}

func TestOneShotUploadAndDownloadAndBoundOptions(t *testing.T) {
	s := newS3Storage(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, strings.Repeat("x", 100))

			return
		}
		w.WriteHeader(http.StatusOK)
	})
	c := &fakeS3Client{
		caps: teamspeak.ServerCapabilities{Family: teamspeak.ServerFamilyTS6, Extensions: []string{"s3"}},
		answer: func(req teamspeak.Request, _ string) ([]map[string]string, error) {
			if req.Command() == CommandGetPresignedURL {
				return []map[string]string{{"url": s.URL + "/bucket/k?sig=secret", "key": "/k"}}, nil
			}

			return []map[string]string{{"success": "1"}}, nil
		},
	}
	// Bound defaults in New(c, Options{...}) apply to every call.
	f := New(c, Options{Transfer: s.transfer(), MaxSize: 99})

	err := f.Upload(t.Context(), 6, "k", []byte("data"), UploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.lines) != 2 || c.lines[1] != "s3ft_upload_done_notification chid=6 chpw=" {
		t.Errorf("sent %q", c.lines)
	}

	_, err = f.Download(t.Context(), 6, "k", DownloadOptions{})
	if !errors.Is(err, ErrTransfer) {
		t.Errorf("Download over bound MaxSize=99: err = %v, want ErrTransfer", err)
	}
	got, err := f.Download(t.Context(), 6, "k", DownloadOptions{MaxSize: 100})
	if err != nil || len(got) != 100 {
		t.Errorf("Download with override MaxSize=100: len=%d err=%v", len(got), err)
	}
}

func TestPresignedURLSecretsRedactedAndSurviveJSON(t *testing.T) {
	values := []any{
		UploadInfo{ChannelID: 1, Path: "/a", Size: 4, URL: "https://storage.example/a?X-Amz-Signature=s3cret"},
		DownloadInfo{ChannelID: 1, Path: "/a", URL: "https://storage.example/a?X-Amz-Signature=s3cret"},
	}
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if out := fmt.Sprintf(verb, v); strings.Contains(out, "s3cret") || !strings.Contains(out, "redacted") {
				t.Errorf("%T with %s = %q", v, verb, out)
			}
		}
		for name, newHandler := range map[string]func(*bytes.Buffer) slog.Handler{
			"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
			"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		} {
			var buf bytes.Buffer
			slog.New(newHandler(&buf)).Info("v", "info", v)
			if out := buf.String(); strings.Contains(out, "s3cret") || !strings.Contains(out, "redacted") {
				t.Errorf("%T slog %s = %q", v, name, out)
			}
		}
		raw, err := json.Marshal(v)
		if err != nil || !strings.Contains(string(raw), "s3cret") {
			t.Errorf("json.Marshal(%T) = %q, %v", v, raw, err)
		}
	}
}

func TestTransferError_Unwraps(t *testing.T) {
	withCause := &TransferError{Err: errDisk, msg: "the upload of /a got no answer from the storage"}
	if !errors.Is(withCause, errDisk) || !errors.Is(withCause, ErrTransfer) {
		t.Errorf("%v should wrap cause and ErrTransfer", withCause)
	}
	bare := &TransferError{Status: 404, msg: "the storage refused the download of /a: HTTP 404"}
	if errors.Is(bare, errDisk) || !errors.Is(bare, ErrTransfer) || len(bare.Unwrap()) != 1 {
		t.Errorf("%v should wrap ErrTransfer alone", bare)
	}
}
