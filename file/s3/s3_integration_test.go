//go:build integration

package s3_test

// Live tests of TeamSpeak 6 S3 file transfer. The S3 tests run when
// TEAMSPEAK_S3_ADDR names a TeamSpeak 6 server with S3 file transfer on, as
// scripts/s3-lab.sh starts one; the test verifying a non-S3 server is refused
// runs against TEAMSPEAK_ADDR.
//
//	./scripts/s3-lab.sh /tmp/s3-lab
//	set -a; . /tmp/ts-s3.env; set +a
//	go test -tags integration -v ./file/s3/...

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // an avatar's flag on the wire is its MD5
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/client"
	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/file/classic"
	"github.com/honeybbq/teamspeak-go/file/s3"
	"github.com/honeybbq/teamspeak-go/identity"
	"github.com/honeybbq/teamspeak-go/internal/teststrict"
	"github.com/honeybbq/teamspeak-go/serverquery"
)

const liveEventWait = 10 * time.Second

type s3Lab struct {
	c        *client.Client
	files    *s3.Files
	transfer s3.TransferOptions
	dir      string
	cid      teamspeak.ChannelID
}

func s3Run() string { return strings.ToLower(strings.TrimLeft(time.Now().Format("0405.000"), "0")) }

func cleanupContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 15*time.Second)
}

func requireNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func connectWithRetries(ctx context.Context, t *testing.T, c *client.Client) error {
	t.Helper()
	var err error
	for attempt := range 5 {
		tryCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err = c.Connect(tryCtx)
		cancel()
		if err == nil {
			return nil
		}
		if attempt < 4 {
			time.Sleep(time.Duration(attempt+1) * time.Second)
		}
	}

	return err
}

func dialVoice(t *testing.T, addr, serverPassword, nickname string, extra ...client.Option) *client.Client {
	t.Helper()
	id, err := identity.Generate(context.Background(), 8)
	requireNoErr(t, err)
	opts := extra
	if serverPassword != "" {
		opts = append(opts, client.WithServerPassword(serverPassword))
	}
	c, err := client.New(id, addr, nickname, opts...)
	requireNoErr(t, err)
	requireNoErr(t, connectWithRetries(context.Background(), t, c))
	for deadline := time.Now().Add(liveEventWait); c.ChannelID() == 0 && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}

	return c
}

func connectVoice(t *testing.T, addr, serverPassword, nickname string, opts ...client.Option) *client.Client {
	t.Helper()
	c := dialVoice(t, addr, serverPassword, nickname, opts...)
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = c.Disconnect(ctx)
	})

	return c
}

func listen[E any](t *testing.T, reg func(func(E)) func()) <-chan E {
	t.Helper()
	ch := make(chan E, 64)
	off := reg(func(e E) {
		select {
		case ch <- e:
		default:
		}
	})
	t.Cleanup(off)

	return ch
}

func await[E any](t *testing.T, ch <-chan E, what string, match func(E) bool) E {
	t.Helper()
	timer := time.NewTimer(liveEventWait)
	defer timer.Stop()
	for {
		select {
		case e := <-ch:
			if match(e) {
				return e
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func s3HTTPClient(t *testing.T) *http.Client {
	t.Helper()
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if path := os.Getenv("TEAMSPEAK_S3_CA"); path != "" {
		pem, readErr := os.ReadFile(path) //nolint:gosec // the path is the environment's CA file
		requireNoErr(t, readErr)
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatalf("%s holds no certificate", path)
		}
	}
	tlsConfig := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}

	return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}}
}

var (
	s3LabOnce sync.Once
	s3LabC    *client.Client
)

func requireS3Lab(t *testing.T) *s3Lab {
	t.Helper()
	addr := os.Getenv("TEAMSPEAK_S3_ADDR")
	if addr == "" {
		teststrict.Skip(t, teststrict.CategoryS3,
			"TEAMSPEAK_S3_ADDR not set — skip S3 file transfer test (scripts/s3-lab.sh starts a server)")
	}
	s3LabOnce.Do(func() {
		s3LabC = dialVoice(t, addr, os.Getenv("TEAMSPEAK_S3_SERVER_PASSWORD"), "ts-go-s3")
	})
	if s3LabC == nil {
		t.Fatal("the S3 client could not be set up")
	}
	tr := s3.TransferOptions{HTTPClient: s3HTTPClient(t)}

	return &s3Lab{
		c:        s3LabC,
		files:    s3.New(s3LabC, s3.Options{Transfer: tr}),
		cid:      s3LabC.ChannelID(),
		transfer: tr,
		dir:      "/ts-go-" + s3Run(),
	}
}

func (l *s3Lab) upload(t *testing.T, path string, data []byte) {
	t.Helper()
	requireNoErr(t, l.files.Upload(t.Context(), l.cid, path, data, s3.UploadOptions{}))
}

func (l *s3Lab) download(t *testing.T, path string, opts s3.DownloadOptions) ([]byte, error) {
	t.Helper()

	return l.files.Download(t.Context(), l.cid, path, opts)
}

func (l *s3Lab) remove(t *testing.T, cid teamspeak.ChannelID, path string) {
	t.Helper()
	requireNoErr(t, l.files.Delete(t.Context(), cid, path, s3.FileOptions{}))
}

func (l *s3Lab) listed(t *testing.T, path string) (s3.Entry, bool) {
	t.Helper()
	files, err := l.files.List(t.Context(), l.cid, s3.FileOptions{})
	requireNoErr(t, err)
	for _, f := range files {
		if f.Path == path {
			return f, true
		}
	}

	return s3.Entry{}, false
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	requireNoErr(t, err)

	return b
}

func requireServerCode(t *testing.T, err error, want errcode.Code) {
	t.Helper()
	var serverErr *teamspeak.ServerError
	if !errors.As(err, &serverErr) || serverErr.Code != want {
		t.Fatalf("err = %v, want the server's error %d", err, want)
	}
}

func requireFailedPermID(t *testing.T, err error, want teamspeak.PermissionID) {
	t.Helper()
	var serverErr *teamspeak.ServerError
	if !errors.As(err, &serverErr) || serverErr.FailedPermID != want {
		t.Fatalf("err = %#v, want FailedPermID %d", err, want)
	}
}

func (l *s3Lab) cleanupPrefix(t *testing.T, prefix string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		files, err := l.files.List(ctx, l.cid, s3.FileOptions{})
		if err != nil {
			return
		}
		for _, f := range files {
			if strings.HasPrefix(f.Path, prefix) {
				_ = l.files.Delete(ctx, l.cid, f.Path, s3.FileOptions{})
			}
		}
	})
}

func TestLive_S3NamedAmongTheServersExtensions(t *testing.T) {
	l := requireS3Lab(t)
	if !l.c.ServerCapabilities().HasExtension(teamspeak.ServerExtensionS3) {
		t.Errorf("extensions = %v, want s3 among them", l.c.ServerCapabilities().Extensions)
	}
}

func TestLive_S3UploadsListsDownloadsAndDeletesAFile(t *testing.T) {
	l := requireS3Lab(t)
	path := l.dir + "/round-trip.bin"
	data := randomBytes(t, 200_000)
	l.upload(t, path, data)

	entry, ok := l.listed(t, path)
	if !ok || entry.Size != 200_000 || entry.ModifiedAt.IsZero() {
		t.Errorf("listed = %+v, %v", entry, ok)
	}
	got, err := l.download(t, path, s3.DownloadOptions{})
	requireNoErr(t, err)
	if !bytes.Equal(got, data) {
		t.Errorf("downloaded %d bytes that differ from the %d uploaded", len(got), len(data))
	}

	l.remove(t, l.cid, path)
	if _, ok = l.listed(t, path); ok {
		t.Error("the file is still listed after its delete")
	}
	_, err = l.download(t, path, s3.DownloadOptions{})
	var transfer *s3.TransferError
	if !errors.As(err, &transfer) || transfer.Status != http.StatusNotFound {
		t.Errorf("download of a deleted file: err = %v, want 404", err)
	}
}

func TestLive_S3AFileOfSizeZero(t *testing.T) {
	l := requireS3Lab(t)
	path := l.dir + "/empty.bin"
	l.upload(t, path, nil)
	entry, ok := l.listed(t, path)
	if !ok || entry.Size != 0 {
		t.Errorf("listed = %+v, %v", entry, ok)
	}
	l.remove(t, l.cid, path)
}

func TestLive_S3DownloadsTheRestOfAFileFromSeekPosition(t *testing.T) {
	l := requireS3Lab(t)
	path := l.dir + "/seek.bin"
	data := randomBytes(t, 10_000)
	l.upload(t, path, data)
	defer l.remove(t, l.cid, path)

	rest, err := l.download(t, path, s3.DownloadOptions{SeekPosition: 9_000})
	requireNoErr(t, err)
	if !bytes.Equal(rest, data[9_000:]) {
		t.Errorf("got %d bytes, want the last 1000 of the file", len(rest))
	}
}

func TestLive_S3KeepsNamesTheServerHasToEncode(t *testing.T) {
	l := requireS3Lab(t)
	paths := []string{l.dir + "/a b+c#d&e=f%20g.txt", l.dir + "/ünï€ (1).txt", l.dir + "/nested/deeper/x.txt"}
	for _, path := range paths {
		l.upload(t, path, []byte(path))
	}
	for _, path := range paths {
		if _, ok := l.listed(t, path); !ok {
			t.Errorf("%q is not listed", path)
		}
		got, err := l.download(t, path, s3.DownloadOptions{})
		requireNoErr(t, err)
		if string(got) != path {
			t.Errorf("%q downloaded as %q", path, got)
		}
		l.remove(t, l.cid, path)
	}
	// TeamSpeak 6 6.0.0-beta15 rejects Windows-reserved characters (?, *, :, \, <, >, ", |).
	for _, disallowed := range []string{l.dir + "/a?b.txt", l.dir + "/a:b.txt"} {
		_, err := l.files.InitUpload(t.Context(), l.cid, disallowed, 1, s3.FileOptions{})
		requireServerCode(t, err, errcode.FileInvalidPath)
	}
}

func TestLive_S3ReplacesAFileAlreadyAtThePath(t *testing.T) {
	l := requireS3Lab(t)
	path := l.dir + "/replace.txt"
	l.upload(t, path, []byte("first"))
	l.upload(t, path, []byte("second"))
	got, err := l.download(t, path, s3.DownloadOptions{})
	requireNoErr(t, err)
	if string(got) != "second" {
		t.Errorf("got %q, want the second upload", got)
	}
	l.remove(t, l.cid, path)
}

func TestLive_S3ListsAStoredFileOnlyOnceTheServerIsToldTheUploadIsDone(t *testing.T) {
	l := requireS3Lab(t)
	path := l.dir + "/uncompleted.txt"
	ctx := t.Context()
	info, err := l.files.InitUpload(ctx, l.cid, path, 3, s3.FileOptions{})
	requireNoErr(t, err)
	res, err := s3.UploadData(ctx, info, strings.NewReader("abc"), l.transfer)
	requireNoErr(t, err)
	time.Sleep(time.Second)
	if _, ok := l.listed(t, path); ok {
		t.Error("the file is listed before the server was told the upload is done")
	}
	requireNoErr(t, l.files.CompleteUpload(ctx, info, s3.CompleteUploadOptions{ETag: res.ETag}))
	if _, ok := l.listed(t, path); !ok {
		t.Error("the file is not listed after CompleteUpload")
	}
	l.remove(t, l.cid, path)
}

func TestLive_S3SignsADownloadOfAFileThatIsNotThereAndTheStorageAnswers404(t *testing.T) {
	l := requireS3Lab(t)
	path := l.dir + "/never-uploaded.txt"
	info, err := l.files.InitDownload(t.Context(), l.cid, path, s3.FileOptions{})
	requireNoErr(t, err)
	if !strings.HasPrefix(info.URL, "https://") {
		t.Errorf("URL is not https")
	}
	_, err = l.download(t, path, s3.DownloadOptions{})
	var transfer *s3.TransferError
	if !errors.As(err, &transfer) || transfer.Status != http.StatusNotFound {
		t.Errorf("err = %v, want 404", err)
	}
	l.remove(t, l.cid, path)
}

func TestLive_S3RefusesToListOrSignADownloadForAMissingChannel(t *testing.T) {
	l := requireS3Lab(t)
	const missing teamspeak.ChannelID = 999_999
	_, err := l.files.List(t.Context(), missing, s3.FileOptions{})
	requireServerCode(t, err, errcode.PermissionsClientInsufficient)
	_, err = l.files.InitDownload(t.Context(), missing, "/a.txt", s3.FileOptions{})
	requireServerCode(t, err, errcode.FileInvalidPermissions)
}

func TestLive_S3TellsOtherClientsNothing(t *testing.T) {
	l := requireS3Lab(t)
	other := connectVoice(t, os.Getenv("TEAMSPEAK_S3_ADDR"), os.Getenv("TEAMSPEAK_S3_SERVER_PASSWORD"), "ts-go-s3-other")
	var mu sync.Mutex
	var names []string
	other.OnNotification(func(n client.NotificationEvent) {
		mu.Lock()
		names = append(names, n.Name)
		mu.Unlock()
	})
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	names = nil
	mu.Unlock()

	path := l.dir + "/quiet.txt"
	l.upload(t, path, []byte("quiet"))
	l.remove(t, l.cid, path)
	time.Sleep(time.Second)

	mu.Lock()
	defer mu.Unlock()
	for _, name := range names {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "s3") || strings.Contains(lower, "file") || strings.Contains(lower, "presigned") {
			t.Errorf("the other client was sent %q", name)
		}
	}
}

func TestLive_S3KeepsItsFilesApartFromTheClassicFileArea(t *testing.T) {
	l := requireS3Lab(t)
	classicFiles := classic.New(l.c, classic.Options{})
	classicName := "/ts-go-classic-" + s3Run() + ".txt"
	err := classicFiles.Upload(t.Context(), l.cid, classicName, []byte("classic"), classic.UploadOptions{})
	requireNoErr(t, err)
	defer func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = classicFiles.Delete(ctx, l.cid, []string{classicName}, classic.FileOptions{})
	}()
	if _, ok := l.listed(t, classicName); ok {
		t.Error("a file uploaded the classic way is listed by the S3 list")
	}
}

func s3Admin(t *testing.T) *serverquery.Client {
	t.Helper()
	admin, err := serverquery.New(
		serverquery.Web(os.Getenv("TEAMSPEAK_S3_QUERY_URL"), os.Getenv("TEAMSPEAK_S3_QUERY_API_KEY")),
		serverquery.WithServer(1))
	requireNoErr(t, err)
	requireNoErr(t, admin.Connect(t.Context()))
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = admin.Disconnect(ctx)
	})

	return admin
}

//nolint:funlen // one subtest per measured refusal
func TestLive_S3Permissions(t *testing.T) {
	l := requireS3Lab(t)
	if os.Getenv("TEAMSPEAK_S3_QUERY_URL") == "" {
		teststrict.Skip(t, teststrict.CategoryEnvMissing,
			"TEAMSPEAK_S3_QUERY_URL not set — an administrator is needed to set permissions")
	}
	admin := s3Admin(t)
	create := func(name string, perms ...string) teamspeak.ChannelID {
		cid, createErr := admin.CreateChannel(t.Context(), teamspeak.ChannelCreateOptions{
			Name:        name + "-" + s3Run(),
			IsPermanent: new(true),
		})
		requireNoErr(t, createErr)
		t.Cleanup(func() {
			ctx, cancel := cleanupContext()
			defer cancel()
			_ = admin.DeleteChannel(ctx, cid, teamspeak.ChannelDeleteOptions{Force: true})
		})
		for _, perm := range perms {
			requireNoErr(t, admin.AddChannelPermission(t.Context(), cid, teamspeak.PermissionByName(perm), 200))
		}

		return cid
	}
	ctx := t.Context()
	locked := create("ts-go-s3-locked",
		"i_ft_needed_file_upload_power", "i_ft_needed_file_download_power", "i_ft_needed_file_delete_power",
		"i_ft_needed_file_rename_power", "i_ft_needed_file_browse_power")
	noDirectories := create("ts-go-s3-nodirs", "i_ft_needed_directory_create_power")
	noDelete := create("ts-go-s3-nodelete", "i_ft_needed_file_delete_power")

	t.Run("a directory the list does not have needs directory create power", func(t *testing.T) {
		upload := func(path string) error {
			return l.files.Upload(ctx, noDirectories, path, []byte("x"), s3.UploadOptions{})
		}
		requireNoErr(t, upload("/first/a.txt"))
		defer func() {
			for _, path := range []string{"/first/a.txt", "/first/b.txt", "/top.txt"} {
				_ = l.files.Delete(ctx, noDirectories, path, s3.FileOptions{})
			}
		}()
		requireNoErr(t, upload("/first/b.txt"))
		requireNoErr(t, upload("/top.txt"))
		_, err := l.files.InitUpload(ctx, noDirectories, "/second/c.txt", 1, s3.FileOptions{})
		requireServerCode(t, err, errcode.FileInvalidPermissions)
	})
	t.Run("an upload without the power is refused with 2049", func(t *testing.T) {
		_, err := l.files.InitUpload(ctx, locked, "/a.txt", 1, s3.FileOptions{})
		requireServerCode(t, err, errcode.FileInvalidPermissions)
	})
	t.Run("a download without the power is refused with 2049", func(t *testing.T) {
		_, err := l.files.InitDownload(ctx, locked, "/a.txt", s3.FileOptions{})
		requireServerCode(t, err, errcode.FileInvalidPermissions)
	})
	t.Run("a delete without the power is refused with 2568", func(t *testing.T) {
		err := l.files.Delete(ctx, locked, "/a.txt", s3.FileOptions{})
		requireServerCode(t, err, errcode.PermissionsClientInsufficient)
		err = l.files.DeleteFiles(ctx, locked, []string{"/a.txt", "/b.txt"}, s3.FileOptions{})
		requireServerCode(t, err, errcode.PermissionsClientInsufficient)
	})
	t.Run("a rename without the power is refused with 2568", func(t *testing.T) {
		err := l.files.Rename(ctx, locked, "/a.txt", "/b.txt", s3.FileOptions{})
		requireServerCode(t, err, errcode.PermissionsClientInsufficient)
		err = l.files.RenameFiles(ctx, locked, []s3.Rename{{OldPath: "/a.txt", NewPath: "/b.txt"}},
			s3.FileOptions{})
		requireServerCode(t, err, errcode.PermissionsClientInsufficient)
	})
	t.Run("a list without browse power is refused with 2568", func(t *testing.T) {
		_, err := l.files.List(ctx, locked, s3.FileOptions{})
		requireServerCode(t, err, errcode.PermissionsClientInsufficient)
		requireFailedPermID(t, err, 249)
	})
	t.Run("replacing an existing file on upload or rename needs delete power", func(t *testing.T) {
		requireNoErr(t, l.files.Upload(ctx, noDelete, "/existing.txt", []byte("v1"), s3.UploadOptions{}))
		requireNoErr(t, l.files.Upload(ctx, noDelete, "/source.txt", []byte("src"), s3.UploadOptions{}))

		_, err := l.files.InitUpload(ctx, noDelete, "/existing.txt", 2, s3.FileOptions{})
		requireServerCode(t, err, errcode.FileInvalidPermissions)

		err = l.files.Rename(ctx, noDelete, "/source.txt", "/existing.txt", s3.FileOptions{})
		requireServerCode(t, err, errcode.PermissionsClientInsufficient)
		requireFailedPermID(t, err, 245)

		// Renaming to a path that does not exist yet still succeeds without delete power.
		requireNoErr(t, l.files.Rename(ctx, noDelete, "/source.txt", "/fresh.txt", s3.FileOptions{}))
		files, err := l.files.List(ctx, noDelete, s3.FileOptions{})
		requireNoErr(t, err)
		found := false
		for _, f := range files {
			found = found || f.Path == "/fresh.txt"
		}
		if !found {
			t.Errorf("noDelete channel list does not contain /fresh.txt: %+v", files)
		}
	})
	t.Run("WebQuery does not know the commands", func(t *testing.T) {
		_, err := admin.Exec(ctx, "s3ft_list_files chid="+strconv.FormatUint(uint64(l.cid), 10)+" chpw=")
		requireServerCode(t, err, 1538)
	})
}

func TestLive_S3DeletesSeveralFilesInOneCommand(t *testing.T) {
	l := requireS3Lab(t)
	files := []string{l.dir + "/batch/a.txt", l.dir + "/batch/b.txt", l.dir + "/batch/c.txt"}
	for _, path := range files {
		l.upload(t, path, []byte(path))
	}
	requireNoErr(t, l.files.DeleteFiles(t.Context(), l.cid, files[:2], s3.FileOptions{}))
	for i, path := range files {
		if _, ok := l.listed(t, path); ok != (i == 2) {
			t.Errorf("%s listed = %v after the batch delete of the first two", path, ok)
		}
	}
	l.remove(t, l.cid, files[2])
}

// TeamSpeak 6 6.0.0-beta15 signs CopyObject properly, so renames run directly
// against RustFS (which verifies every request's SigV4 signature).
func TestLive_S3RenameMovesAFileWhichTheListShowsAtOnce(t *testing.T) {
	l := requireS3Lab(t)
	l.cleanupPrefix(t, l.dir+"/rename/")
	from := l.dir + "/rename/ünï€ a+b.txt"
	to := l.dir + "/rename/sub/ünï€ moved+b.txt"
	l.upload(t, from, []byte("content of a"))
	requireNoErr(t, l.files.Rename(t.Context(), l.cid, from, to, s3.FileOptions{}))
	if _, ok := l.listed(t, to); !ok {
		t.Error("the file is not listed at the new path")
	}
	if _, ok := l.listed(t, from); ok {
		t.Error("the file is still listed at the old path")
	}
	got, err := l.download(t, to, s3.DownloadOptions{})
	requireNoErr(t, err)
	if string(got) != "content of a" {
		t.Errorf("got %q, want content of a", got)
	}
}

func TestLive_S3RenameReplacesAFileAtTheNewPath(t *testing.T) {
	l := requireS3Lab(t)
	l.cleanupPrefix(t, l.dir+"/rename/")
	from := l.dir + "/rename/from.txt"
	to := l.dir + "/rename/to.txt"
	l.upload(t, from, []byte("from"))
	l.upload(t, to, []byte("to"))
	requireNoErr(t, l.files.Rename(t.Context(), l.cid, from, to, s3.FileOptions{}))
	got, err := l.download(t, to, s3.DownloadOptions{})
	requireNoErr(t, err)
	if string(got) != "from" {
		t.Errorf("got %q, want the renamed file's bytes", got)
	}
	if _, ok := l.listed(t, from); ok {
		t.Error("the old path is still listed after replace")
	}
}

func TestLive_S3RenameOfAMissingFileOrOntoItselfIsReported(t *testing.T) {
	l := requireS3Lab(t)
	l.cleanupPrefix(t, l.dir+"/rename/")
	err := l.files.Rename(t.Context(), l.cid, l.dir+"/rename/missing.txt", l.dir+"/rename/x.txt", s3.FileOptions{})
	if _, ok := errors.AsType[*s3.TransferError](err); !ok {
		t.Errorf("a missing file: err = %v, want *TransferError", err)
	}
	self := l.dir + "/rename/self.txt"
	l.upload(t, self, []byte("self"))
	err = l.files.Rename(t.Context(), l.cid, self, self, s3.FileOptions{})
	requireServerCode(t, err, errcode.FileInvalidPath)
	if _, ok := l.listed(t, self); !ok {
		t.Error("the file is gone after a refused self-rename")
	}
}

// One answer for the batch, the last rename's.
func TestLive_S3RenameFilesAnswersForItsLastRenameAlone(t *testing.T) {
	l := requireS3Lab(t)
	l.cleanupPrefix(t, l.dir+"/rename/")
	ctx := t.Context()
	l.upload(t, l.dir+"/rename/b1.txt", []byte("b1"))
	err := l.files.RenameFiles(ctx, l.cid, []s3.Rename{
		{OldPath: l.dir + "/rename/nothing.txt", NewPath: l.dir + "/rename/n1.txt"},
		{OldPath: l.dir + "/rename/b1.txt", NewPath: l.dir + "/rename/batch/b1.txt"},
	}, s3.FileOptions{})
	requireNoErr(t, err)
	if _, ok := l.listed(t, l.dir+"/rename/batch/b1.txt"); !ok {
		t.Error("the last rename was not done")
	}

	l.upload(t, l.dir+"/rename/b2.txt", []byte("b2"))
	err = l.files.RenameFiles(ctx, l.cid, []s3.Rename{
		{OldPath: l.dir + "/rename/b2.txt", NewPath: l.dir + "/rename/batch/b2.txt"},
		{OldPath: l.dir + "/rename/nothing.txt", NewPath: l.dir + "/rename/n2.txt"},
	}, s3.FileOptions{})
	if _, ok := errors.AsType[*s3.TransferError](err); !ok {
		t.Errorf("err = %v, want *TransferError for the failed last rename", err)
	}
	// The earlier rename was done all the same; the list catches up a moment later.
	listed := false
	for attempt := 0; attempt < 20 && !listed; attempt++ {
		time.Sleep(250 * time.Millisecond)
		_, listed = l.listed(t, l.dir+"/rename/batch/b2.txt")
	}
	if !listed {
		t.Error("the first rename was not tried")
	}
}

type s3Avatars struct {
	*s3Lab

	bystander      *client.Client
	bystanderFiles *s3.Files
	owner          *client.Client
	ownerFiles     *s3.Files
}

func requireS3Avatars(t *testing.T) *s3Avatars {
	t.Helper()
	l := requireS3Lab(t)
	if os.Getenv("TEAMSPEAK_S3_QUERY_URL") == "" {
		teststrict.Skip(t, teststrict.CategoryEnvMissing,
			"TEAMSPEAK_S3_QUERY_URL not set — an administrator is needed for a Server Admin key")
	}
	admin := s3Admin(t)
	groups, err := admin.ListServerGroups(t.Context(), teamspeak.ServerGroupListOptions{})
	requireNoErr(t, err)
	re := regexp.MustCompile(`(?i)server admin`)
	var group teamspeak.ServerGroupID
	for _, g := range groups {
		if g.Type == teamspeak.GroupRegular && re.MatchString(g.Name) {
			group = g.ID
		}
	}
	if group == 0 {
		teststrict.Skip(t, teststrict.CategoryFixtureMissing, "the server has no regular Server Admin group")
	}
	token, err := admin.AddPrivilegeKey(t.Context(), teamspeak.PrivilegeKeyOptions{
		ServerGroupID: group, Description: "s3-" + s3Run(),
	})
	requireNoErr(t, err)
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = admin.DeletePrivilegeKey(ctx, token)
	})
	addr, password := os.Getenv("TEAMSPEAK_S3_ADDR"), os.Getenv("TEAMSPEAK_S3_SERVER_PASSWORD")
	bystander := connectVoice(t, addr, password, "ts-go-s3-bystander")
	owner := connectVoice(t, addr, password, "ts-go-s3-icons", client.WithPrivilegeKey(token))

	return &s3Avatars{
		s3Lab:          l,
		bystander:      bystander,
		bystanderFiles: s3.New(bystander, s3.Options{Transfer: l.transfer}),
		owner:          owner,
		ownerFiles:     s3.New(owner, s3.Options{Transfer: l.transfer}),
	}
}

func TestLive_S3AvatarIsSeenFlaggedAndDownloadedByteForByte(t *testing.T) {
	a := requireS3Avatars(t)
	updated := listen(t, a.bystander.OnClientUpdated)
	data := []byte("not really a picture " + s3Run())
	sum := md5.Sum(data) //nolint:gosec // an avatar's flag on the wire is its MD5
	want := hex.EncodeToString(sum[:])
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = a.files.RemoveAvatar(ctx, s3.RemoveOptions{})
	})

	got, err := a.files.UploadAvatar(t.Context(), data, s3.TransferOptions{})
	requireNoErr(t, err)
	if got != want {
		t.Fatalf("UploadAvatar = %q, want %q", got, want)
	}
	await(t, updated, "the avatar flag in clientUpdated", func(e teamspeak.ClientUpdatedEvent) bool {
		return e.ClientID == a.c.ClientID() && e.Changes.Avatar != nil && *e.Changes.Avatar == want
	})
	blob, ok, err := a.bystanderFiles.DownloadAvatar(t.Context(), a.c.UID(), s3.TransferOptions{})
	requireNoErr(t, err)
	if !ok || !bytes.Equal(blob, data) {
		t.Fatalf("DownloadAvatar = %q, %v", blob, ok)
	}
	requireS3AvatarListed(t, a.ownerFiles, a.c.UID())

	cleared := listen(t, a.bystander.OnClientUpdated)
	requireNoErr(t, a.files.RemoveAvatar(t.Context(), s3.RemoveOptions{}))
	await(t, cleared, "the avatar flag emptied", func(e teamspeak.ClientUpdatedEvent) bool {
		return e.ClientID == a.c.ClientID() && e.Changes.Avatar != nil && *e.Changes.Avatar == ""
	})
	_, ok, err = a.bystanderFiles.DownloadAvatar(t.Context(), a.c.UID(), s3.TransferOptions{})
	requireNoErr(t, err)
	if ok {
		t.Error("the avatar is still there after RemoveAvatar")
	}
}

func requireS3AvatarListed(t *testing.T, ownerFiles *s3.Files, uid teamspeak.UID) {
	t.Helper()
	wantPath, err := s3.AvatarPath(uid)
	requireNoErr(t, err)
	files, err := ownerFiles.List(t.Context(), 0, s3.FileOptions{})
	requireNoErr(t, err)
	for _, f := range files {
		if f.Path == wantPath {
			return
		}
	}
	t.Errorf("channel 0 lists no %s", wantPath)
}

func TestLive_S3AnotherClientsAvatarIsRefusedToDelete(t *testing.T) {
	a := requireS3Avatars(t)
	_, err := a.files.UploadAvatar(t.Context(), []byte("mine"), s3.TransferOptions{})
	requireNoErr(t, err)
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = a.files.RemoveAvatar(ctx, s3.RemoveOptions{})
	})
	path, err := s3.AvatarPath(a.c.UID())
	requireNoErr(t, err)
	err = a.bystanderFiles.Delete(t.Context(), 0, path, s3.FileOptions{})
	requireServerCode(t, err, errcode.PermissionsClientInsufficient)
}

func TestLive_S3AnAvatarOverTheSizeLimitIsRefusedWith2049(t *testing.T) {
	a := requireS3Avatars(t)
	_, err := a.files.UploadAvatar(t.Context(), make([]byte, 200_001), s3.TransferOptions{})
	requireServerCode(t, err, errcode.FileInvalidPermissions)
}

func requireS3IconListed(t *testing.T, ownerFiles *s3.Files, id teamspeak.IconID) {
	t.Helper()
	wantPath := s3.IconPath(id)
	classicPath := "/" + teamspeak.IconFileName(id)
	listed, err := ownerFiles.List(t.Context(), 0, s3.FileOptions{})
	requireNoErr(t, err)
	found := false
	for _, entry := range listed {
		found = found || entry.Path == wantPath
		if entry.Path == classicPath {
			t.Errorf("channel 0 S3 list placed icon at classic path %s", entry.Path)
		}
	}
	if !found {
		t.Errorf("channel 0 S3 list does not contain %s: %+v", wantPath, listed)
	}
}

// Issue #230: icons in TS6 S3 live at /icons/icon_<id> in channel 0.
// On TeamSpeak 6 6.0.0-beta15, creating /icons/ in channel 0 while channel 0
// already holds another file (such as an avatar) and no /icons/ entry yet
// triggers a directory-create check on virtual channel 0 that fails with 2049;
// once /icons/ exists, icon uploads coexist with avatars in channel 0.
func TestLive_S3IconLivesUnderIconsDirectoryEvenWithAvatarPresent(t *testing.T) {
	a := requireS3Avatars(t)
	seedID, err := a.ownerFiles.UploadIcon(t.Context(), []byte("\x89PNG icon seed "+s3Run()), s3.TransferOptions{})
	requireNoErr(t, err)
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = a.ownerFiles.RemoveIcon(ctx, seedID, s3.RemoveOptions{})
	})
	_, err = a.files.UploadAvatar(t.Context(), []byte("avatar-"+s3Run()), s3.TransferOptions{})
	requireNoErr(t, err)
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = a.files.RemoveAvatar(ctx, s3.RemoveOptions{})
	})

	data := []byte("\x89PNG icon " + s3Run())
	id, err := a.ownerFiles.UploadIcon(t.Context(), data, s3.TransferOptions{})
	requireNoErr(t, err)
	if id != teamspeak.IconIDOf(data) {
		t.Errorf("id = %d, want %d", id, teamspeak.IconIDOf(data))
	}
	t.Cleanup(func() {
		ctx, cancel := cleanupContext()
		defer cancel()
		_ = a.ownerFiles.RemoveIcon(ctx, id, s3.RemoveOptions{})
	})

	requireS3IconListed(t, a.ownerFiles, id)
	blob, ok, err := a.bystanderFiles.DownloadIcon(t.Context(), id, s3.TransferOptions{})
	requireNoErr(t, err)
	if !ok || !bytes.Equal(blob, data) {
		t.Fatalf("DownloadIcon = %q, %v, want uploaded bytes", blob, ok)
	}
	requireNoErr(t, a.ownerFiles.RemoveIcon(t.Context(), id, s3.RemoveOptions{}))
	_, ok, err = a.bystanderFiles.DownloadIcon(t.Context(), id, s3.TransferOptions{})
	requireNoErr(t, err)
	if ok {
		t.Error("the icon is still there after RemoveIcon")
	}
}

func TestLive_S3IconsAreRefusedWithoutBIconManage(t *testing.T) {
	a := requireS3Avatars(t)
	data := []byte("icon " + s3Run())
	_, err := a.bystanderFiles.UploadIcon(t.Context(), data, s3.TransferOptions{})
	requireServerCode(t, err, errcode.FileInvalidPermissions)
	err = a.bystanderFiles.RemoveIcon(t.Context(), teamspeak.IconIDOf(data), s3.RemoveOptions{})
	requireServerCode(t, err, errcode.PermissionsClientInsufficient)
}

func TestLive_S3AServerWithoutItIsRefusedBeforeAnythingIsSent(t *testing.T) {
	addr := os.Getenv("TEAMSPEAK_ADDR")
	if addr == "" {
		teststrict.Skip(t, teststrict.CategoryEnvMissing, "TEAMSPEAK_ADDR not set")
	}
	c := connectVoice(t, addr, os.Getenv("TEAMSPEAK_SERVER_PASSWORD"), "ts-go-nos3-"+s3Run())
	caps := c.ServerCapabilities()
	if caps.HasExtension(teamspeak.ServerExtensionS3) {
		teststrict.Skip(t, teststrict.CategoryFixtureMissing,
			"TEAMSPEAK_ADDR is a server with S3 file transfer")
	}
	f := s3.New(c, s3.Options{})
	_, err := f.List(t.Context(), c.ChannelID(), s3.FileOptions{})
	var unsupported *s3.UnsupportedError
	if !errors.As(err, &unsupported) || unsupported.Family != caps.Family {
		t.Fatalf("err = %v, want *UnsupportedError for %s", err, caps.Family)
	}
}
