package classic

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // avatar wire hash is MD5
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/internal/ftdial"
)

const negotiationKey = "itRNdsIOvcBiBg/Xj4Ge51ZSrsShHuid"

type reply struct {
	err  error
	rows []map[string]string
}

type script struct {
	host    string
	uid     teamspeak.UID
	replies []reply
	sent    []string
}

func (s *script) Send(_ context.Context, req teamspeak.Request) ([]map[string]string, error) {
	s.sent = append(s.sent, req.Encode(nil))
	if len(s.replies) == 0 {
		return nil, nil
	}
	next := s.replies[0]
	s.replies = s.replies[1:]

	return next.rows, next.err
}

func (s *script) RemoteHost() string { return s.host }

func (s *script) UID() teamspeak.UID { return s.uid }

// bareClient implements Client without HostClient or AvatarClient.
type bareClient struct {
	sent []string
}

func (c *bareClient) Send(_ context.Context, req teamspeak.Request) ([]map[string]string, error) {
	c.sent = append(c.sent, req.Command())

	return nil, nil
}

// fileScript answers each command from the table, and counts the commands.
type fileScript struct {
	rows map[string][]map[string]string
	errs map[string]error
	host string
	uid  teamspeak.UID
	sent []string
}

func (s *fileScript) Send(_ context.Context, req teamspeak.Request) ([]map[string]string, error) {
	s.sent = append(s.sent, req.Command())

	return s.rows[req.Command()], s.errs[req.Command()]
}

func (s *fileScript) RemoteHost() string { return s.host }

func (s *fileScript) UID() teamspeak.UID { return s.uid }

func negotiatedRows(command string) map[string][]map[string]string {
	return map[string][]map[string]string{command: {{
		"clientftfid": "1", "serverftfid": "7", "ftkey": "key", "port": "30033", "seekpos": "0", "size": "5",
	}}}
}

func heldRows(size string) []map[string]string {
	return []map[string]string{{"name": "a", "size": size, "datetime": "0", "type": "1"}}
}

// echoDialer opens a pipe whose far end reads the key and what follows, then
// closes, as the server does with a whole file.
type echoDialer struct{ want int }

func (d echoDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	server, client := net.Pipe()
	go func() {
		_, _ = io.ReadFull(server, make([]byte, len("key")+d.want))
		_ = server.Close()
	}()

	return client, nil
}

var errRefused = errors.New("connection refused")

// refusingDialer is a TCP connect that is refused.
type refusingDialer struct{ calls int }

func (d *refusingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.calls++

	return nil, errRefused
}

// openThenDropDialer opens the connection, takes the key and drops it.
type openThenDropDialer struct{}

func (openThenDropDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	server, client := net.Pipe()
	go func() {
		_, _ = io.ReadFull(server, make([]byte, len("key")))
		_ = server.Close()
	}()

	return client, nil
}

func TestNewPanicsOnNilClient(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("New(nil) did not panic")
		}
	}()
	_ = New(nil, Options{})
}

func TestPaths(t *testing.T) {
	got, err := AvatarPath("KqXRNkJgnzjGFbp0GTCPJN1ODJY=")
	if err != nil || got != "/avatar_ckkfnbdgecgajpdimgbflkhebjdaipcenneoamjg" {
		t.Errorf("AvatarPath = %q, %v", got, err)
	}
	_, err = AvatarPath("bad!")
	if !errors.Is(err, teamspeak.ErrInvalidUID) {
		t.Errorf("AvatarPath(bad) err = %v, want ErrInvalidUID", err)
	}
	if got := IconPath(3009859579); got != "/icon_3009859579" {
		t.Errorf("IconPath = %q, want /icon_3009859579", got)
	}
}

func TestCommandEncoding(t *testing.T) {
	t.Run("Delete sends a row group", func(t *testing.T) {
		s := &script{}
		err := New(s, Options{}).Delete(t.Context(), 3, []string{"/a b", "c"}, FileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if want := `ftdeletefile cid=3 cpw= name=\/a\sb|name=\/c`; s.sent[0] != want {
			t.Errorf("sent %q, want %q", s.sent[0], want)
		}
	})

	t.Run("InitUpload does not overwrite by default", func(t *testing.T) {
		s := &script{replies: []reply{{rows: []map[string]string{{
			"clientftfid": "1", "serverftfid": "2", "ftkey": negotiationKey, "port": "30033",
		}}}}}
		_, err := New(s, Options{}).InitUpload(t.Context(), 1, "/a.txt", 3, InitUploadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(s.sent[0], " overwrite=0") {
			t.Errorf("sent %q, want overwrite=0", s.sent[0])
		}
	})

	t.Run("Rename always sends cpw and sends tcpw only when moving channels", func(t *testing.T) {
		s := &script{}
		f := New(s, Options{})
		err := f.Rename(t.Context(), 1, "/a", "/b", RenameOptions{})
		if err != nil {
			t.Fatal(err)
		}
		err = f.Rename(t.Context(), 1, "/a", "/b", RenameOptions{TargetChannelID: 2})
		if err != nil {
			t.Fatal(err)
		}
		if want := `ftrenamefile cid=1 oldname=\/a newname=\/b cpw=`; s.sent[0] != want {
			t.Errorf("in-place sent %q, want %q", s.sent[0], want)
		}
		if want := `ftrenamefile cid=1 oldname=\/a newname=\/b cpw= tcid=2 tcpw=`; s.sent[1] != want {
			t.Errorf("cross-channel sent %q, want %q", s.sent[1], want)
		}
	})

	t.Run("List treats 1281 as empty", func(t *testing.T) {
		s := &script{replies: []reply{{err: &teamspeak.ServerError{Code: errcode.DatabaseEmptyResult}}}}
		entries, err := New(s, Options{}).List(t.Context(), 1, "/", FileOptions{})
		if err != nil || len(entries) != 0 {
			t.Errorf("got %v, %v, want empty nil error", entries, err)
		}
	})
}

func TestInitTransfer_ReadsSizeAndSeekPosition(t *testing.T) {
	up := &script{replies: []reply{{rows: []map[string]string{{
		"clientftfid": "5", "ftkey": negotiationKey, "port": "20033", "proto": "0",
		"seekpos": "40", "serverftfid": "1", "ip": "10.0.0.7",
	}}}}}
	upInfo, err := New(up, Options{}).InitUpload(t.Context(), 2, "/ctw.bin", 100, InitUploadOptions{Resume: true})
	if err != nil || upInfo.Port != 20033 || upInfo.Size != 100 || upInfo.SeekPosition != 40 {
		t.Errorf("upload = %+v, %v, want port 20033, size 100 and seek 40", upInfo, err)
	}
	if !strings.Contains(up.sent[0], "resume=1") {
		t.Errorf("sent %q, want resume=1", up.sent[0])
	}

	down := &script{replies: []reply{{rows: []map[string]string{{
		"clientftfid": "6", "ftkey": negotiationKey, "port": "20033", "proto": "0",
		"serverftfid": "2", "size": "100",
	}}}}}
	downInfo, err := New(down, Options{}).InitDownload(t.Context(), 2, "/ctw.bin", InitDownloadOptions{SeekPosition: 40})
	if err != nil || downInfo.Size != 100 || downInfo.SeekPosition != 40 {
		t.Errorf("download = %+v, %v, want the whole size and the seek asked for", downInfo, err)
	}
	if !strings.Contains(down.sent[0], "seekpos=40") {
		t.Errorf("sent %q, want seekpos=40", down.sent[0])
	}
}

func TestInitTransfer_ARefusalInTheRowIsTheServersError(t *testing.T) {
	row := func(status, msg string) []reply {
		return []reply{{rows: []map[string]string{{"clientftfid": "3", "status": status, "msg": msg}}}}
	}
	for _, tc := range []struct {
		run  func(f *Files) error
		msg  string
		want errcode.Code
	}{
		{func(f *Files) error {
			_, err := f.InitDownload(t.Context(), 1, "/nope", InitDownloadOptions{})

			return err
		}, "file not found", errcode.FileNotFound},
		{func(f *Files) error {
			_, err := f.InitUpload(t.Context(), 1, "/there", 3, InitUploadOptions{})

			return err
		}, "file already exists", errcode.FileAlreadyExists},
	} {
		status := map[errcode.Code]string{errcode.FileNotFound: "2051", errcode.FileAlreadyExists: "2050"}[tc.want]
		err := tc.run(New(&script{replies: row(status, tc.msg)}, Options{}))
		var serverErr *teamspeak.ServerError
		if !errors.Is(err, tc.want) || !errors.As(err, &serverErr) || serverErr.Message != tc.msg {
			t.Errorf("err = %v, want a *ServerError of %v saying %q", err, tc.want, tc.msg)
		}
		if errors.Is(err, teamspeak.ErrNoData) {
			t.Errorf("err = %v, must not read as no data", err)
		}
	}
	_, err := New(&script{replies: []reply{{rows: []map[string]string{{"clientftfid": "3"}}}}}, Options{}).
		InitDownload(t.Context(), 1, "/x", InitDownloadOptions{})
	if !errors.Is(err, teamspeak.ErrNoData) {
		t.Errorf("err = %v, want ErrNoData", err)
	}
}

func TestInitTransfer_RefusesAPortThatIsNoPort(t *testing.T) {
	for _, port := range []string{"0", "", "65536", "70000", "x"} {
		row := map[string]string{"clientftfid": "1", "serverftfid": "2", "ftkey": negotiationKey, "port": port, "size": "3"}
		_, err := New(&script{replies: []reply{{rows: []map[string]string{row}}}}, Options{}).
			InitUpload(t.Context(), 1, "/a", 3, InitUploadOptions{})
		if !errors.Is(err, ErrTransfer) {
			t.Errorf("upload with port %q: err = %v, want ErrTransfer", port, err)
		}
		_, err = New(&script{replies: []reply{{rows: []map[string]string{row}}}}, Options{}).
			InitDownload(t.Context(), 1, "/a", InitDownloadOptions{})
		if !errors.Is(err, ErrTransfer) {
			t.Errorf("download with port %q: err = %v, want ErrTransfer", port, err)
		}
	}
	row := map[string]string{"clientftfid": "1", "serverftfid": "2", "ftkey": negotiationKey, "port": "65535"}
	info, err := New(&script{replies: []reply{{rows: []map[string]string{row}}}}, Options{}).
		InitUpload(t.Context(), 1, "/a", 3, InitUploadOptions{})
	if err != nil || info.Port != 65535 {
		t.Errorf("port 65535: %+v, %v", info, err)
	}
}

func TestRemoveIconCommandEncoding(t *testing.T) {
	s := &script{}
	err := New(s, Options{}).RemoveIcon(t.Context(), 5)
	if err != nil {
		t.Fatal(err)
	}
	if want := `ftdeletefile cid=0 cpw= name=\/icon_5`; s.sent[0] != want {
		t.Errorf("sent %q, want %q", s.sent[0], want)
	}
}

func TestMissingHostFailsBeforeNegotiation(t *testing.T) {
	c := &bareClient{}
	f := New(c, Options{})

	err := f.Upload(t.Context(), 1, "/a", []byte("hi"), UploadOptions{})
	if !errors.Is(err, ErrTransfer) {
		t.Errorf("Upload err = %v, want ErrTransfer", err)
	}
	_, err = f.Download(t.Context(), 1, "/a", DownloadOptions{})
	if !errors.Is(err, ErrTransfer) {
		t.Errorf("Download err = %v, want ErrTransfer", err)
	}
	if len(c.sent) != 0 {
		t.Errorf("sent commands %v despite missing host", c.sent)
	}

	// Connected HostClient returning "" (e.g. disconnected or WebQuery) also fails fast.
	s := &script{host: ""}
	_, err = New(s, Options{}).Download(t.Context(), 1, "/a", DownloadOptions{})
	if !errors.Is(err, ErrTransfer) {
		t.Errorf("empty RemoteHost err = %v, want ErrTransfer", err)
	}
	if len(s.sent) != 0 {
		t.Errorf("sent commands %v when RemoteHost was empty", s.sent)
	}
}

func TestAvatarClientRequirementsAndRemove(t *testing.T) {
	c := &bareClient{}
	f := New(c, Options{Transfer: TransferOptions{Host: "ts.example"}})
	_, err := f.UploadAvatar(t.Context(), []byte("img"), TransferOptions{})
	if !errors.Is(err, teamspeak.ErrInvalidCommand) {
		t.Errorf("UploadAvatar on non-AvatarClient: err = %v, want ErrInvalidCommand", err)
	}
	if len(c.sent) != 0 {
		t.Errorf("sent %v on non-AvatarClient UploadAvatar", c.sent)
	}

	// RemoveAvatar uses the server's /avatar_ sentinel and treats 2054 as false, nil.
	remScript := &script{replies: []reply{
		{},
		{err: &teamspeak.ServerError{Code: errcode.FileInvalidPath}},
	}}
	remFiles := New(remScript, Options{})
	removed, err := remFiles.RemoveAvatar(t.Context())
	if err != nil || !removed {
		t.Errorf("RemoveAvatar = %v, %v, want true, nil", removed, err)
	}
	if want := `ftdeletefile cid=0 cpw= name=\/avatar_`; remScript.sent[0] != want {
		t.Errorf("RemoveAvatar sent %q, want %q", remScript.sent[0], want)
	}
	removed, err = remFiles.RemoveAvatar(t.Context())
	if err != nil || removed {
		t.Errorf("RemoveAvatar on 2054 = %v, %v, want false, nil", removed, err)
	}
}

func TestAvatarUploadAndDownloadMissing(t *testing.T) {
	data := []byte("hello")
	sum := md5.Sum(data) //nolint:gosec // avatar wire hash is MD5
	wantHash := hex.EncodeToString(sum[:])
	s := &fileScript{
		host: "ts.example",
		uid:  "KqXRNkJgnzjGFbp0GTCPJN1ODJY=",
		rows: negotiatedRows("ftinitupload"),
	}
	s.rows["ftgetfileinfo"] = heldRows("5")
	gotHash, err := New(s, Options{Transfer: TransferOptions{Dialer: echoDialer{want: 5}}}).
		UploadAvatar(t.Context(), data, TransferOptions{})
	if err != nil || gotHash != wantHash {
		t.Fatalf("UploadAvatar = %q, %v, want %q", gotHash, err, wantHash)
	}
	if !slices.Equal(s.sent, []string{"ftinitupload", "ftgetfileinfo", "clientupdate"}) {
		t.Errorf("commands = %v", s.sent)
	}

	// DownloadAvatar / DownloadIcon return false, nil on FileNotFound.
	s = &fileScript{
		host: "ts.example",
		errs: map[string]error{"ftinitdownload": &teamspeak.ServerError{Code: errcode.FileNotFound}},
	}
	_, ok, err := New(s, Options{}).DownloadAvatar(t.Context(), "KqXRNkJgnzjGFbp0GTCPJN1ODJY=", TransferOptions{})
	if err != nil || ok {
		t.Errorf("DownloadAvatar missing = %v, %v, want false, nil", ok, err)
	}
	_, ok, err = New(s, Options{}).DownloadIcon(t.Context(), 123, TransferOptions{})
	if err != nil || ok {
		t.Errorf("DownloadIcon missing = %v, %v, want false, nil", ok, err)
	}
}

func TestUpload_FailsWhenTheServerHoldsAnotherSize(t *testing.T) {
	for _, tc := range []struct {
		err  error
		name string
		want string
		rows []map[string]string
	}{
		{name: "fewer bytes", rows: heldRows("2"), want: "holds 2 of the 5 bytes"},
		{name: "no file on TeamSpeak 6", err: &teamspeak.ServerError{Code: errcode.FileNotFound}, want: "has no file"},
		{name: "no file on TeamSpeak 3", err: &teamspeak.ServerError{Code: errcode.FileIOError}, want: "has no file"},
	} {
		s := &fileScript{host: "h", rows: negotiatedRows("ftinitupload"), errs: map[string]error{"ftgetfileinfo": tc.err}}
		s.rows["ftgetfileinfo"] = tc.rows
		err := New(s, Options{}).Upload(t.Context(), 1, "/a", []byte("hello"),
			UploadOptions{Transfer: TransferOptions{Dialer: echoDialer{want: 5}}})
		if !errors.Is(err, ErrTransfer) || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want ErrTransfer with %q", tc.name, err, tc.want)
		}
		if !slices.Equal(s.sent, []string{"ftinitupload", "ftgetfileinfo"}) {
			t.Errorf("%s: commands = %v", tc.name, s.sent)
		}
	}
}

func TestUpload_CountsOnTheCloseWhenTheClientMayNotLook(t *testing.T) {
	s := &fileScript{host: "h", rows: negotiatedRows("ftinitupload"), errs: map[string]error{
		"ftgetfileinfo": &teamspeak.ServerError{Code: errcode.PermissionsClientInsufficient},
	}}
	err := New(s, Options{}).Upload(t.Context(), 1, "/a", []byte("hello"),
		UploadOptions{Transfer: TransferOptions{Dialer: echoDialer{want: 5}}})
	if err != nil {
		t.Errorf("err = %v, want success on 2568", err)
	}

	flooding := errcode.ClientIsFlooding
	s = &fileScript{host: "h", rows: negotiatedRows("ftinitupload"), errs: map[string]error{
		"ftgetfileinfo": &teamspeak.ServerError{Code: flooding},
	}}
	err = New(s, Options{}).Upload(t.Context(), 1, "/a", []byte("hello"),
		UploadOptions{Transfer: TransferOptions{Dialer: echoDialer{want: 5}}})
	if !errors.Is(err, flooding) {
		t.Errorf("err = %v, want the command's own failure", err)
	}
}

func TestFileCalls_StopTheTransferWhenTheDialIsRefused(t *testing.T) {
	for name, run := range map[string]func(f *Files, d Dialer) error{
		"upload": func(f *Files, d Dialer) error {
			return f.Upload(t.Context(), 1, "/a", []byte("hello"),
				UploadOptions{Transfer: TransferOptions{Dialer: d}})
		},
		"download": func(f *Files, d Dialer) error {
			_, err := f.Download(t.Context(), 1, "/a", DownloadOptions{Transfer: TransferOptions{Dialer: d}})

			return err
		},
	} {
		command := "ftinitupload"
		if name == "download" {
			command = "ftinitdownload"
		}
		s := &fileScript{
			host: "h",
			rows: negotiatedRows(command),
			errs: map[string]error{"ftstop": teamspeak.ErrNotConnected},
		}
		dialer := &refusingDialer{}
		err := run(New(s, Options{}), dialer)
		if !errors.Is(err, ErrTransfer) || errors.Is(err, teamspeak.ErrNotConnected) || !errors.Is(err, errRefused) {
			t.Errorf("%s: err = %v, want the refused dial", name, err)
		}
		if !slices.Equal(s.sent, []string{command, "ftstop"}) {
			t.Errorf("%s: commands = %v, want the negotiation and ftstop", name, s.sent)
		}
	}
}

func TestFileCalls_DoNotStopAfterTheConnectionOpened(t *testing.T) {
	s := &fileScript{host: "h", rows: negotiatedRows("ftinitdownload")}
	_, err := New(s, Options{}).Download(t.Context(), 1, "/a",
		DownloadOptions{Transfer: TransferOptions{Dialer: openThenDropDialer{}}})
	if !errors.Is(err, ErrTransfer) {
		t.Fatalf("err = %v, want a failed download", err)
	}
	if !slices.Equal(s.sent, []string{"ftinitdownload"}) {
		t.Errorf("commands = %v, want no ftstop once the connection opened", s.sent)
	}
}

func TestFileCalls_DoNotStopWhenTheCallersContextEndedTheDial(t *testing.T) {
	s := &fileScript{host: "h", rows: negotiatedRows("ftinitdownload")}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := New(s, Options{}).Download(ctx, 1, "/a",
		DownloadOptions{Transfer: TransferOptions{Dialer: &refusingDialer{}}})
	if err == nil {
		t.Fatal("want an error")
	}
	if !slices.Equal(s.sent, []string{"ftinitdownload"}) {
		t.Errorf("commands = %v, want no ftstop", s.sent)
	}
}

func TestFileCalls_DoNotStopATransferTheServerProbablyDropped(t *testing.T) {
	old := ftdial.StopWithin
	ftdial.StopWithin = 0
	t.Cleanup(func() { ftdial.StopWithin = old })

	s := &fileScript{host: "h", rows: negotiatedRows("ftinitdownload")}
	_, err := New(s, Options{}).Download(t.Context(), 1, "/a",
		DownloadOptions{Transfer: TransferOptions{Dialer: &refusingDialer{}}})
	if !errors.Is(err, ErrTransfer) || !slices.Equal(s.sent, []string{"ftinitdownload"}) {
		t.Errorf("err = %v, commands = %v, want no ftstop past the window", err, s.sent)
	}
}

func fileRow(name, kind string) map[string]string {
	return map[string]string{"name": name, "type": kind, "size": "3", "datetime": "1792347698"}
}

func TestListFilesRecursive_WalksDirectoriesInOrder(t *testing.T) {
	s := &script{replies: []reply{
		{rows: []map[string]string{fileRow("docs", "0"), fileRow("a.txt", "1"), fileRow("empty", "0")}},
		{rows: []map[string]string{fileRow("inner", "0"), fileRow("b.txt", "1")}},
		{rows: []map[string]string{fileRow("c.txt", "1")}},
		{err: &teamspeak.ServerError{Code: errcode.DatabaseEmptyResult}},
		{err: &teamspeak.ServerError{Code: errcode.DatabaseEmptyResult}},
	}}
	got, err := New(s, Options{}).ListRecursive(t.Context(), 7, "", RecursiveOptions{Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}

	paths := make([]string, 0, len(got))
	for _, e := range got {
		paths = append(paths, e.Path)
	}
	want := []string{"/docs", "/docs/inner", "/docs/inner/c.txt", "/docs/b.txt", "/a.txt", "/empty"}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("paths = %v, want %v", paths, want)
	}
	if got[1].Name != "inner" || !got[1].IsDirectory || got[2].Size != 3 {
		t.Errorf("entries = %+v, want the listing's own fields kept", got)
	}
	wantSent := []string{
		`ftgetfilelist cid=7 path=\/ cpw=pw`,
		`ftgetfilelist cid=7 path=\/docs cpw=pw`,
		`ftgetfilelist cid=7 path=\/docs\/inner cpw=pw`,
		`ftgetfilelist cid=7 path=\/empty cpw=pw`,
	}
	if !reflect.DeepEqual(s.sent[:4], wantSent) {
		t.Errorf("sent %q, want %q first", s.sent, wantSent)
	}
}

func TestListFilesRecursive_MaxDepth(t *testing.T) {
	for _, tc := range []struct {
		paths []string
		depth int
		sent  int
	}{
		{[]string{"/docs", "/a.txt"}, 1, 1},
		{[]string{"/docs", "/docs/inner", "/docs/inner/deep.txt", "/a.txt"}, 0, 3},
		{[]string{"/docs", "/docs/inner", "/a.txt"}, 2, 2},
	} {
		s := &script{replies: []reply{
			{rows: []map[string]string{fileRow("docs", "0"), fileRow("a.txt", "1")}},
			{rows: []map[string]string{fileRow("inner", "0")}},
			{rows: []map[string]string{fileRow("deep.txt", "1")}},
		}}
		got, err := New(s, Options{}).ListRecursive(t.Context(), 7, "/", RecursiveOptions{MaxDepth: tc.depth})
		if err != nil {
			t.Fatal(err)
		}
		paths := make([]string, 0, len(got))
		for _, e := range got {
			paths = append(paths, e.Path)
		}
		if !reflect.DeepEqual(paths, tc.paths) || len(s.sent) != tc.sent {
			t.Errorf("depth %d: paths %v after %d listings, want %v after %d", tc.depth, paths, len(s.sent), tc.paths, tc.sent)
		}
	}
}

func TestListFilesRecursive_ErrorsAndEdges(t *testing.T) {
	_, err := New(&script{}, Options{}).ListRecursive(t.Context(), 1, "/", RecursiveOptions{MaxDepth: -1})
	if !errors.Is(err, teamspeak.ErrInvalidCommand) {
		t.Errorf("MaxDepth -1 err = %v, want ErrInvalidCommand", err)
	}

	s := &script{replies: []reply{{err: &teamspeak.ServerError{Code: errcode.FileNotFound}}}}
	_, err = New(s, Options{}).ListRecursive(t.Context(), 1, "/nope", RecursiveOptions{})
	if !errors.Is(err, errcode.FileNotFound) {
		t.Errorf("err = %v, want FileNotFound", err)
	}

	s = &script{replies: []reply{
		{rows: []map[string]string{fileRow("docs", "0")}},
		{err: &teamspeak.ServerError{Code: errcode.FileNotFound}},
	}}
	got, err := New(s, Options{}).ListRecursive(t.Context(), 1, "/", RecursiveOptions{})
	if !errors.Is(err, errcode.FileNotFound) || len(got) != 1 {
		t.Errorf("got %v, %v, want the error and what was listed before it", got, err)
	}

	got, err = New(&script{replies: []reply{{err: &teamspeak.ServerError{Code: errcode.DatabaseEmptyResult}}}}, Options{}).
		ListRecursive(t.Context(), 1, "/", RecursiveOptions{})
	if err != nil || len(got) != 0 {
		t.Errorf("empty top: %v, %v", got, err)
	}
}

func TestNewTransferRunClampsTotal(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		in   uint64
		want int64
	}{
		{"zero", 0, 0},
		{"small", 1234, 1234},
		{"max int64", math.MaxInt64, math.MaxInt64},
		{"above max int64", math.MaxInt64 + 1, math.MaxInt64},
		{"max uint64", math.MaxUint64, math.MaxInt64},
	} {
		if got := newTransferRun(TransferOptions{}, tc.in).total; got != tc.want {
			t.Errorf("%s: total = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestTransferSecretsRedactedAndSurviveJSON(t *testing.T) {
	values := []any{
		UploadInfo{FileTransferKey: "s3cret", Port: 30033},
		DownloadInfo{FileTransferKey: "s3cret", Port: 30033},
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
