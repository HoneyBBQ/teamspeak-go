package s3

import (
	"crypto/md5" //nolint:gosec // the avatar's flag on the wire is its MD5
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
)

func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func avatarHarness(t *testing.T, s *s3Storage) (*Files, *fakeS3Client) {
	t.Helper()

	return newS3Harness([]string{"s3"}, func(req teamspeak.Request, _ string) ([]map[string]string, error) {
		if req.Command() == CommandGetPresignedURL {
			return []map[string]string{{"url": s.URL + "/bucket/k?sig=secret", "key": "/k"}}, nil
		}

		return []map[string]string{{"success": "1"}}, nil
	})
}

func TestPaths(t *testing.T) {
	got, err := AvatarPath("KqXRNkJgnzjGFbp0GTCPJN1ODJY=")
	if err != nil || got != "/avatar_ckkfnbdgecgajpdimgbflkhebjdaipcenneoamjg" {
		t.Errorf("AvatarPath = %q, %v", got, err)
	}
	_, err = AvatarPath("not base64!")
	if !errors.Is(err, teamspeak.ErrInvalidUID) {
		t.Errorf("AvatarPath invalid err = %v, want ErrInvalidUID", err)
	}
	// Issue #230: TeamSpeak 6 S3 stores icons under /icons/icon_<id> in channel 0.
	if got := IconPath(3009859579); got != "/icons/icon_3009859579" {
		t.Errorf("IconPath = %q, want /icons/icon_3009859579", got)
	}
}

func TestAvatarClientRequirement(t *testing.T) {
	b := &bareS3Client{caps: teamspeak.ServerCapabilities{Family: teamspeak.ServerFamilyTS6, Extensions: []string{"s3"}}}
	f := New(b, Options{})
	_, err := f.UploadAvatar(t.Context(), []byte("img"), TransferOptions{})
	if !errors.Is(err, teamspeak.ErrInvalidCommand) {
		t.Errorf("UploadAvatar err = %v, want ErrInvalidCommand", err)
	}
	err = f.RemoveAvatar(t.Context(), RemoveOptions{})
	if !errors.Is(err, teamspeak.ErrInvalidCommand) {
		t.Errorf("RemoveAvatar err = %v, want ErrInvalidCommand", err)
	}
	if len(b.sent) != 0 {
		t.Errorf("sent %v despite non-AvatarClient", b.sent)
	}
}

func TestUploadAvatar_UploadsUnderTheOwnNameThenSetsTheFlag(t *testing.T) {
	s := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	f, c := avatarHarness(t, s)
	data := []byte("pixels")
	sum := md5.Sum(data) //nolint:gosec // see import
	want := hex.EncodeToString(sum[:])

	got, err := f.UploadAvatar(t.Context(), data, s.transfer())
	requireNoError(t, err)
	if got != want {
		t.Errorf("md5 = %q, want %q", got, want)
	}
	name, err := teamspeak.AvatarFileName(c.UID())
	requireNoError(t, err)
	if len(c.lines) != 3 ||
		!strings.HasPrefix(c.lines[0], "s3ft_getpresignedurl chid=0 chpw=|key=\\/"+name+" verb=PUT length=6") ||
		c.lines[1] != "s3ft_upload_done_notification chid=0 chpw=" ||
		c.lines[2] != "clientupdate client_flag_avatar="+want {
		t.Errorf("sent %q", c.lines)
	}
	if string(s.bodies[0]) != "pixels" {
		t.Errorf("stored %q", s.bodies[0])
	}
}

func TestUploadAvatar_Refusals(t *testing.T) {
	s := newS3Storage(t, func(http.ResponseWriter, *http.Request) {})
	refusal := &teamspeak.ServerError{Code: errcode.FileInvalidPermissions}
	f, c := newS3Harness([]string{"s3"}, func(teamspeak.Request, string) ([]map[string]string, error) {
		return nil, refusal
	})
	_, err := f.UploadAvatar(t.Context(), []byte("x"), s.transfer())
	if !errors.Is(err, refusal) || len(c.lines) != 1 || len(s.requests) != 0 {
		t.Errorf("err = %v, sent %q, storage saw %d", err, c.lines, len(s.requests))
	}

	s2 := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	flagRefusal := &teamspeak.ServerError{Code: errcode.PermissionsClientInsufficient}
	f2, c2 := newS3Harness([]string{"s3"}, func(req teamspeak.Request, _ string) ([]map[string]string, error) {
		switch req.Command() {
		case CommandGetPresignedURL:
			return []map[string]string{{"url": s2.URL + "/bucket/k?sig=secret", "key": "/k"}}, nil
		case "clientupdate":
			return nil, flagRefusal
		default:
			return []map[string]string{{"success": "1"}}, nil
		}
	})
	_, err = f2.UploadAvatar(t.Context(), []byte("pixels"), s2.transfer())
	if !errors.Is(err, flagRefusal) || len(c2.lines) != 3 || len(s2.bodies) != 1 {
		t.Errorf("err = %v, sent %q, stored %d", err, c2.lines, len(s2.bodies))
	}
}

func TestDownloadAvatar(t *testing.T) {
	status := http.StatusOK
	s := newS3Storage(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte("pixels"))
		}
	})
	f, c := avatarHarness(t, s)
	uid := c.UID()
	name, err := teamspeak.AvatarFileName(uid)
	requireNoError(t, err)

	got, ok, err := f.DownloadAvatar(t.Context(), uid, s.transfer())
	if err != nil || !ok || string(got) != "pixels" {
		t.Fatalf("got %q, %v, %v", got, ok, err)
	}
	if want := "s3ft_getpresignedurl chid=0 chpw=|key=\\/" + name + " verb=GET length=0"; c.lines[0] != want {
		t.Errorf("sent %q, want %q", c.lines[0], want)
	}

	status = http.StatusNotFound
	got, ok, err = f.DownloadAvatar(t.Context(), uid, s.transfer())
	if err != nil || ok || got != nil {
		t.Errorf("missing: got %q, %v, %v", got, ok, err)
	}

	status = http.StatusForbidden
	_, _, err = f.DownloadAvatar(t.Context(), uid, s.transfer())
	var failed *TransferError
	if !errors.As(err, &failed) || failed.Status != http.StatusForbidden {
		t.Errorf("forbidden: err = %v", err)
	}

	_, _, err = f.DownloadAvatar(t.Context(), teamspeak.UID("not base64!"), s.transfer())
	if !errors.Is(err, teamspeak.ErrInvalidUID) {
		t.Errorf("invalid uid: err = %v", err)
	}
}

func TestRemoveAvatar(t *testing.T) {
	f, c := newS3Harness([]string{"s3"}, successAnswer("1"))
	requireNoError(t, f.RemoveAvatar(t.Context(), RemoveOptions{}))
	name, err := teamspeak.AvatarFileName(c.UID())
	requireNoError(t, err)
	if len(c.lines) != 2 ||
		c.lines[0] != "s3ft_deletefile chid=0 chpw= key=\\/"+name ||
		c.lines[1] != "clientupdate client_flag_avatar=" {
		t.Errorf("sent %q", c.lines)
	}

	fFail, cFail := newS3Harness([]string{"s3"}, successAnswer("0"))
	err = fFail.RemoveAvatar(t.Context(), RemoveOptions{})
	var failed *TransferError
	if !errors.As(err, &failed) || len(cFail.lines) != 1 {
		t.Errorf("failed delete: err = %v, sent %q", err, cFail.lines)
	}
}

func TestS3IconsUseIconsDirectory(t *testing.T) {
	status := http.StatusOK
	s := newS3Storage(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if r.Method == http.MethodGet && status == http.StatusOK {
			_, _ = w.Write([]byte("icon"))
		}
	})
	f, c := avatarHarness(t, s)
	data := []byte("icon")
	id := teamspeak.IconIDOf(data)
	// Issue #230: S3 icons live under /icons/icon_<id> in channel 0.
	wireKey := `\/icons\/icon_` + strconv.FormatUint(uint64(id), 10)

	got, err := f.UploadIcon(t.Context(), data, s.transfer())
	if err != nil || got != id {
		t.Fatalf("UploadIcon = %d, %v, want %d", got, err, id)
	}
	if len(c.lines) != 2 ||
		!strings.HasPrefix(c.lines[0], "s3ft_getpresignedurl chid=0 chpw=|key="+wireKey+" verb=PUT length=4") ||
		c.lines[1] != "s3ft_upload_done_notification chid=0 chpw=" {
		t.Errorf("UploadIcon sent %q", c.lines)
	}

	blob, ok, err := f.DownloadIcon(t.Context(), id, s.transfer())
	if err != nil || !ok || string(blob) != "icon" {
		t.Errorf("DownloadIcon = %q, %v, %v", blob, ok, err)
	}
	if want := "s3ft_getpresignedurl chid=0 chpw=|key=" + wireKey + " verb=GET length=0"; c.lines[2] != want {
		t.Errorf("DownloadIcon sent %q, want %q", c.lines[2], want)
	}

	status = http.StatusNotFound
	blob, ok, err = f.DownloadIcon(t.Context(), id, s.transfer())
	if err != nil || ok || blob != nil {
		t.Errorf("missing icon = %q, %v, %v", blob, ok, err)
	}

	n := len(c.lines)
	requireNoError(t, f.RemoveIcon(t.Context(), id, RemoveOptions{}))
	if c.lines[n] != "s3ft_deletefile chid=0 chpw= key="+wireKey {
		t.Errorf("RemoveIcon sent %q, want key=%s", c.lines[n], wireKey)
	}
}
