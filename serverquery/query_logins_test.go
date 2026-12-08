package serverquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
)

func TestRemoteHost_ByDialerAndConnectionState(t *testing.T) {
	sshOpts := SSHOptions{HostKeyCheck: InsecureIgnoreHostKey()}
	for name, tc := range map[string]struct {
		dialer Dialer
		want   string
	}{
		"tcp ipv4":    {TCP("127.0.0.1:10011"), "127.0.0.1"},
		"tcp ipv6":    {TCP("[2001:db8::1]:10011"), "2001:db8::1"},
		"tcp host":    {TCP("ts.example.com"), "ts.example.com"},
		"ssh host":    {SSHWith("ts.example.com:10022", "serveradmin", "pw", sshOpts), "ts.example.com"},
		"ssh ipv6":    {SSHWith("[::1]:10022", "serveradmin", "pw", sshOpts), "::1"},
		"web":         {Web("http://127.0.0.1:10080", "key"), ""},
		"custom":      {Custom(func(context.Context) (Transport, error) { return newFakeTransport(), nil }), ""},
		"fake dialer": {newFakeDialer(false), ""},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := New(tc.dialer)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			// Always empty when disconnected.
			if got := c.RemoteHost(); got != "" {
				t.Errorf("disconnected RemoteHost() = %q, want empty", got)
			}
			c.mu.Lock()
			c.status = teamspeak.StatusConnected
			c.mu.Unlock()
			if got := c.RemoteHost(); got != tc.want {
				t.Errorf("connected RemoteHost() = %q, want %q", got, tc.want)
			}
		})
	}
}

func newScriptedQueryClient(
	t *testing.T, fn func(teamspeak.Request) ([]map[string]string, error),
) (*Client, *[]string) {
	t.Helper()
	var sent []string
	c, err := New(newFakeDialer(false))
	if err != nil {
		t.Fatal(err)
	}
	c.executor = teamspeak.ExecutorFunc(func(_ context.Context, req teamspeak.Request) ([]map[string]string, error) {
		sent = append(sent, req.Encode(nil))

		return fn(req)
	})

	return c, &sent
}

func TestAddQueryLogin(t *testing.T) {
	c, sent := newScriptedQueryClient(t, func(teamspeak.Request) ([]map[string]string, error) {
		return []map[string]string{{
			"cldbid": "3", "client_login_name": "ctwuser", "client_login_password": "Z5s6xSMT", "sid": "1",
		}}, nil
	})
	got, err := c.AddQueryLogin(t.Context(), "ctwuser", QueryLoginOptions{DatabaseID: 3})
	if err != nil {
		t.Fatal(err)
	}
	if want := "queryloginadd client_login_name=ctwuser cldbid=3"; (*sent)[0] != want {
		t.Errorf("sent %q, want %q", (*sent)[0], want)
	}
	want := QueryLoginCreated{
		Password:   "Z5s6xSMT",
		QueryLogin: QueryLogin{Name: "ctwuser", DatabaseID: 3, ServerID: 1},
	}
	if got != want {
		t.Errorf("login = %+v, want %+v", got, want)
	}

	_, err = c.AddQueryLogin(t.Context(), "global one", QueryLoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := `queryloginadd client_login_name=global\sone`; (*sent)[1] != want {
		t.Errorf("global sent %q, want %q", (*sent)[1], want)
	}

	empty, _ := newScriptedQueryClient(t, func(teamspeak.Request) ([]map[string]string, error) { return nil, nil })
	_, err = empty.AddQueryLogin(t.Context(), "x", QueryLoginOptions{})
	if !errors.Is(err, teamspeak.ErrNoData) {
		t.Errorf("empty err = %v, want ErrNoData", err)
	}
}

func TestListAndDeleteQueryLogins(t *testing.T) {
	c, sent := newScriptedQueryClient(t, func(teamspeak.Request) ([]map[string]string, error) {
		return []map[string]string{
			{"cldbid": "1", "client_login_name": "serveradmin", "sid": "0"},
			{"cldbid": "7", "client_login_name": "ctwglobal", "sid": "0"},
		}, nil
	})
	got, err := c.ListQueryLogins(t.Context(), QueryLoginListOptions{Pattern: "ctw%", Start: 1, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if want := "queryloginlist start=1 duration=1 pattern=ctw%"; (*sent)[0] != want {
		t.Errorf("sent %q, want %q", (*sent)[0], want)
	}
	want := []QueryLogin{{Name: "serveradmin", DatabaseID: 1}, {Name: "ctwglobal", DatabaseID: 7}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("logins = %+v, want %+v", got, want)
	}

	_, err = c.ListQueryLogins(t.Context(), QueryLoginListOptions{Start: -1})
	if !errors.Is(err, teamspeak.ErrInvalidCommand) {
		t.Errorf("negative start err = %v, want ErrInvalidCommand", err)
	}
	_, err = c.ListQueryLogins(t.Context(), QueryLoginListOptions{Limit: -1})
	if !errors.Is(err, teamspeak.ErrInvalidCommand) {
		t.Errorf("negative limit err = %v, want ErrInvalidCommand", err)
	}

	none, _ := newScriptedQueryClient(t, func(teamspeak.Request) ([]map[string]string, error) {
		return nil, &teamspeak.ServerError{Code: errcode.DatabaseEmptyResult}
	})
	got, err = none.ListQueryLogins(t.Context(), QueryLoginListOptions{})
	if err != nil || len(got) != 0 {
		t.Errorf("empty = %v, %v", got, err)
	}

	err = c.DeleteQueryLogin(t.Context(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if want := "querylogindel cldbid=7"; (*sent)[len(*sent)-1] != want {
		t.Errorf("delete sent %q, want %q", (*sent)[len(*sent)-1], want)
	}
}

func TestQueryLoginCreated_RedactsPasswordAndSurvivesJSON(t *testing.T) {
	v := QueryLoginCreated{
		Password:   "s3cret",
		QueryLogin: QueryLogin{Name: "bot", DatabaseID: 3, ServerID: 1},
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, v); strings.Contains(out, "s3cret") || !strings.Contains(out, "redacted") {
			t.Errorf("%s = %q", verb, out)
		}
	}
	for name, newHandler := range map[string]func(*bytes.Buffer) slog.Handler{
		"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
		"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
	} {
		var buf bytes.Buffer
		slog.New(newHandler(&buf)).Info("login", "v", v)
		if out := buf.String(); strings.Contains(out, "s3cret") || !strings.Contains(out, "redacted") {
			t.Errorf("slog %s = %q", name, out)
		}
	}
	raw, err := json.Marshal(any(v))
	if err != nil || !strings.Contains(string(raw), "s3cret") {
		t.Errorf("json.Marshal = %q, %v", raw, err)
	}
}
