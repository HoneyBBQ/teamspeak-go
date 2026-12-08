package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strconv"
	"strings"

	teamspeak "github.com/honeybbq/teamspeak-go"

	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/internal/request"
)

// Commands only the voice protocol has. ServerQuery has no subscriptions — a
// query client hears every channel once it registers — and no
// channelgetdescription, since its channelinfo carries the description — so
// these live on the voice client rather than on the shared Commands.

// GetChannelDescription returns the channel's description, which channellist
// omits for bandwidth. It fails with teamspeak.ErrNoData if the server answers
// with no row for that channel.
//
// The server answers with a notifychanneledited holding the text. Another
// channel edit can arrive while the command waits, and it is collected as well:
// the answer is the row for this channel that carries channel_description, not
// the first row. The answer is no edit, so it produces no ChannelEditedEvent.
func (c *Client) GetChannelDescription(ctx context.Context, cid teamspeak.ChannelID) (string, error) {
	rows, err := c.Send(ctx, channelRequest("channelgetdescription", cid))
	if err != nil {
		return "", err
	}
	want := strconv.FormatUint(uint64(cid), 10)
	for _, row := range rows {
		description, ok := row["channel_description"]
		if ok && row["cid"] == want {
			return description, nil
		}
	}

	return "", teamspeak.ErrNoData
}

// GetServerVariables returns the server's settings that change while it runs
// and that the voice protocol lets a client ask for (servergetvariables), by
// their wire names, such as "virtualserver_welcomemessage". It carries the
// counters and statistics too, such as "virtualserver_clientsonline", and
// fewer keys than GetServerInfo. It fails with teamspeak.ErrNoData if the
// server answers with no row.
//
// The server answers the caller alone, with a notifyserverupdated that is no
// event. The client's view takes what it holds of the answer, so this is also
// the way to bring ServerView.Server up to date: an edit of a setting that
// this carries is announced without the setting, so the view cannot follow it.
func (c *Client) GetServerVariables(ctx context.Context) (teamspeak.Properties, error) {
	rows, err := c.Send(ctx, newRequest("servergetvariables", nil))
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		for name := range row {
			if strings.HasPrefix(name, serverPropertyPrefix) {
				return maps.Clone(row), nil
			}
		}
	}

	return nil, teamspeak.ErrNoData
}

// SubscribeChannel subscribes to a channel: its clients and their changes
// arrive without joining it. It does not bring the channel's voice, which only
// reaches the clients in it. The server answers with a ChannelSubscribedEvent.
//
// The channel this client joins, and every channel it moves into, is
// subscribed without being asked and without a ChannelSubscribedEvent, and
// leaving a channel keeps the subscription. Measured on TeamSpeak 3 3.13.8 and
// TeamSpeak 6 6.0.0-beta13.1.
func (c *Client) SubscribeChannel(ctx context.Context, cid teamspeak.ChannelID) error {
	_, err := c.Send(ctx, channelRequest("channelsubscribe", cid))

	return err
}

// UnsubscribeChannel stops showing a subscribed channel's clients: the server
// answers with a ChannelUnsubscribedEvent and sends no ClientLeftViewEvent for
// them. The channel this client is in cannot be unsubscribed from: the command
// succeeds and changes nothing.
func (c *Client) UnsubscribeChannel(ctx context.Context, cid teamspeak.ChannelID) error {
	_, err := c.Send(ctx, channelRequest("channelunsubscribe", cid))

	return err
}

// SubscribeAllChannels subscribes to every channel; the server answers with a
// ChannelSubscribedEvent per channel it subscribes.
func (c *Client) SubscribeAllChannels(ctx context.Context) error {
	_, err := c.Send(ctx, newRequest("channelsubscribeall", nil))

	return err
}

// UnsubscribeAllChannels unsubscribes from every channel but the one this
// client is in, with a ChannelUnsubscribedEvent for each.
func (c *Client) UnsubscribeAllChannels(ctx context.Context) error {
	_, err := c.Send(ctx, newRequest("channelunsubscribeall", nil))

	return err
}

// VerifyServerPassword reports whether password is the server's password,
// without joining (verifyserverpassword). The password is given in cleartext
// and hashed on the wire, as when connecting. The server answers a match with
// plain success and a mismatch with error 1028
// (errcode.ServerInvalidPassword), which returns false; any other error is
// returned.
func (c *Client) VerifyServerPassword(ctx context.Context, password string) (bool, error) {
	req := newRequest("verifyserverpassword", [][2]string{{"password", prepareClientPassword(password)}})

	return passwordMatches(c.Send(ctx, req))(errcode.ServerInvalidPassword)
}

// VerifyChannelPassword reports whether password is channel cid's password,
// without moving (verifychannelpassword). The password is given in cleartext
// and hashed on the wire, as MoveClient does. A mismatch is error 781
// (errcode.ChannelInvalidPassword) and returns false; a channel without a
// password accepts any value and returns true; any other error, such as an
// unknown channel, is returned.
func (c *Client) VerifyChannelPassword(ctx context.Context, cid teamspeak.ChannelID, password string) (bool, error) {
	req := newRequest("verifychannelpassword", [][2]string{
		{"cid", strconv.FormatUint(uint64(cid), 10)},
		{"password", prepareClientPassword(password)},
	})

	return passwordMatches(c.Send(ctx, req))(errcode.ChannelInvalidPassword)
}

// MuteClients stops hearing the given clients (clientmute): the server no
// longer forwards their voice to this client. It is per listener, so everyone
// else still hears them, and it sends no notification and changes no client
// property. Several clients go in one command; muting none does nothing. The
// server accepts this client's own id, and ids of clients that are not
// connected, without an error. Undo it with UnmuteClients. Measured on
// TeamSpeak 3 and 6.
func (c *Client) MuteClients(ctx context.Context, clientIDs []teamspeak.ClientID) error {
	return c.sendClientList(ctx, "clientmute", clientIDs)
}

// UnmuteClients hears the given clients again (clientunmute): the server
// resumes forwarding their voice to this client after MuteClients. Measured on
// TeamSpeak 3 and 6.
func (c *Client) UnmuteClients(ctx context.Context, clientIDs []teamspeak.ClientID) error {
	return c.sendClientList(ctx, "clientunmute", clientIDs)
}

// sendClientList sends a command whose one parameter is a list of client ids,
// one clid row each. An empty list sends nothing.
func (c *Client) sendClientList(ctx context.Context, command string, clientIDs []teamspeak.ClientID) error {
	if len(clientIDs) == 0 {
		return nil
	}
	values := make([]string, len(clientIDs))
	for i, id := range clientIDs {
		values[i] = strconv.FormatUint(uint64(id), 10)
	}
	req := request.NewList(command, "clid", values).(teamspeak.Request) //nolint:forcetypeassert // returns a Request
	_, err := c.Send(ctx, req)

	return err
}

// passwordMatches turns the answer to a password check into a verdict: success
// is a match, the given mismatch error is not, anything else is an error.
func passwordMatches(_ []map[string]string, err error) func(mismatch errcode.Code) (bool, error) {
	return func(mismatch errcode.Code) (bool, error) {
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, mismatch):
			return false, nil
		default:
			return false, err
		}
	}
}

// newRequest builds a typed request, so that the voice-only commands pass
// through the command middleware as the shared ones do.
func newRequest(command string, params [][2]string) teamspeak.Request {
	return request.New(command, params).(teamspeak.Request) //nolint:forcetypeassert // New returns a Request
}

func channelRequest(name string, cid teamspeak.ChannelID) teamspeak.Request {
	return newRequest(name, [][2]string{{"cid", strconv.FormatUint(uint64(cid), 10)}})
}

// ChannelID returns the channel the client is currently in, or 0 if that is not
// known yet, for example before the first notifycliententerview.
func (c *Client) ChannelID() teamspeak.ChannelID {
	c.mu.Lock()
	defer c.mu.Unlock()

	if info, ok := c.clients[c.clid]; ok {
		return info.ChannelID
	}

	return 0
}

// QueryLoginCreated is the ServerQuery credential returned by
// [Client.SetQueryLogin]: the login name requested and the newly generated
// password.
//
// Password is a secret shown once: String, GoString and LogValue redact it so
// the value can reach fmt and log/slog safely, while encoding/json keeps it.
type QueryLoginCreated struct {
	// Name is the login name passed to SetQueryLogin.
	Name string
	// Password is the generated password (client_login_password).
	Password string
}

// String describes the login without its password.
func (l QueryLoginCreated) String() string {
	return fmt.Sprintf("{Name:%q Password:redacted}", l.Name)
}

// GoString is String, so %#v redacts too.
func (l QueryLoginCreated) GoString() string { return l.String() }

// LogValue describes the login to log/slog without its password.
func (l QueryLoginCreated) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", l.Name),
		slog.String("password", "redacted"),
	)
}

// SetQueryLogin renames this client's own ServerQuery login and returns it
// with a newly generated password, replacing the old one (clientsetserverquerylogin).
//
// Needs b_client_create_modify_serverquery_login. Voice protocol only:
// ServerQuery connections are not virtual-server client entities and refuse
// this command with 512.
func (c *Client) SetQueryLogin(ctx context.Context, name string) (QueryLoginCreated, error) {
	rows, err := c.Send(ctx, newRequest("clientsetserverquerylogin", [][2]string{
		{"client_login_name", name},
	}))
	if err != nil {
		return QueryLoginCreated{}, err
	}
	if len(rows) == 0 || rows[0]["client_login_password"] == "" {
		return QueryLoginCreated{}, fmt.Errorf("%w: clientsetserverquerylogin", teamspeak.ErrNoData)
	}

	return QueryLoginCreated{
		Name:     name,
		Password: rows[0]["client_login_password"],
	}, nil
}
