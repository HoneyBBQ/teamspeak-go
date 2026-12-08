package serverquery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/internal/request"
)

// QueryLogin is a ServerQuery login, as queryloginlist reports one. The
// password is not in it: the server shows a generated one once, and
// [Client.AddQueryLogin] returns it as [QueryLoginCreated.Password].
//
// Experimental: this package may change in a minor release.
type QueryLogin struct {
	// Name is the login name (client_login_name).
	Name string
	// DatabaseID is the database id of the client the login belongs to
	// (cldbid).
	DatabaseID teamspeak.ClientDBID
	// ServerID is the virtual server the login belongs to (sid); 0 for a
	// global login, one made with no server selected.
	ServerID teamspeak.ServerID
}

func parseQueryLogin(row map[string]string) QueryLogin {
	dbID, _ := strconv.ParseUint(row["cldbid"], 10, 64)
	sid, _ := strconv.ParseUint(row["sid"], 10, 64)

	return QueryLogin{
		Name:       row["client_login_name"],
		DatabaseID: teamspeak.ClientDBID(dbID),
		ServerID:   teamspeak.ServerID(sid),
	}
}

// QueryLoginCreated is a ServerQuery login [Client.AddQueryLogin] just made:
// the login as [Client.ListQueryLogins] would report it, with its generated
// password.
//
// Password is a secret, shown once: it signs in as the login, and the server
// does not show it again, so keep it where it is needed and do not log it.
// String, GoString and LogValue leave it out, so the value can reach fmt and
// log/slog safely. encoding/json does not: the password is the caller's own
// data, which they may need to store, so json.Marshal includes it.
//
// Experimental: this package may change in a minor release.
type QueryLoginCreated struct { //nolint:govet // embedded field must precede regular fields
	QueryLogin

	// Password is the generated password (client_login_password).
	Password string
}

// String describes the login without its password.
//
// Experimental: this package may change in a minor release.
func (l QueryLoginCreated) String() string {
	return fmt.Sprintf("{Name:%q DatabaseID:%d ServerID:%d Password:redacted}", l.Name, l.DatabaseID, l.ServerID)
}

// GoString is String, so %#v redacts too.
//
// Experimental: this package may change in a minor release.
func (l QueryLoginCreated) GoString() string { return l.String() }

// LogValue describes the login to log/slog without its password, so the JSON
// handler, which would otherwise marshal the fields, redacts too.
//
// Experimental: this package may change in a minor release.
func (l QueryLoginCreated) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", l.Name),
		slog.Uint64("database_id", uint64(l.DatabaseID)),
		slog.Uint64("server_id", uint64(l.ServerID)),
		slog.String("password", "redacted"),
	)
}

// QueryLoginOptions are [Client.AddQueryLogin]'s optional parameters.
//
// Experimental: this package may change in a minor release.
type QueryLoginOptions struct {
	// DatabaseID is the client to enable the login for (cldbid). With a server
	// selected it is required: the server answers 1539, "parameter not found",
	// without it. With none selected the server makes a new global login, and 0
	// is right.
	DatabaseID teamspeak.ClientDBID
}

// AddQueryLogin creates a ServerQuery login named name and returns it with its
// generated password, which the server does not show again: store it now. It
// sends queryloginadd.
//
// Needs b_serverquery_login_create. A name already taken is 1282, "database
// duplicate entry". ServerQuery only: the voice protocol answers 2, "not
// implemented". Measured on TeamSpeak 3 and 6.
//
// Experimental: this package may change in a minor release.
func (c *Client) AddQueryLogin(
	ctx context.Context, name string, opts QueryLoginOptions,
) (QueryLoginCreated, error) {
	params := [][2]string{{"client_login_name", name}}
	if opts.DatabaseID != 0 {
		params = append(params, [2]string{"cldbid", strconv.FormatUint(uint64(opts.DatabaseID), 10)})
	}
	req := request.New("queryloginadd", params).(teamspeak.Request) //nolint:forcetypeassert // New returns Request
	rows, err := c.Send(ctx, req)
	if err != nil {
		return QueryLoginCreated{}, err
	}
	if len(rows) == 0 || rows[0]["client_login_password"] == "" {
		return QueryLoginCreated{}, fmt.Errorf("%w: queryloginadd", teamspeak.ErrNoData)
	}

	return QueryLoginCreated{
		QueryLogin: parseQueryLogin(rows[0]),
		Password:   rows[0]["client_login_password"],
	}, nil
}

// QueryLoginListOptions are [Client.ListQueryLogins]' optional parameters.
//
// Experimental: this package may change in a minor release.
type QueryLoginListOptions struct {
	// Pattern matches the login name, with SQL wildcards such as % (pattern);
	// "" lists every login.
	Pattern string
	// Start is how many logins to skip (start); 0 starts at the first.
	Start int
	// Limit is how many logins to return at most (duration); 0 leaves it to the
	// server.
	Limit int
}

// ListQueryLogins returns ServerQuery logins, without their passwords, none
// when there are none. It sends queryloginlist.
//
// With a server selected it lists that server's logins; with none, all of
// them. Needs b_serverquery_login_list. A negative Start or Limit is refused
// with [teamspeak.ErrInvalidCommand]. ServerQuery only, measured on TeamSpeak 3
// and 6.
//
// Experimental: this package may change in a minor release.
func (c *Client) ListQueryLogins(ctx context.Context, opts QueryLoginListOptions) ([]QueryLogin, error) {
	if opts.Start < 0 {
		return nil, fmt.Errorf("%w: start must not be negative", teamspeak.ErrInvalidCommand)
	}
	if opts.Limit < 0 {
		return nil, fmt.Errorf("%w: duration must not be negative", teamspeak.ErrInvalidCommand)
	}
	params := make([][2]string, 0, 3)
	if opts.Start != 0 {
		params = append(params, [2]string{"start", strconv.Itoa(opts.Start)})
	}
	if opts.Limit != 0 {
		params = append(params, [2]string{"duration", strconv.Itoa(opts.Limit)})
	}
	if opts.Pattern != "" {
		params = append(params, [2]string{"pattern", opts.Pattern})
	}
	req := request.New("queryloginlist", params).(teamspeak.Request) //nolint:forcetypeassert // New returns Request
	rows, err := c.Send(ctx, req)
	if errors.Is(err, errcode.DatabaseEmptyResult) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	out := make([]QueryLogin, 0, len(rows))
	for _, row := range rows {
		out = append(out, parseQueryLogin(row))
	}

	return out, nil
}

// DeleteQueryLogin removes the ServerQuery login of a client. It sends
// querylogindel.
//
// With a server selected it removes that server's login; with none, the global
// one. Needs b_serverquery_login_delete. ServerQuery only, measured on
// TeamSpeak 3 and 6.
//
// Experimental: this package may change in a minor release.
func (c *Client) DeleteQueryLogin(ctx context.Context, clientDBID teamspeak.ClientDBID) error {
	raw := request.New("querylogindel", [][2]string{
		{"cldbid", strconv.FormatUint(uint64(clientDBID), 10)},
	})
	req := raw.(teamspeak.Request) //nolint:forcetypeassert // New returns Request
	_, err := c.Send(ctx, req)

	return err
}
