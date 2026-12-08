package teamspeak

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// API keys: the credentials a WebQuery client signs in with.
//
// AddAPIKey hands out a secret exactly once — the key itself — so APIKeyCreated
// redacts it from fmt and log/slog, as PrivilegeKey does with its token.
// Protocol-specific query login commands live on their respective clients:
// SetQueryLogin in package client, and AddQueryLogin/ListQueryLogins/
// DeleteQueryLogin in package serverquery.

// APIKeyScope is what an API key may do (scope).
type APIKeyScope string

const (
	// APIKeyScopeManage lets the key manage the server, including its other
	// keys.
	APIKeyScopeManage APIKeyScope = "manage"
	// APIKeyScopeWrite lets the key read and change.
	APIKeyScopeWrite APIKeyScope = "write"
	// APIKeyScopeRead lets the key read only.
	APIKeyScopeRead APIKeyScope = "read"
)

// APIKey is an API key, as apikeylist reports one. The key's value is not in
// it: the server shows that once, when the key is made, and AddAPIKey returns
// it as APIKeyCreated.Key.
type APIKey struct {
	// Created is when the key was made (created_at).
	Created time.Time
	// Expires is when the key stops working (expires_at); zero for a key that
	// never expires.
	Expires time.Time
	// Scope is what the key may do (scope).
	Scope APIKeyScope
	// CustomID is the key's custom id (custom_id). TeamSpeak 6 sends it, empty
	// unless one was set; TeamSpeak 3 does not send it.
	CustomID string
	// TimeLeft is how long the key still works (time_left, in seconds); 0 for a
	// key that never expires, which Unlimited reports.
	TimeLeft time.Duration
	// ID identifies the key, for DeleteAPIKey (id).
	ID APIKeyID
	// ServerID is the virtual server the key belongs to (sid).
	ServerID ServerID
	// OwnerDatabaseID is the database id of the client the key belongs to
	// (cldbid).
	OwnerDatabaseID ClientDBID
	// Unlimited reports a key that never expires. The server sends
	// time_left=unlimited for it, and an expires_at equal to created_at.
	Unlimited bool
}

func parseAPIKey(row map[string]string) APIKey {
	key := APIKey{
		ID:              APIKeyID(fieldUint(row, "id")),
		ServerID:        ServerID(fieldUint(row, "sid")),
		OwnerDatabaseID: ClientDBID(fieldUint(row, "cldbid")),
		Scope:           APIKeyScope(fieldStr(row, "scope")),
		CustomID:        fieldStr(row, "custom_id"),
		Created:         fieldTime(row, "created_at"),
	}
	if row["time_left"] == "unlimited" {
		key.Unlimited = true

		return key
	}
	key.TimeLeft = fieldDuration(row, "time_left", time.Second)
	key.Expires = fieldTime(row, "expires_at")

	return key
}

// APIKeyCreated is an API key AddAPIKey just made: the key as ListAPIKeys
// would report it, with its value.
//
// Key is a secret, shown once: it signs in as the key's owner, and the server
// does not show it again, so keep it where it is needed and do not log it.
// String, GoString and LogValue leave it out, so the value can reach fmt and
// log/slog safely. encoding/json does not: the key is the caller's own data,
// which they may need to store, so json.Marshal includes it.
type APIKeyCreated struct {
	APIKey

	// Key is the key itself (apikey).
	Key string
}

// String describes the key without the key itself.
func (k APIKeyCreated) String() string {
	return fmt.Sprintf("{ID:%d Scope:%s OwnerDatabaseID:%d ServerID:%d Unlimited:%t Key:redacted}",
		k.ID, k.Scope, k.OwnerDatabaseID, k.ServerID, k.Unlimited)
}

// GoString is String, so %#v redacts too.
func (k APIKeyCreated) GoString() string { return k.String() }

// LogValue describes the key to log/slog without the key itself, so the JSON
// handler, which would otherwise marshal the fields, redacts too.
func (k APIKeyCreated) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("id", uint64(k.ID)),
		slog.String("scope", string(k.Scope)),
		slog.Uint64("owner_database_id", uint64(k.OwnerDatabaseID)),
		slog.Uint64("server_id", uint64(k.ServerID)),
		slog.Bool("unlimited", k.Unlimited),
		slog.String("key", "redacted"),
	)
}

// APIKeyOptions describe an API key to create.
type APIKeyOptions struct {
	// Lifetime is how long the key works, sent in whole days, rounded to the
	// nearest and never down to 0 for a positive one. nil leaves it to the
	// server, which gives 14 days; a pointer to 0 makes a key that never
	// expires (lifetime).
	Lifetime *time.Duration
	// Scope is what the key may do (scope). Required: an empty one is refused
	// with ErrInvalidCommand.
	Scope APIKeyScope
	// OwnerDatabaseID is the client the key is made for (cldbid); 0 is this
	// connection's own client. Another client's takes
	// b_virtualserver_apikey_manage.
	OwnerDatabaseID ClientDBID
}

// AddAPIKey creates an API key and returns it, with the key itself, which the
// server does not show again: store it now. It sends apikeyadd.
//
// Needs b_virtualserver_apikey_add, and b_virtualserver_apikey_manage for
// OwnerDatabaseID. A server that does not know the owner answers 512, "invalid
// clientID". Both TeamSpeak 3 (3.13) and TeamSpeak 6 serve it, over
// ServerQuery and the voice protocol; TeamSpeak 6 adds custom_id to the
// answer.
//
// An error wrapping ErrNoData means the key was created, but its secret is
// lost: TeamSpeak 6's WebQuery answers a successful create with no body while
// a Server Admin voice client is connected (6.0.0-beta13.1), and the server
// never lists the secret. Do not retry blindly.
// Find the key with ListAPIKeys and remove it with DeleteAPIKey, then create
// another.
func (c *Commands) AddAPIKey(ctx context.Context, opts APIKeyOptions) (APIKeyCreated, error) {
	scope := optStrArg("scope", string(opts.Scope))
	if opts.Scope == "" {
		scope = invalidArg("an API key needs a scope")
	}

	row, err := c.queryRow(ctx, "apikeyadd", "apikey", []param{
		scope,
		durationPtrArg("lifetime", opts.Lifetime, 24*time.Hour),
		optIDArg("cldbid", opts.OwnerDatabaseID),
	})
	if err != nil {
		return APIKeyCreated{}, err
	}

	return APIKeyCreated{APIKey: parseAPIKey(row), Key: fieldStr(row, "apikey")}, nil
}

// APIKeyListOptions are ListAPIKeys' optional parameters.
type APIKeyListOptions struct {
	// OwnerDatabaseID lists this client's keys (cldbid); 0 lists the keys of
	// this connection's own client. Another client's takes
	// b_virtualserver_apikey_manage.
	OwnerDatabaseID ClientDBID
	// Start is how many keys to skip (start); 0 starts at the first.
	Start int
	// Limit is how many keys to return at most (duration); 0 leaves it to the
	// server.
	Limit int
	// AllOwners lists every client's keys (cldbid=*), which takes
	// b_virtualserver_apikey_manage. It is exclusive with OwnerDatabaseID.
	AllOwners bool
}

// ListAPIKeys returns API keys, without their key values, none when there are
// none. It sends apikeylist.
//
// A negative Start or Limit, or OwnerDatabaseID together with AllOwners, is
// refused with ErrInvalidCommand. Measured on TeamSpeak 3 and 6, over
// ServerQuery and the voice protocol.
func (c *Commands) ListAPIKeys(ctx context.Context, opts APIKeyListOptions) ([]APIKey, error) {
	owner := optIDArg("cldbid", opts.OwnerDatabaseID)
	switch {
	case opts.AllOwners && opts.OwnerDatabaseID != 0:
		owner = invalidArg("cldbid: AllOwners and OwnerDatabaseID name two owners")
	case opts.AllOwners:
		owner = strArg("cldbid", "*")
	}

	rows, err := c.list(ctx, "apikeylist", append(pageParams(opts.Start, opts.Limit), owner))
	if err != nil {
		return nil, err
	}

	out := make([]APIKey, 0, len(rows))
	for _, row := range rows {
		out = append(out, parseAPIKey(row))
	}

	return out, nil
}

// DeleteAPIKey removes an API key. It sends apikeydel.
//
// A key of this connection's own client can always be deleted; another's takes
// b_virtualserver_apikey_manage. A key that does not exist is 5123, "invalid
// apikey id".
func (c *Commands) DeleteAPIKey(ctx context.Context, id APIKeyID) error {
	return c.exec(ctx, "apikeydel", []param{idArg("id", id)})
}

// pageParams encodes a page of a list command: the offset (start) and the
// size (duration), each left out when 0, each refused when negative.
func pageParams(start, limit int) []param {
	params := make([]param, 0, 3)
	if start != 0 {
		params = append(params, nonNegativeArg("start", start))
	}
	if limit != 0 {
		params = append(params, nonNegativeArg("duration", limit))
	}

	return params
}
