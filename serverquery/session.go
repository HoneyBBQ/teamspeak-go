package serverquery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/internal/eventbus"
	"github.com/honeybbq/teamspeak-go/internal/servernotify"
	engine "github.com/honeybbq/teamspeak-go/internal/serverquery"
	"github.com/honeybbq/teamspeak-go/internal/wire"
)

// The session: everything a connection needs that is not part of the
// public surface — opening the transport, the handshake, reading what the
// server says about itself, and reading a notification into an event.

// buildMiddlewareChains wraps the typed commands in the configured
// middleware. It runs once, in New: the chain is read on every command, so
// changing it afterwards would race with them.
func (c *Client) buildMiddlewareChains() {
	c.executor = teamspeak.ExecutorFunc(c.sendRequest)
	for _, middleware := range slices.Backward(c.cmdMiddlewares) {
		c.executor = middleware(c.executor)
	}
}

// Option configures a Client. Build one with the With functions.
//
// Experimental: this package may change in a minor release.
type Option interface {
	apply(c *Client)
}

type optionFunc func(*Client)

func (f optionFunc) apply(c *Client) { f(c) }

// sendRequest is the executor the command middleware wraps, and the end of the
// chain: it sends the request on the engine. Send calls the chain, so this must
// not call Send back.
func (c *Client) sendRequest(ctx context.Context, req teamspeak.Request) ([]map[string]string, error) {
	eng := c.currentEngine()
	if eng == nil {
		return nil, teamspeak.ErrNotConnected
	}

	return eng.Send(ctx, req)
}

// Send executes a typed command; it is the Executor the typed commands run on,
// through the command middleware.
//
// A channel password goes as it is: ServerQuery takes the password itself and
// hashes it server-side, where the voice protocol wants the hash.
//
// Experimental: this package may change in a minor release.
func (c *Client) Send(ctx context.Context, req teamspeak.Request) ([]map[string]string, error) {
	return c.executor.Send(ctx, req)
}

// Exec sends a raw command line and returns the rows that answer it: the
// escape hatch for a command the typed methods do not cover. The line is sent
// as given, so its values must already be escaped (commands.Escape).
//
// Without a deadline on ctx the command gives up after ten seconds.
//
// Experimental: this package may change in a minor release.
func (c *Client) Exec(ctx context.Context, line string) ([]map[string]string, error) {
	eng := c.currentEngine()
	if eng == nil {
		return nil, teamspeak.ErrNotConnected
	}

	return eng.Exec(ctx, line)
}

// Status reports the current connection state.
//
// Experimental: this package may change in a minor release.
func (c *Client) Status() teamspeak.Status {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.status
}

// ServerFamily reports the server generation, as the version command answered
// it. Before connecting, and when the server names a version this module does
// not recognise, it is ServerFamilyUnknown.
//
// Experimental: this package may change in a minor release.
func (c *Client) ServerFamily() teamspeak.ServerFamily {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.family
}

// ServerVersion reports the version string the server answered the version
// command with, such as "3.13.8 [Build: 1655727713]"; "" before connecting.
//
// Experimental: this package may change in a minor release.
func (c *Client) ServerVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.version
}

// RemoteHost returns the peer host of the active TCP or SSH ServerQuery
// connection (without port or IPv6 square brackets), or "" when the client is
// not connected or uses WebQuery or a custom transport.
//
// Classic file transfers (package file/classic) read RemoteHost to dial the
// peer's file transfer port.
//
// Experimental: this package may change in a minor release.
func (c *Client) RemoteHost() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.status != teamspeak.StatusConnected {
		return ""
	}

	return c.dialer.remoteHost()
}

// String describes the client by its transport and status. It never includes
// a password or an api key: the dialer's own String omits both.
//
// Experimental: this package may change in a minor release.
func (c *Client) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return fmt.Sprintf("serverquery client on %s (%s)", c.dialer, c.status)
}

// GoString is String, so %#v does not reach a password either.
func (c *Client) GoString() string { return c.String() }

// LogValue describes the client to log/slog as String does.
//
// Experimental: this package may change in a minor release.
func (c *Client) LogValue() slog.Value {
	c.mu.Lock()
	defer c.mu.Unlock()

	return slog.GroupValue(
		slog.String("transport", c.dialer.String()),
		slog.String("status", c.status.String()),
	)
}

// currentEngine returns the engine of the current connection, or nil.
func (c *Client) currentEngine() *engine.Client {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.engine
}

// Connect opens the connection and returns once the session is ready: the
// transport's dial, the query login where the transport needs one, the server
// `use` selects, the nickname, the version, and the notification categories
// this transport can deliver.
//
// A failed attempt returns its cause, such as the server's error for a refused
// login. Connect does not retry; WithReconnect retries a connection that drops
// after it was established.
//
// Called while already connected or connecting, it returns
// teamspeak.ErrAlreadyConnected. Register OnConnected before Connect to be
// sure to hear it: the event is queued as the connection becomes ready.
//
// Experimental: this package may change in a minor release.
func (c *Client) Connect(ctx context.Context) error {
	return c.connect(ctx, connectKind{fromCaller: true})
}

// connectKind is what a Connect call is: the caller's, or a reconnect loop's.
type connectKind struct {
	// fromCaller is true for Connect. A caller's Connect clears an earlier
	// Disconnect; a reconnect attempt gives up when it finds one, rather than
	// undoing it.
	fromCaller bool
}

// attemptState holds the snapshot beginAttempt takes for one connection attempt.
type attemptState struct {
	dialer     Dialer
	logger     *slog.Logger
	server     *serverTarget
	nickname   string
	categories []Category
	gen        uint64
}

func (c *Client) beginAttempt(cancel context.CancelFunc, fromCaller bool) (attemptState, error) {
	c.mu.Lock()
	if c.status != teamspeak.StatusDisconnected {
		c.mu.Unlock()

		return attemptState{}, teamspeak.ErrAlreadyConnected
	}
	if fromCaller {
		// A caller's Connect undoes an earlier Disconnect and takes the slot
		// back from a retry loop waiting out its delay.
		c.setStoppedLocked(false)
	} else if c.stopped {
		c.mu.Unlock()

		return attemptState{}, errStopped
	}
	c.gen++
	c.attemptCancel = cancel
	c.attemptEngine = nil
	c.status = teamspeak.StatusConnecting
	state := attemptState{
		dialer:     c.dialer,
		logger:     c.logger,
		server:     c.server,
		nickname:   c.nickname,
		categories: c.categories,
		gen:        c.gen,
	}
	c.mu.Unlock()

	return state, nil
}

// connect runs one connection attempt.
func (c *Client) connect(ctx context.Context, kind connectKind) error {
	if kind.fromCaller {
		err := ctx.Err()
		if err != nil {
			return err
		}
	}
	attemptCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	state, err := c.beginAttempt(cancel, kind.fromCaller)
	if err != nil {
		return err
	}

	// A transport that cannot deliver notifications is not asked for them: the
	// server refuses the command there (WebQuery answers 5120, "out of scope"),
	// which would fail a connect that has no use for events in the first place.
	categories := state.categories
	if !state.dialer.SupportsNotifications() {
		categories = nil
	}

	state.logger.InfoContext(attemptCtx, "connecting",
		slog.String("transport", state.dialer.String()), slog.Bool("reconnect", !kind.fromCaller))

	eng, err := c.open(attemptCtx, state.dialer, state.gen)
	if err != nil {
		return c.failAttempt(ctx, state.dialer, err, state.gen, !kind.fromCaller)
	}

	err = c.handshake(attemptCtx, eng, state.gen, handshakeOptions{
		login:      state.dialer.credentials(),
		server:     state.server,
		nickname:   state.nickname,
		categories: categories,
	})
	if err != nil {
		_ = eng.Close()

		return c.failAttempt(ctx, state.dialer, err, state.gen, !kind.fromCaller)
	}

	return c.completeAttempt(ctx, state.gen, eng, kind.fromCaller)
}

func (c *Client) completeAttempt(callerCtx context.Context, gen uint64, eng *engine.Client, fromCaller bool) error {
	c.mu.Lock()
	if c.gen != gen || c.stopped || c.status != teamspeak.StatusConnecting {
		c.mu.Unlock()
		_ = eng.Close()

		return abortedAttemptErr(callerCtx, !fromCaller)
	}
	c.attemptCancel = nil
	c.attemptEngine = nil
	c.engine = eng
	c.status = teamspeak.StatusConnected
	c.mu.Unlock()

	emit(c, &c.onConnected, "Connected", teamspeak.ConnectedEvent{Reconnected: !fromCaller})

	return nil
}

func abortedAttemptErr(callerCtx context.Context, reconnect bool) error {
	if reconnect {
		return errStopped
	}
	if callerCtx.Err() != nil {
		return callerCtx.Err()
	}

	return teamspeak.ErrNotConnected
}

// guestRefusal says so when a guest connection failed because the server offers
// no guest access: the SSH login of the user "guest" was refused, or WebQuery
// answered a request without an api key with 5124. The server's own error stays
// in the chain. Any other failure, and any other dialer, is returned as it is.
func guestRefusal(dialer Dialer, err error) error {
	switch d := dialer.(type) {
	case sshDialer:
		if d.guest && errors.Is(err, ErrAuth) {
			return fmt.Errorf("%w: %w", ErrNoGuestAccess, err)
		}
	case webDialer:
		if d.guest && errors.Is(err, errcode.APIKeyMissing) {
			return fmt.Errorf("%w: %w", ErrNoGuestAccess, err)
		}
	}

	return err
}

// failAttempt ends a failed connection attempt and returns the error to report,
// which says so when the failure was a guest connection with nothing to be a
// guest of. If Disconnect ended the attempt first, it returns the Disconnect's
// cancellation outcome instead.
func (c *Client) failAttempt(
	callerCtx context.Context, dialer Dialer, err error, gen uint64, reconnect bool,
) error {
	err = guestRefusal(dialer, err)
	if !c.finishAttempt(gen, err, reconnect) {
		return abortedAttemptErr(callerCtx, reconnect)
	}

	return err
}

// setStoppedLocked records a Disconnect, or its undoing by a caller's Connect,
// and keeps the stop channel in step. The caller holds c.mu.
func (c *Client) setStoppedLocked(stopped bool) {
	if stopped == c.stopped {
		return
	}
	c.stopped = stopped
	if stopped {
		close(c.stop)
	} else {
		c.stop = make(chan struct{})
	}
}

// stopChan returns the channel closed when the client is stopped. A Connect
// that clears the stop replaces it, so a waiter takes it once, when it starts
// to wait.
func (c *Client) stopChan() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.stop
}

// handshakeOptions are what Connect applies once the transport is open.
type handshakeOptions struct {
	login      *login
	server     *serverTarget
	nickname   string
	categories []Category
}

// open dials and wires a fresh engine to this client.
func (c *Client) open(ctx context.Context, dialer Dialer, gen uint64) (*engine.Client, error) {
	transport, err := dialer.open(ctx)
	if err != nil {
		return nil, err
	}

	eng := engine.New(transport, c.lineMiddlewares...)
	eng.OnNotification = c.handleNotification
	// OnClosed runs from the reader goroutine after open's caller context has ended.
	eng.OnClosed = func(cause error) { c.handleClosed(eng, cause) } //nolint:contextcheck // see above

	c.mu.Lock()
	if c.gen != gen || c.stopped || c.status != teamspeak.StatusConnecting {
		c.mu.Unlock()
		_ = eng.Close()

		return nil, teamspeak.ErrNotConnected
	}
	c.transport = transport
	c.attemptEngine = eng
	c.mu.Unlock()

	return eng, nil
}

// handshake runs everything a query session needs once the transport is open,
// in the order the server requires: the login, then the server, then the
// nickname — which the server refuses before a server is selected — then the
// version, the notification categories, and the client list the events draw
// their extra fields from.
func (c *Client) handshake(ctx context.Context, eng *engine.Client, gen uint64, opts handshakeOptions) error {
	err := c.authenticate(ctx, eng, opts)
	if err != nil {
		return err
	}

	family, version, err := c.readVersion(ctx, eng)
	if err != nil {
		return c.wrapHandshake("version", err)
	}

	err = c.readSelf(ctx, eng)
	if err != nil {
		return c.wrapHandshake("whoami", err)
	}

	// Notifications and the client list belong to a selected server. Measured
	// on TeamSpeak 3 3.13.8 and TeamSpeak 6 6.0.0 (raw TCP and SSH): with none
	// selected version and whoami answer, while servernotifyregister,
	// clientlist and clientupdate are refused with 1024 (invalid serverID). So a
	// client with no server connects for the instance-level commands, and Use
	// registers the events the first time it selects one.
	pending := false
	if len(opts.categories) > 0 {
		if opts.server == nil {
			pending = true
		} else {
			err = c.registerCategories(ctx, eng, opts.categories)
			if err != nil {
				return err
			}
		}
	}

	c.mu.Lock()
	if c.gen == gen {
		c.eventsPending = pending
		c.family = family
		c.version = version
	}
	c.mu.Unlock()

	return nil
}

// authenticate runs the three commands that establish who this session is, in
// the order the server requires: the login, the server, then the nickname —
// which the server refuses before a server is selected.
func (c *Client) authenticate(ctx context.Context, eng *engine.Client, opts handshakeOptions) error {
	if opts.login != nil {
		_, err := eng.Exec(ctx, wire.BuildCommandOrdered("login", [][2]string{
			{"client_login_name", opts.login.name},
			{"client_login_password", opts.login.password},
		}))
		if err != nil {
			return c.wrapHandshake("login", err)
		}
	}

	if opts.server != nil {
		params := [][2]string{{"sid", strconv.FormatUint(uint64(opts.server.id), 10)}}
		if opts.server.port != 0 {
			params = [][2]string{{"port", strconv.FormatUint(uint64(opts.server.port), 10)}}
		}
		_, err := eng.Exec(ctx, wire.BuildCommandOrdered("use", params))
		if err != nil {
			return c.wrapHandshake("use", err)
		}
	}

	// The nickname is a property of the client on a server, so with none
	// selected there is nothing to name.
	if opts.nickname != "" && opts.server != nil {
		_, err := eng.Exec(ctx, wire.BuildCommandOrdered("clientupdate",
			[][2]string{{"client_nickname", opts.nickname}}))
		if err != nil {
			return c.wrapHandshake("clientupdate", err)
		}
	}

	return nil
}

// registerCategories asks for each category in turn, then reads the client
// list once. Reading it after registering means a client that arrives while it
// is read is not missed: its notification is already queued.
func (c *Client) registerCategories(ctx context.Context, eng *engine.Client, categories []Category) error {
	for _, category := range categories {
		err := c.registerCategory(ctx, eng, category)
		if err != nil {
			return c.wrapHandshake("servernotifyregister", err)
		}
	}
	if len(categories) > 0 {
		return c.readClientList(ctx, eng)
	}

	return nil
}

// wrapHandshake names the step that failed, so a failed Connect says which
// part of the session the server refused.
func (c *Client) wrapHandshake(step string, err error) error {
	if step == "login" || step == "use" {
		serverErr, ok := errors.AsType[*teamspeak.ServerError](err)
		if ok && serverErr.Code != errcode.ClientIsFlooding {
			return &handshakeRefusalError{step: step, err: err}
		}
	}

	return fmt.Errorf("%s: %w", step, err)
}

// readVersion asks the server what it is and returns the family its version
// names, and the version as the server wrote it.
func (c *Client) readVersion(ctx context.Context, eng *engine.Client) (teamspeak.ServerFamily, string, error) {
	rows, err := eng.Exec(ctx, "version")
	if err != nil {
		return teamspeak.ServerFamilyUnknown, "", err
	}
	if len(rows) == 0 {
		return teamspeak.ServerFamilyUnknown, "", nil
	}

	return teamspeak.ServerFamilyForVersion(rows[0]["version"]), rows[0]["version"], nil
}

// readSelf records which client this connection is. The self-move
// notification names no invoker, so without this the client could not tell a
// move of its own from any other.
func (c *Client) readSelf(ctx context.Context, eng *engine.Client) error {
	rows, err := eng.Exec(ctx, "whoami")
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}

	c.mu.Lock()
	if c.engine == eng || c.attemptEngine == eng {
		c.selfID = servernotify.ParseClientID(rows[0]["client_id"])
	}
	c.mu.Unlock()

	return nil
}

// registerCategory asks the server for one notification category. Only the
// channel category takes a channel, and 0 means every channel.
func (c *Client) registerCategory(ctx context.Context, eng *engine.Client, category Category) error {
	params := [][2]string{{"event", string(category)}}
	if category == CategoryChannel {
		params = append(params, [2]string{"id", "0"})
	}
	_, err := eng.Exec(ctx, wire.BuildCommandOrdered("servernotifyregister", params))

	return err
}

// readClientList fills what the client knows of the others on the server, once
// the notifications are registered. A text message carries the sender's id but
// not its groups, and a self-move carries no invoker at all, so both are
// filled from here.
//
// `-away` and `-voice` make the records carry away and mute state as well, in
// the same one command. The roster is a snapshot taken once, when connecting,
// and kept up to date by the enter, leave and move notifications only: a
// ServerQuery connection is not sent clientupdated, so the groups, the away
// flag and the mute state are as of the listing and do not follow later
// changes.
//
// A server refusal (such as missing b_virtualserver_client_list) is logged and
// ignored: the session works, and a missing group list only leaves a field
// empty. A lost connection or cancelled context fails the caller.
func (c *Client) readClientList(ctx context.Context, eng *engine.Client) error {
	rows, err := eng.Exec(ctx, wire.BuildCommandOrdered("clientlist",
		[][2]string{{"-uid", ""}, {"-groups", ""}, {"-away", ""}, {"-voice", ""}}))
	if err != nil {
		if errors.Is(err, teamspeak.ErrServer) {
			c.logger.WarnContext(ctx, "could not read the client list, so event fields it fills will be empty",
				slog.Any("error", err))

			return nil
		}

		return fmt.Errorf("clientlist: %w", err)
	}

	clients := make(map[teamspeak.ClientID]teamspeak.ClientEntry, len(rows))
	for _, row := range rows {
		entry := servernotify.ClientEnter(row)
		if entry.ID == 0 {
			continue
		}
		clients[entry.ID] = entry
	}

	c.mu.Lock()
	if c.engine == eng || c.attemptEngine == eng {
		c.clients = clients
	}
	c.mu.Unlock()

	return nil
}

// finishAttempt puts the client back to disconnected after a failed Connect
// and reports the cause. It returns false when Disconnect ended or superseded
// the attempt first.
func (c *Client) finishAttempt(gen uint64, err error, reconnect bool) bool {
	c.mu.Lock()
	if c.gen != gen || c.stopped {
		// A Disconnect landed during the attempt; its own state stands.
		c.mu.Unlock()

		return false
	}
	c.status = teamspeak.StatusDisconnected
	c.engine, c.attemptEngine, c.attemptCancel, c.transport = nil, nil, nil, nil
	c.mu.Unlock()

	c.logger.Debug("connection attempt failed", slog.Any("error", err))
	// A failed Connect is never retried; an attempt of the reconnect loop is
	// retried when the policy says so, which is what the event reports.
	emit(c, &c.onDisconnected, "Disconnected", teamspeak.DisconnectedEvent{
		Err:           err,
		WillReconnect: reconnect && c.willRetry(err, c.nextAttempt()),
	})

	return true
}

// handleClosed runs when the connection ends on its own. A close this client
// asked for is Disconnect's to report; a close it did not is an outage, which
// the reconnect loop may retry.
func (c *Client) handleClosed(eng *engine.Client, cause error) {
	c.mu.Lock()
	if c.stopped || c.status != teamspeak.StatusConnected || (eng != nil && c.engine != eng) {
		c.mu.Unlock()

		return
	}
	c.status = teamspeak.StatusDisconnected
	c.engine, c.transport = nil, nil
	c.mu.Unlock()

	if cause == nil {
		cause = teamspeak.ErrNotConnected
	}
	c.logger.Warn("the query connection ended", slog.Any("error", cause))

	reconnect := c.willRetry(cause, c.nextAttempt())
	emit(c, &c.onDisconnected, "Disconnected", teamspeak.DisconnectedEvent{
		Err:           cause,
		WillReconnect: reconnect,
	})
	if reconnect {
		c.scheduleReconnect(cause)
	}
}

// Disconnect closes the connection and returns once it is closed.
//
// A clean session is told to quit first, where the transport has a session to
// end; WebQuery has none. Disconnect on a client that is not connected does
// nothing; called while Connect is still in progress, it cancels the attempt
// and closes its transport so Connect returns teamspeak.ErrNotConnected. A
// running reconnect loop is stopped: a deliberate Disconnect is never undone by
// a retry.
//
// Experimental: this package may change in a minor release.
func (c *Client) Disconnect(ctx context.Context) error {
	c.mu.Lock()
	c.gen++
	c.setStoppedLocked(true)
	status := c.status
	eng := c.engine
	attemptEng := c.attemptEngine
	attemptCancel := c.attemptCancel
	c.status = teamspeak.StatusDisconnected
	c.engine, c.attemptEngine, c.attemptCancel, c.transport = nil, nil, nil, nil
	c.mu.Unlock()

	if attemptCancel != nil {
		attemptCancel()
	}
	if status == teamspeak.StatusConnecting {
		if attemptEng != nil {
			_ = attemptEng.Close()
		}

		return nil
	}
	if status == teamspeak.StatusDisconnected || eng == nil {
		return nil
	}

	c.logger.InfoContext(ctx, "disconnecting")
	if c.dialer.needsQuit() {
		// Best effort: the connection is closed either way, and the server
		// answers quit by closing it, which is not a failure.
		_, _ = eng.Goodbye(ctx, "quit")
	}

	err := eng.Close()
	emit(c, &c.onDisconnected, "Disconnected", teamspeak.DisconnectedEvent{})
	if err != nil && !errors.Is(err, teamspeak.ErrNotConnected) {
		return err
	}

	return nil
}

// emit queues a lifecycle event, which no middleware sees. Generic methods are
// not a thing in Go, so it takes the client rather than being one.
func emit[E any](c *Client, subs *eventbus.Subscribers[E], name string, evt E) {
	c.events.Push(func() { subs.Deliver(c.logger, name, evt, nil) })
}

// emitWithClone queues a lifecycle event with a clone function so each handler
// but the last gets its own copy.
func emitWithClone[E any](c *Client, subs *eventbus.Subscribers[E], name string, evt E, clone func(E) E) {
	c.events.Push(func() { subs.Deliver(c.logger, name, evt, clone) })
}

// handleNotification reads one notification and dispatches the event it
// carries. It runs on the engine's read loop, so the state it changes is
// updated inline and only the delivery is queued.
func (c *Client) handleNotification(cmd *wire.Command) {
	switch cmd.Name {
	case "notifycliententerview":
		c.handleClientEnter(cmd)
	case "notifyclientleftview":
		c.handleClientLeave(cmd)
	case "notifyclientmoved":
		c.handleClientMoved(cmd)
	case "notifytextmessage":
		c.handleTextMessage(cmd)
	default:
		c.handleChannelNotification(cmd)
	}

	c.dispatchNotification(cmd)
}

// handleChannelNotification reads the channel and server notifications, which
// keep no state here.
func (c *Client) handleChannelNotification(cmd *wire.Command) {
	switch cmd.Name {
	case "notifychannelcreated":
		if evt, ok := servernotify.ChannelCreated(cmd.Params); ok {
			c.events.Push(func() {
				c.subs.channelCreated.Deliver(c.logger, "ChannelCreatedEvent", evt, cloneChannelCreated)
			})
		}
	case "notifychanneledited":
		// Not the answer to channelgetdescription, which is no edit; see
		// servernotify.ChannelEdited.
		if evt, ok := servernotify.ChannelEdited(cmd.Params); ok {
			c.events.Push(func() {
				c.subs.channelEdited.Deliver(c.logger, "ChannelEditedEvent", evt, cloneChannelEdited)
			})
		}
	case "notifychannelmoved":
		if evt, ok := servernotify.ChannelMoved(cmd.Params); ok {
			c.events.Push(func() { c.subs.channelMoved.Deliver(c.logger, "ChannelMovedEvent", evt, nil) })
		}
	case "notifychanneldeleted":
		if evt, ok := servernotify.ChannelDeleted(cmd.Params); ok {
			c.events.Push(func() { c.subs.channelDeleted.Deliver(c.logger, "ChannelDeletedEvent", evt, nil) })
		}
	case "notifychanneldescriptionchanged":
		if id := servernotify.ParseChannelID(cmd.Params["cid"]); id != 0 {
			evt := teamspeak.ChannelDescriptionChangedEvent{ChannelID: id}
			c.events.Push(func() {
				c.subs.channelDesc.Deliver(c.logger, "ChannelDescriptionChangedEvent", evt, nil)
			})
		}
	case "notifychannelpasswordchanged":
		if id := servernotify.ParseChannelID(cmd.Params["cid"]); id != 0 {
			evt := teamspeak.ChannelPasswordChangedEvent{ChannelID: id}
			c.events.Push(func() {
				c.subs.channelPassword.Deliver(c.logger, "ChannelPasswordChangedEvent", evt, nil)
			})
		}
	case "notifyserveredited":
		evt := servernotify.ServerEdited(cmd.Params)
		c.events.Push(func() {
			c.subs.serverEdited.Deliver(c.logger, "ServerEditedEvent", evt, cloneServerEdited)
		})
	}
}

// dispatchNotification hands every notification, modelled or not, to the
// OnNotification handlers as the server sent it: after the typed event, if
// any, so a handler of both sees the typed one first.
func (c *Client) dispatchNotification(cmd *wire.Command) {
	if !c.subs.notification.Any() {
		return
	}
	evt := teamspeak.NotificationEvent{Name: cmd.Name, Params: maps.Clone(cmd.Params)}
	c.events.Push(func() {
		c.subs.notification.Deliver(c.logger, "NotificationEvent", evt, nil)
	})
}

// cloneEnterEvent and cloneTextMessage give each handler but the last its own
// copy of what the event carries, so a handler changing it cannot change what
// the next one sees.
func cloneEnterEvent(e teamspeak.ClientEnterEvent) teamspeak.ClientEnterEvent {
	return e.Clone()
}

func cloneTextMessage(m teamspeak.TextMessageEvent) teamspeak.TextMessageEvent {
	m.InvokerGroups = slices.Clone(m.InvokerGroups)

	return m
}

func cloneChannelCreated(e teamspeak.ChannelCreatedEvent) teamspeak.ChannelCreatedEvent {
	e.Changes = servernotify.CloneChannelChanges(e.Changes)

	return e
}

func cloneChannelEdited(e teamspeak.ChannelEditedEvent) teamspeak.ChannelEditedEvent {
	e.Changes = servernotify.CloneChannelChanges(e.Changes)

	return e
}

func cloneServerEdited(e teamspeak.ServerEditedEvent) teamspeak.ServerEditedEvent {
	e.Changes = maps.Clone(e.Changes)

	return e
}

func (c *Client) handleClientEnter(cmd *wire.Command) {
	entry := servernotify.ClientEnter(cmd.Params)
	if entry.ID == 0 {
		return
	}

	c.mu.Lock()
	if entry.ID == c.selfID {
		// A taken nickname is renamed by the server, and this notification
		// carries the name it chose.
		c.selfNickname = entry.Nickname
	}
	c.clients[entry.ID] = entry
	c.mu.Unlock()

	// The event's record is its own: the last handler gets the event itself, and
	// must not be able to edit the client list through it.
	from, reason := servernotify.ClientEnterOrigin(cmd.Params)
	evt := teamspeak.ClientEnterEvent{ClientEntry: entry.Clone(), FromChannelID: from, Reason: reason}
	c.events.Push(func() {
		c.subs.clientEnter.Deliver(c.logger, "ClientEnterEvent", evt, cloneEnterEvent)
	})
}

func (c *Client) handleClientLeave(cmd *wire.Command) {
	evt := servernotify.ClientLeave(cmd.Params)
	if evt.ClientID == 0 {
		return
	}

	c.mu.Lock()
	delete(c.clients, evt.ClientID)
	isSelf := evt.ClientID == c.selfID
	c.mu.Unlock()

	c.events.Push(func() {
		c.subs.clientLeave.Deliver(c.logger, "ClientLeaveEvent", evt, servernotify.CloneClientLeave)
	})
	// A query client cannot be kicked from the server — the server refuses
	// that with 516 — but a ban or a shutdown still arrives as a leave, and
	// the client reports it either way.
	if isSelf && (evt.Reason == teamspeak.ReasonKickServer || evt.Reason == teamspeak.ReasonKickServerBan) {
		emitWithClone(c, &c.onKicked, "KickedEvent", servernotify.Kicked(evt.Reason, cmd.Params), servernotify.CloneKicked)
	}
}

func (c *Client) handleClientMoved(cmd *wire.Command) {
	evt := servernotify.ClientMoved(cmd.Params)
	if evt.ClientID == 0 {
		return
	}

	c.mu.Lock()
	if entry, ok := c.clients[evt.ClientID]; ok {
		// TeamSpeak 3 sends no cfid on a move: the channel the roster had the
		// client in is where it came from, and this is the last place to read it.
		if evt.FromChannelID == nil {
			from := entry.ChannelID
			evt.FromChannelID = &from
		}
		entry.ChannelID = evt.TargetChannelID
		c.clients[evt.ClientID] = entry
	}
	c.mu.Unlock()

	c.events.Push(func() {
		c.subs.clientMoved.Deliver(c.logger, "ClientMovedEvent", evt, servernotify.CloneClientMoved)
	})
	// A channel kick arrives as a move, not as a leave.
	if evt.ClientID == c.selfID && evt.Reason == teamspeak.ReasonKickChannel {
		emitWithClone(c, &c.onKicked, "KickedEvent", servernotify.Kicked(evt.Reason, cmd.Params), servernotify.CloneKicked)
	}
}

func (c *Client) handleTextMessage(cmd *wire.Command) {
	evt := servernotify.TextMessage(cmd.Params)

	c.mu.Lock()
	if entry, ok := c.clients[evt.InvokerID]; ok {
		if evt.InvokerUID == "" && entry.UID != nil {
			evt.InvokerUID = *entry.UID
		}
		evt.InvokerGroups = slices.Clone(entry.ServerGroups)
	}
	c.mu.Unlock()

	c.logger.Debug("text message received",
		slog.String("target_mode", evt.TargetMode.String()),
		slog.Uint64("invoker_id", uint64(evt.InvokerID)))
	c.events.Push(func() {
		c.subs.textMessage.Deliver(c.logger, "TextMessageEvent", evt, cloneTextMessage)
	})
}
