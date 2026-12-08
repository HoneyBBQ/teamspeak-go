package client

import (
	"context"
	"errors"
	"fmt"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"

	"github.com/honeybbq/teamspeak-go/identity"
	"github.com/honeybbq/teamspeak-go/internal/transport"
)

// VoiceOptions are SendVoice's, SendWhisper's and SendGroupWhisper's optional
// parameters. It has no fields yet: it is reserved for later.
type VoiceOptions struct{}

// SendVoice sends one encoded audio frame, normally teamspeak.CodecOpusVoice
// or CodecOpusMusic. An empty frame marks the end of speech: the server relays
// it, and voice receivers get a VoicePacket with empty Data. Without an open
// connection it returns teamspeak.ErrNotConnected.
//
// A frame is at most MaxVoiceFrameSize (484 bytes); a larger one returns an
// error wrapping ErrVoiceFrameTooLarge without sending anything or advancing the
// voice packet counter. A voice packet is at most 500 bytes and the server
// drops a larger one without an error, while whispers are not limited this way.
// Opus VBR at a high bitrate can exceed MaxVoiceFrameSize on dense passages;
// a constant bitrate, a lower bitrate, shorter frames, or libopus's
// max_data_bytes = 484 (MaxVoiceFrameSize) keeps every frame under it.
//
// The server relays it only while this client may talk in the channel, its
// IsTalker set or its talk power at least the channel's needed talk power,
// and is not away, input-muted or without input hardware, as it last told the
// server with UpdateClient; otherwise the frame is dropped without an error.
// A listener gets it only while it is not output-muted and has output
// hardware. Subscribing to a channel does not bring its voice. Measured on
// TeamSpeak 3 3.13.8 and TeamSpeak 6 6.0.0-beta13.1.
func (c *Client) SendVoice(data []byte, codec teamspeak.Codec, _ VoiceOptions) error {
	h := c.connectedHandler()
	if h == nil {
		return teamspeak.ErrNotConnected
	}

	return notConnected(h.SendVoicePacket(data, byte(codec)))
}

// notConnected reports a send the transport refused for having no open
// connection as teamspeak.ErrNotConnected.
func notConnected(err error) error {
	if errors.Is(err, transport.ErrNotOpen) {
		return fmt.Errorf("%w: %w", teamspeak.ErrNotConnected, err)
	}

	return err
}

// MaxVoiceFrameSize is the largest audio frame a voice packet carries, 484
// bytes: a 500-byte packet minus its 8-byte tag, 5-byte header and 3-byte
// voice header. The server drops a larger voice packet without an error, while
// a whisper is not limited this way.
const MaxVoiceFrameSize = transport.MaxVoiceFrameSize

// ErrVoiceFrameTooLarge reports a voice frame larger than MaxVoiceFrameSize,
// which the server would drop without an error.
var ErrVoiceFrameTooLarge = transport.ErrVoiceFrameTooLarge

// ErrNoWhisperTargets reports a whisper with no one to receive it.
var ErrNoWhisperTargets = transport.ErrNoWhisperTargets

// ErrTooManyWhisperTargets reports more whisper targets than one packet can
// address: more than 32 clients.
var ErrTooManyWhisperTargets = transport.ErrTooManyWhisperTargets

// ErrTooManyWhisperChannels reports a whisper naming more than 255 channels.
var ErrTooManyWhisperChannels = transport.ErrTooManyWhisperChannels

// ErrInvalidWhisperTarget reports a GroupWhisperTarget that is not one of the
// constructors' results, or was built with a scope the packet has no name for.
var ErrInvalidWhisperTarget = errors.New("invalid group whisper target")

// WhisperTargets are who SendWhisper reaches: clients, channels, or both. The
// packet's direct form carries the two lists together. Fields are added as the
// framing learns them, so build one with keyed fields.
type WhisperTargets struct {
	// Clients are the clients to whisper to, at most 32.
	Clients []teamspeak.ClientID
	// Channels are the channels to whisper to, at most 255.
	Channels []teamspeak.ChannelID
}

// SendWhisper sends Opus voice directly to the clients and channels in
// targets, regardless of which channel the clients are in. At least one target
// in total is required: with none it returns ErrNoWhisperTargets, with more
// than 32 clients ErrTooManyWhisperTargets, and with more than 255 channels
// ErrTooManyWhisperChannels. Whether a target hears it is the server's
// decision, from the bot's i_client_whisper_power against the target's
// i_client_needed_whisper_power. Talk power does not apply to a whisper, but
// the rest of what decides whether voice is relayed does: see SendVoice.
// Without an open connection it returns teamspeak.ErrNotConnected.
func (c *Client) SendWhisper(
	data []byte, targets WhisperTargets, codec teamspeak.Codec, _ VoiceOptions,
) error {
	clients := make([]uint16, len(targets.Clients))
	for i, id := range targets.Clients {
		clients[i] = uint16(id)
	}
	channels := make([]uint64, len(targets.Channels))
	for i, id := range targets.Channels {
		channels[i] = uint64(id)
	}

	h := c.connectedHandler()
	if h == nil {
		return teamspeak.ErrNotConnected
	}

	return notConnected(h.SendWhisperPacket(data, clients, channels, byte(codec)))
}

// GroupWhisperType is which clients a group whisper reaches: the packet's
// GroupWhisperType. Server group, channel group and all clients were measured
// on TeamSpeak 3 and 6; channel commander was not.
type GroupWhisperType uint8

// The group whisper types.
const (
	// GroupWhisperServerGroup reaches the members of one server group.
	GroupWhisperServerGroup GroupWhisperType = 0
	// GroupWhisperChannelGroup reaches the holders of one channel group.
	GroupWhisperChannelGroup GroupWhisperType = 1
	// GroupWhisperChannelCommander reaches the clients that are channel
	// commanders. Unmeasured: a test client was not one.
	GroupWhisperChannelCommander GroupWhisperType = 2
	// GroupWhisperAllClients reaches every client.
	GroupWhisperAllClients GroupWhisperType = 3
)

// GroupWhisperScope is which channels a group whisper reaches: the packet's
// GroupWhisperTarget. All channels and the current channel were measured on
// TeamSpeak 3 and 6; the others carry the packet's names and were not.
type GroupWhisperScope uint8

// The group whisper scopes.
const (
	// GroupWhisperAllChannels reaches every channel.
	GroupWhisperAllChannels GroupWhisperScope = 0
	// GroupWhisperCurrentChannel reaches the channel the sender is in.
	GroupWhisperCurrentChannel GroupWhisperScope = 1
	// GroupWhisperParentChannel reaches the parent of the sender's channel.
	// Unmeasured.
	GroupWhisperParentChannel GroupWhisperScope = 2
	// GroupWhisperAllParentChannels reaches every ancestor of the sender's
	// channel. Unmeasured.
	GroupWhisperAllParentChannels GroupWhisperScope = 3
	// GroupWhisperChannelFamily reaches the sender's channel and its
	// subchannels. Unmeasured.
	GroupWhisperChannelFamily GroupWhisperScope = 4
	// GroupWhisperCompleteChannelFamily reaches the sender's ancestors, its
	// channel and its subchannels. Unmeasured.
	GroupWhisperCompleteChannelFamily GroupWhisperScope = 5
	// GroupWhisperSubchannels reaches the subchannels of the sender's channel.
	// Unmeasured.
	GroupWhisperSubchannels GroupWhisperScope = 6
)

// GroupWhisperTarget is who SendGroupWhisper sends to: one of the packet's
// group targets, within the channels a scope picks. Build one with
// WhisperToServerGroup, WhisperToChannelGroup, WhisperToChannelCommanders or
// WhisperToAllClients. Its fields are unexported so that the id can only be
// the kind the type takes: a server group cannot be given a channel group's
// id, and a type that takes no id cannot be given one. The zero value is not a
// target; sending it fails with ErrInvalidWhisperTarget.
type GroupWhisperTarget struct {
	id    uint64
	kind  GroupWhisperType
	scope GroupWhisperScope
	valid bool
}

// WhisperToServerGroup targets the members of server group id, within scope.
func WhisperToServerGroup(scope GroupWhisperScope, id teamspeak.ServerGroupID) GroupWhisperTarget {
	return newGroupWhisperTarget(GroupWhisperServerGroup, scope, uint64(id))
}

// WhisperToChannelGroup targets the holders of channel group id, within scope.
func WhisperToChannelGroup(scope GroupWhisperScope, id teamspeak.ChannelGroupID) GroupWhisperTarget {
	return newGroupWhisperTarget(GroupWhisperChannelGroup, scope, uint64(id))
}

// WhisperToChannelCommanders targets the channel commanders, within scope.
func WhisperToChannelCommanders(scope GroupWhisperScope) GroupWhisperTarget {
	return newGroupWhisperTarget(GroupWhisperChannelCommander, scope, 0)
}

// WhisperToAllClients targets every client, within scope.
func WhisperToAllClients(scope GroupWhisperScope) GroupWhisperTarget {
	return newGroupWhisperTarget(GroupWhisperAllClients, scope, 0)
}

func newGroupWhisperTarget(kind GroupWhisperType, scope GroupWhisperScope, id uint64) GroupWhisperTarget {
	return GroupWhisperTarget{kind: kind, scope: scope, id: id, valid: scope <= GroupWhisperSubchannels}
}

// Type is which clients the target reaches.
func (t GroupWhisperTarget) Type() GroupWhisperType { return t.kind }

// Scope is which channels the target reaches.
func (t GroupWhisperTarget) Scope() GroupWhisperScope { return t.scope }

// SendGroupWhisper sends Opus voice to a group of clients: a server group, a
// channel group, the channel commanders or everyone, within the channels the
// target's scope picks. It is the packet's group form; SendWhisper is the
// direct one. A target that is not one of the constructors' results returns
// ErrInvalidWhisperTarget. Whether a client hears it is the server's decision,
// as for SendWhisper. Without an open connection it returns
// teamspeak.ErrNotConnected.
func (c *Client) SendGroupWhisper(
	data []byte, target GroupWhisperTarget, codec teamspeak.Codec, _ VoiceOptions,
) error {
	if !target.valid {
		return ErrInvalidWhisperTarget
	}

	h := c.connectedHandler()
	if h == nil {
		return teamspeak.ErrNotConnected
	}

	return notConnected(h.SendGroupWhisperPacket(data, byte(target.kind), byte(target.scope), target.id, byte(codec)))
}

// ServerCapabilities reports what the connected server is: version, generation,
// and the uid hash it uses. Populated from initserver; before connecting the
// family reads as unknown. The record is a copy: changing its Extensions
// changes nothing in the client.
func (c *Client) ServerCapabilities() ServerCapabilities {
	c.mu.Lock()
	defer c.mu.Unlock()

	return cloneCapabilities(c.capabilities)
}

// Address returns the server address passed to [New], unchanged by SRV, TSDNS
// or nickname resolution.
func (c *Client) Address() string {
	return c.addr
}

// RemoteHost returns the resolved bare host of the active connection (without
// port or IPv6 square brackets), or "" when the client is not connected.
//
// After SRV, TSDNS or nickname discovery, RemoteHost names the actual peer
// host that the voice connection reached, whereas [Client.Address] keeps the
// original configured address. Classic file transfers (package file/classic)
// read RemoteHost to dial the peer's file transfer port.
func (c *Client) RemoteHost() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.status != StatusConnected {
		return ""
	}

	return c.remoteHost
}

// UID returns our own client_unique_identifier, hashed with the
// algorithm the connected server uses.
//
// TS3 uses SHA-1 and TS6 SHA-256, so this reads the algorithm learned during
// initserver rather than assuming one: comparing a hard-coded SHA-1 UID to a
// TS6 server silently never matches.
func (c *Client) UID() teamspeak.UID {
	c.mu.Lock()
	defer c.mu.Unlock()

	return identity.UID(c.identity.PublicKey(), c.uidAlgorithm)
}

// ClientID returns the id the server assigned this session, or 0 before it
// has. A reconnect gets a new one.
func (c *Client) ClientID() teamspeak.ClientID {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.clid
}

// Session numbers the sessions this client has completed, from 1; it is 0
// before the first. Every connect, and every reconnect, is a new session, even
// when the server hands out the client id the last one had.
func (c *Client) Session() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.session
}

// Status reports the current connection state.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.status
}

// waitConnected waits for the current connection attempt to complete,
// returning its cause if it fails.
func (c *Client) waitConnected(ctx context.Context) error {
	c.mu.Lock()
	attempt := c.attempt
	c.mu.Unlock()

	select {
	case <-attempt.done:
		return attempt.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RoundTripEstimate is the keepalive round trip of the voice connection.
type RoundTripEstimate struct {
	// Mean is the mean round trip over the last 10 pongs.
	Mean time.Duration
	// Deviation is the standard deviation of those round trips.
	Deviation time.Duration
}

// RoundTrip returns the keepalive round trip of the voice connection: the mean
// and the standard deviation of the ping-to-pong time over the last 10 pongs.
// Pings go every 5 seconds, so the first value comes about 5 seconds after
// connecting, and each connection, a reconnect included, starts over. The bool
// is false before the first pong and when the client is not connected.
//
// It is the value this client reports as connection_ping and
// connection_ping_deviation when the server asks for its connection info, and
// the server keeps what it was told: the ping other clients see for this one
// is this value as it was when the server last asked, not as it is now
// (measured on TeamSpeak 3 and 6). A client cannot read its own
// connection_ping from the server: getconnectioninfo for itself has no such
// field.
func (c *Client) RoundTrip() (RoundTripEstimate, bool) {
	h := c.connectedHandler()
	if h == nil {
		return RoundTripEstimate{}, false
	}
	rtt, ok := h.RoundTrip()
	if !ok {
		return RoundTripEstimate{}, false
	}

	return RoundTripEstimate{Mean: rtt.Mean, Deviation: rtt.Deviation}, true
}
