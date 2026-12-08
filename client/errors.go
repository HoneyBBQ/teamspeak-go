package client

import (
	"errors"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/internal/crypto"
	"github.com/honeybbq/teamspeak-go/internal/transport"
)

// ErrConnectionTimeout reports a connection the server stopped answering:
// nothing arrived, or a packet went unacknowledged, for a minute.
var ErrConnectionTimeout = transport.ErrTimedOut

// ErrConnectionStalled reports a connection ended because a command packet
// from the server stayed missing for seconds while later ones arrived. The
// server sends a command again until it is acknowledged, so the stream was
// broken; carrying on would have lost an answer or a notification, and a
// reconnect starts from a consistent state.
var ErrConnectionStalled = transport.ErrCommandStalled

// ErrHandshake reports a connection attempt whose handshake failed: the server
// sent a step the client could not use — malformed, out of range, or failing
// verification — so the attempt ended there. Connect returns an error wrapping
// it, with the step's own error alongside.
var ErrHandshake = errors.New("TeamSpeak handshake failed")

// ErrPuzzleTooHard reports a connection attempt whose server asked for more
// squarings in its Init1 puzzle than the client will do. A server under a burst
// of connections raises the level it asks for, but not this far; nothing was
// solved. Connect returns an error wrapping it and ErrHandshake.
var ErrPuzzleTooHard = crypto.ErrPuzzleTooHard

// ErrInvalidAddress reports a server address that cannot be one: no host, a
// host containing what no host name or IP address can, or a port outside
// 1–65535. Connect returns an error wrapping it before anything starts, and
// DefaultShouldRetry does not retry it. A host name that merely does not
// resolve is not this error: a lookup can fail for a while and then succeed.
var ErrInvalidAddress = errors.New("invalid server address")

// errConnectionClosed stands in for a cause the transport did not give, so a
// dropped connection is never reported with a nil error.
var errConnectionClosed = errors.New("connection closed")

// errStopped ends a reconnect attempt that finds Disconnect already called.
var errStopped = errors.New("client was disconnected")

// RemovedError reports the server ending this client's session: a kick, a
// ban, or the server stopping. The default reconnect policy retries a server
// that stopped, but not a kick or a ban.
type RemovedError struct {
	// BanDuration is how long the ban lasts, a pointer to 0 for a permanent
	// ban, and nil unless the removal was a ban that carried bantime.
	BanDuration *time.Duration
	// ReasonMessage is the reason the server or the invoker gave
	// (reasonmsg), if any.
	ReasonMessage string
	// InvokerName is who removed the client, for a kick or a ban.
	InvokerName string
	// Reason is why: teamspeak.ReasonKickServer, ReasonKickServerBan,
	// ReasonServerStop or ReasonServerShutdown.
	Reason teamspeak.Reason
}

// Error says why and by whom the client was removed, with the reason given.
func (e *RemovedError) Error() string {
	msg := "removed from the server: " + e.Reason.String()
	if e.BanDuration != nil {
		if *e.BanDuration == 0 {
			msg += " permanently"
		} else {
			msg += " for " + e.BanDuration.String()
		}
	}
	if e.InvokerName != "" {
		msg += " by " + e.InvokerName
	}
	if e.ReasonMessage != "" {
		msg += ": " + e.ReasonMessage
	}

	return msg
}
