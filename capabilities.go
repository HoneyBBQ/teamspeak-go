package teamspeak

import (
	"slices"
	"strconv"
	"strings"
)

// UIDAlgorithm names the hash a server uses for client_unique_identifier.
// Later versions may add algorithms; a switch over them should have a default
// case.
//
// TeamSpeak 3 hashes the public key with SHA-1 (20 bytes); TeamSpeak 6 switched
// to SHA-256 (32 bytes). The algorithm is not negotiated on the wire, so a
// client that guesses wrong computes a uid that matches nothing the server
// sends, and recognising itself by uid silently fails.
type UIDAlgorithm string

const (
	// UIDSHA1 is TeamSpeak 3's uid hash.
	UIDSHA1 UIDAlgorithm = "sha1"
	// UIDSHA256 is TeamSpeak 6's uid hash.
	UIDSHA256 UIDAlgorithm = "sha256"
)

// UIDAlgorithmForVersion picks the uid hash from a virtualserver_version
// string, such as "6.0.0-beta13.1".
func UIDAlgorithmForVersion(version string) UIDAlgorithm {
	major, err := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
	if err != nil || major < 6 {
		return UIDSHA1
	}

	return UIDSHA256
}

// ServerCapabilities describes what the connected server is, and what that
// means for the caller.
//
// Everything here comes from the voice handshake (initserver) without an extra
// round trip: the server generation, UID hash algorithm, protocol extensions,
// and static greeting messages. Mutable settings such as the server's name,
// icon and banner live on the voice client's ServerView.Server.
type ServerCapabilities struct {
	// Version is the virtualserver_version string as the server sent it.
	Version string
	// WelcomeMessage is the message shown on connecting
	// (virtualserver_welcomemessage), as the server sent it, BBCode included.
	WelcomeMessage string
	// Family is the server generation.
	Family ServerFamily
	// UIDAlgorithm is the hash the server uses for client_unique_identifier.
	UIDAlgorithm UIDAlgorithm
	// ServerUID is the virtual server's unique identifier
	// (virtualserver_unique_identifier), or "" when the server did not send it.
	ServerUID string
	// HostMessage is the message the server asks clients to show
	// (virtualserver_hostmessage), or "" when none is set.
	HostMessage string
	// Extensions lists the optional protocol features the server says it
	// supports (virtualserver_capability_extensions), in the server's order
	// and each once, such as FILETIME, STREAM_P2P and s3. Test one with
	// HasExtension; the ServerExtension constants name the known ones.
	Extensions []string
	// Major is the parsed major version, or 0 when it could not be parsed.
	Major int
	// ServerID is the virtual server's id (virtualserver_id).
	ServerID ServerID
	// HostMessageMode is how HostMessage is to be shown
	// (virtualserver_hostmessage_mode). The server may send a value
	// HostMessageMode does not name; compare it against the constants.
	HostMessageMode HostMessageMode
}

// HasExtension reports whether the server named the extension, such as
// ServerExtensionStreamP2P or ServerExtensionS3. The names are compared as
// sent, so case matters.
func (c ServerCapabilities) HasExtension(name string) bool {
	return slices.Contains(c.Extensions, name)
}
