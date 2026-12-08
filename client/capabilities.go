package client

import (
	"slices"
	"strconv"
	"strings"

	teamspeak "github.com/honeybbq/teamspeak-go"
)

// ServerCapabilities describes what the connected server is: version,
// generation, UID hash algorithm, protocol extensions, and static greeting
// messages. It is teamspeak.ServerCapabilities.
type ServerCapabilities = teamspeak.ServerCapabilities

// cloneCapabilities returns c with a copy of its Extensions slice.
func cloneCapabilities(c ServerCapabilities) ServerCapabilities {
	c.Extensions = slices.Clone(c.Extensions)

	return c
}

// parseExtensions reads the names of a comma-separated extension list, without
// blanks or repeats, in order. It returns nil when there are none.
func parseExtensions(list string) []string {
	var names []string
	for name := range strings.SplitSeq(list, ",") {
		name = strings.TrimSpace(name)
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}

	return names
}

// parseServerCapabilities reads what a server says about itself in initserver.
func parseServerCapabilities(initserver map[string]string) ServerCapabilities {
	version := initserver["virtualserver_version"]
	major, err := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
	if err != nil {
		major = 0
	}

	serverID, _ := strconv.ParseUint(initserver["virtualserver_id"], 10, 64)
	hostMessageMode, err := strconv.Atoi(initserver["virtualserver_hostmessage_mode"])
	if err != nil {
		hostMessageMode = 0
	}

	return ServerCapabilities{
		ServerID:        teamspeak.ServerID(serverID),
		ServerUID:       initserver["virtualserver_unique_identifier"],
		HostMessage:     initserver["virtualserver_hostmessage"],
		HostMessageMode: teamspeak.HostMessageMode(hostMessageMode),
		Version:         version,
		Major:           major,
		Family:          teamspeak.ServerFamilyForVersion(version),
		UIDAlgorithm:    teamspeak.UIDAlgorithmForVersion(version),
		Extensions:      parseExtensions(initserver["virtualserver_capability_extensions"]),
		WelcomeMessage:  initserver["virtualserver_welcomemessage"],
	}
}

// unknownServerCapabilities is the state before a server has identified
// itself: the family unknown, the uid hash SHA-1.
func unknownServerCapabilities() ServerCapabilities {
	return parseServerCapabilities(nil)
}
