// Package client is a TeamSpeak client: it connects over the voice protocol,
// the way the TeamSpeak application does, sends and receives voice, and needs
// no proprietary SDK.
//
// Create one with [New] and an identity from the identity package, then
// [Client.Connect], which returns once the handshake completes:
//
//	id, err := identity.Generate(ctx, 8)
//	c, err := client.New(id, "ts.example.com", "bot")
//	err = c.Connect(ctx)
//	defer c.Disconnect(context.WithoutCancel(ctx))
//	channels, err := c.ListChannels(ctx, teamspeak.ChannelListOptions{})
//
// The typed commands come from the embedded [teamspeak.Commands]; this package
// adds the session itself — events, voice, whispers, reconnection — and the
// few commands only the voice protocol has.
//
// # Events
//
// Handlers registered with the On… methods run one at a time, in the order
// their events arrived, on a goroutine of the client's own, so a handler may
// call the client without stalling the connection. A handler that blocks holds
// up the events behind it. A handler or event middleware that panics is
// recovered and logged at Error with the event type; the other handlers and
// later events are still delivered.
//
// # File transfers
//
// File transfers live in their own packages and bind to a voice client with
// New:
//
//   - [file/classic] handles classic TCP file transfer (port 30033), avatars
//     and icons on TeamSpeak 3 and TeamSpeak 6 servers.
//   - [file/s3] (experimental) handles TeamSpeak 6 S3 file transfer over
//     presigned HTTPS URLs when the server advertises the s3 extension.
//
// # Documentation
//
// The [guide] covers connecting, events, sending and receiving voice, commands,
// file transfers and identities; [configuration] the options, reconnection, the
// client version and tracing; and [design] the conventions the module keeps.
//
// [file/classic]: https://pkg.go.dev/github.com/honeybbq/teamspeak-go/file/classic
// [file/s3]: https://pkg.go.dev/github.com/honeybbq/teamspeak-go/file/s3
// [guide]: https://github.com/honeybbq/teamspeak-go/blob/main/docs/guide.md
// [configuration]: https://github.com/honeybbq/teamspeak-go/blob/main/docs/configuration.md
// [design]: https://github.com/honeybbq/teamspeak-go/blob/main/docs/design.md
package client
