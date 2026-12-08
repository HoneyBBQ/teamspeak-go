//go:build integration

package client_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/honeybbq/teamspeak-go/client"
	"github.com/honeybbq/teamspeak-go/file/classic"
)

// The handler drops every command packet that claims to be unencrypted, since
// the fake signature that would authenticate it is public. A full session
// must not need one: commands answer, a text message to self arrives, and a
// file goes up and comes back down.
func TestLive_SessionNeedsNoUnencryptedCommands(t *testing.T) {
	c := requireSharedClient(t)
	ft := classic.New(c, classic.Options{})

	_, err := c.GetClientProperties(t.Context(), c.ClientID())
	requireNoErr(t, err)

	text := fmt.Sprintf("encrypted-only-%d", time.Now().UnixNano())
	got := make(chan client.TextMessageEvent, 1)
	defer c.OnTextMessage(func(msg client.TextMessageEvent) {
		if msg.Message == text {
			select {
			case got <- msg:
			default:
			}
		}
	})()
	requireNoErr(t, c.SendPrivateMessage(t.Context(), c.ClientID(), text))
	awaitLive(t, got, "the text message to self")

	cid := c.ChannelID()
	path := fmt.Sprintf("/ts-go-enc-%d.bin", time.Now().UnixNano())
	payload := []byte("only encrypted commands")
	requireNoErr(t, ft.Upload(t.Context(), cid, path, payload, classic.UploadOptions{Overwrite: true}))
	t.Cleanup(func() {
		_ = ft.Delete(context.WithoutCancel(t.Context()), cid, []string{path}, classic.FileOptions{})
	})
	back, err := ft.Download(t.Context(), cid, path, classic.DownloadOptions{})
	requireNoErr(t, err)
	if !bytes.Equal(back, payload) {
		t.Errorf("downloaded %q, want %q", back, payload)
	}
}
