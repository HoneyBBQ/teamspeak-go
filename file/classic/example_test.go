package classic_test

import (
	"bytes"
	"context"
	"log"

	"github.com/honeybbq/teamspeak-go/client"
	"github.com/honeybbq/teamspeak-go/file/classic"
	"github.com/honeybbq/teamspeak-go/identity"
)

// A classic file transfer handle binds to a voice or ServerQuery client and
// uses its resolved RemoteHost to dial the peer's file transfer port.
func ExampleNew() { //nolint:testableexamples // needs a server, so it is compiled, not run
	ctx := context.Background()
	id, err := identity.Generate(ctx, 8)
	if err != nil {
		log.Fatal(err)
	}
	c, err := client.New(id, "ts.example.com", "bot")
	if err != nil {
		log.Fatal(err)
	}
	err = c.Connect(ctx)
	if err != nil {
		log.Fatal(err)
	}
	files := classic.New(c, classic.Options{})

	data := []byte("hello")
	err = files.Upload(ctx, 1, "/notes.txt", data, classic.UploadOptions{Overwrite: true})
	if err != nil {
		log.Fatal(err)
	}

	// For streaming large payloads, negotiate control state and drive the data
	// plane directly with UploadData / DownloadData.
	upload, err := files.InitUpload(ctx, 1, "/stream.bin", uint64(len(data)),
		classic.InitUploadOptions{Overwrite: true})
	if err != nil {
		log.Fatal(err)
	}
	err = classic.UploadData(ctx, c.RemoteHost(), upload, bytes.NewReader(data), classic.TransferOptions{})
	if err != nil {
		log.Fatal(err)
	}
}
