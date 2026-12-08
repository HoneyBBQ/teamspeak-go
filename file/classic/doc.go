// Package classic implements TeamSpeak's classic file transfer subsystem over
// TCP (port 30033 by default), shared by TeamSpeak 3 and TeamSpeak 6 servers.
//
// Bind a [Files] handle once at the composition root with [New] so transport
// defaults (a custom [Dialer], idle timeout, [Trace], or default download
// limit) apply to every transfer without repeating them at each call site:
//
//	ft := classic.New(c, classic.Options{})
//	err := ft.Upload(ctx, cid, "/hello.txt", []byte("hello"), classic.UploadOptions{Overwrite: true})
//
// Both *client.Client and *serverquery.Client (over raw TCP or SSH) satisfy
// [HostClient], so one-shot transfers dial the session's resolved [HostClient.RemoteHost]
// automatically. Channel 0 avatars and icons use the same subsystem ([AvatarPath],
// [IconPath], [Files.UploadAvatar], [Files.DownloadAvatar], [Files.RemoveAvatar],
// [Files.UploadIcon], [Files.DownloadIcon], [Files.RemoveIcon]).
//
// For streaming large files or transferring from a worker that does not hold a
// TeamSpeak control connection, negotiate with [Files.InitUpload] or
// [Files.InitDownload] and move bytes directly through [Dial], [UploadData] or
// [DownloadData].
//
// A TeamSpeak 6 server advertising the "s3" extension keeps a separate S3 file
// store that classic commands do not reach; use package file/s3 for that store.
package classic
