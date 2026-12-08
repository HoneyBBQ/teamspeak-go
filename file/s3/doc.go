// Package s3 implements TeamSpeak 6 S3 file transfer over presigned HTTPS
// object-storage URLs.
//
// A TeamSpeak 6 server started with S3 file transfer advertises "s3" in its
// ServerCapabilities.Extensions and keeps channel files, avatars and icons in
// an S3-compatible bucket completely separate from the classic file transfer
// store (package file/classic).
//
// Bind a [Files] handle once at the composition root with [New] so transport
// defaults (an *http.Client with a custom CA or proxy, AllowInsecureHTTP, or a
// default download size limit) apply to every call:
//
//	sf := s3.New(c, s3.Options{Transfer: s3.TransferOptions{HTTPClient: hc}})
//	err := sf.Upload(ctx, cid, "/hello.txt", []byte("hello"), s3.UploadOptions{})
//
// The data-plane helpers [UploadData] and [DownloadData] also run standalone
// without a TeamSpeak connection when a backend signs [UploadInfo] or
// [DownloadInfo] out of band.
//
// Every storage request enforces https:// by default (unless
// [TransferOptions.AllowInsecureHTTP] is explicitly enabled), omits ambient
// cookies (Jar = nil), and refuses HTTP 3xx redirects without following them
// to prevent SSRF via untrusted presigned URLs.
//
// Experimental: TeamSpeak does not document S3 file transfer; this package may
// change in a minor release.
package s3
