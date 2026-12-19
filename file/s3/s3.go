package s3

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/internal/request"
)

// Undocumented TeamSpeak 6 S3 command names, owned by this experimental
// package rather than the 1.0 stable commands package.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
const (
	// CommandGetPresignedURL is s3ft_getpresignedurl: asks for presigned URLs.
	CommandGetPresignedURL = "s3ft_getpresignedurl"
	// CommandUploadDone is s3ft_upload_done_notification: notifies the server
	// that an S3 upload completed so it refreshes the channel's file list.
	CommandUploadDone = "s3ft_upload_done_notification"
	// CommandListFiles is s3ft_list_files: lists a channel's S3 file area.
	CommandListFiles = "s3ft_list_files"
	// CommandDeleteFile is s3ft_deletefile: deletes one S3 file.
	CommandDeleteFile = "s3ft_deletefile"
	// CommandDeleteFiles is s3ft_deletefiles: deletes a batch of S3 files.
	CommandDeleteFiles = "s3ft_deletefiles"
	// CommandRenameFile is s3ft_renamefile: renames one S3 file.
	CommandRenameFile = "s3ft_renamefile"
	// CommandRenameFiles is s3ft_renamefiles: renames a batch of S3 files.
	CommandRenameFiles = "s3ft_renamefiles"
)

// Undocumented TeamSpeak 6 S3 notification names, owned by this experimental
// package rather than the 1.0 stable notify package.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
const (
	// NotifyPresignedURLs is notify_presigned_urls: reply to s3ft_getpresignedurl.
	NotifyPresignedURLs = "notify_presigned_urls"
	// NotifyUploadDone is notify_s3ft_upload_done: reply to s3ft_upload_done_notification.
	NotifyUploadDone = "notify_s3ft_upload_done"
	// NotifyFileList is notify_s3ft_file_list: reply to s3ft_list_files.
	NotifyFileList = "notify_s3ft_file_list"
	// NotifyDelete is notify_s3ft_delete: reply to s3ft_deletefile and s3ft_deletefiles.
	NotifyDelete = "notify_s3ft_delete"
	// NotifyRename is notify_s3ft_rename: reply to s3ft_renamefile and s3ft_renamefiles.
	NotifyRename = "notify_s3ft_rename"
)

var (
	specPresignedURL = &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{NotifyPresignedURLs},
	}}
	specUploadDone = &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{NotifyUploadDone}, EndsCommand: true,
	}}
	specListFiles = &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{NotifyFileList},
	}}
	specDelete = &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{NotifyDelete}, EndsCommand: true,
	}}
	specRename = &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{NotifyRename}, EndsCommand: true,
	}}
)

const (
	// defaultDownloadLimit is DownloadOptions.MaxSize when both per-call and
	// handle MaxSize are zero.
	defaultDownloadLimit = 64 << 20
	// errorBodyLimit bounds how much of a storage error body is read for <Code>.
	errorBodyLimit = 64 << 10
)

// Client is the narrow contract a TeamSpeak voice connection satisfies for S3
// file transfers. *client.Client implements it.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type Client interface {
	teamspeak.Executor
	// ServerCapabilities reports the connected server's generation, version and
	// advertised extensions (including "s3").
	ServerCapabilities() teamspeak.ServerCapabilities
}

// AvatarClient is a [Client] that knows its own unique identifier on the
// connected server, required by [Files.UploadAvatar] and [Files.RemoveAvatar].
// *client.Client implements it.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type AvatarClient interface {
	Client
	// UID returns this client's unique identifier for the connected server.
	UID() teamspeak.UID
}

// Options configure a [Files] handle created by [New].
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type Options struct {
	// Transfer holds default HTTP egress settings applied to every transfer
	// through this handle unless overridden per call.
	Transfer TransferOptions
	// MaxSize is the default maximum number of bytes [Files.Download] holds in
	// memory when [DownloadOptions.MaxSize] is zero. Zero means 64 MiB.
	MaxSize uint64
}

// Files runs TeamSpeak 6 S3 file transfer commands and object-storage requests
// over a bound [Client]. Create one with [New].
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type Files struct {
	client Client
	opts   Options
}

// New returns an S3 file transfer handle bound to c with defaults opts. It
// panics if c is nil.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func New(c Client, opts Options) *Files {
	if c == nil {
		panic("s3: New needs a Client")
	}

	return &Files{client: c, opts: opts}
}

// FileOptions are the optional parameters of the S3 control commands.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type FileOptions struct {
	// Password is the channel's password, "" for none (chpw).
	Password string
}

// UploadInfo is an upload the server signed: where to PUT the file, and what
// to tell the server once it is stored.
//
// URL is a bearer credential until it expires. String, GoString and LogValue
// redact URL so the value can reach fmt and log/slog safely; encoding/json
// preserves it for hand-off to another worker.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type UploadInfo struct {
	_ [0]func()

	// Path is the file's path from the channel's root, as the server confirmed it.
	Path string
	// URL is the presigned URL to PUT the file to.
	URL string
	// Size is the size in bytes the URL is signed for.
	Size uint64
	// ChannelID is the channel whose file area the file goes to.
	ChannelID teamspeak.ChannelID
}

// String describes the signed upload without its presigned URL.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (i UploadInfo) String() string {
	return fmt.Sprintf("{ChannelID:%d Path:%q Size:%d URL:redacted}", i.ChannelID, i.Path, i.Size)
}

// GoString is String, so %#v redacts too.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (i UploadInfo) GoString() string { return i.String() }

// LogValue describes the signed upload to log/slog without its presigned URL.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (i UploadInfo) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("channel_id", uint64(i.ChannelID)),
		slog.String("path", i.Path),
		slog.Uint64("size", i.Size),
		slog.String("url", "redacted"),
	)
}

// DownloadInfo is a download the server signed.
//
// URL is a bearer credential until it expires. String, GoString and LogValue
// redact URL; encoding/json preserves it.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type DownloadInfo struct {
	_ [0]func()

	// Path is the file's path from the channel's root, as the server confirmed it.
	Path string
	// URL is the presigned URL to GET the file from.
	URL string
	// ChannelID is the channel whose file area the file is in.
	ChannelID teamspeak.ChannelID
}

// String describes the signed download without its presigned URL.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (i DownloadInfo) String() string {
	return fmt.Sprintf("{ChannelID:%d Path:%q URL:redacted}", i.ChannelID, i.Path)
}

// GoString is String, so %#v redacts too.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (i DownloadInfo) GoString() string { return i.String() }

// LogValue describes the signed download to log/slog without its presigned URL.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (i DownloadInfo) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("channel_id", uint64(i.ChannelID)),
		slog.String("path", i.Path),
		slog.String("url", "redacted"),
	)
}

// Entry is one file in a channel's S3 file area.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type Entry struct {
	_ [0]func()

	// ModifiedAt is when the storage last wrote the file; zero when the server
	// sent none that could be parsed.
	ModifiedAt time.Time
	// Path is the file's path from the channel's root, with a leading slash.
	Path string
	// Size is the file's size in bytes.
	Size uint64
}

// TransferOptions control how an S3 data-plane request reaches object storage.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type TransferOptions struct {
	// HTTPClient sends the request; nil uses http.DefaultClient. The client is
	// never mutated: requests run through a shallow copy with CheckRedirect
	// refusing 3xx redirects and Jar set to nil so ambient cookies are never
	// sent to object storage.
	HTTPClient *http.Client
	// AllowInsecureHTTP permits http:// presigned URLs. By default only
	// https:// is accepted; non-HTTP(S) schemes (such as file:// or data:) are
	// always rejected.
	AllowInsecureHTTP bool
}

func (o TransferOptions) hardenedClient() *http.Client {
	base := o.HTTPClient
	if base == nil {
		base = http.DefaultClient
	}
	copied := *base
	copied.Jar = nil
	copied.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &copied
}

func mergeTransfer(base, override TransferOptions) TransferOptions {
	merged := base
	if override.HTTPClient != nil {
		merged.HTTPClient = override.HTTPClient
	}
	if override.AllowInsecureHTTP {
		merged.AllowInsecureHTTP = true
	}

	return merged
}

// validatePresignedURL enforces the egress scheme policy before any network
// dial occurs, without ever echoing the presigned URL into an error message.
func validatePresignedURL(what, rawURL string, allowInsecureHTTP bool) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return &TransferError{msg: what + " received an invalid storage URL"}
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return nil
	case "http":
		if allowInsecureHTTP {
			return nil
		}

		return &TransferError{
			msg: what + " refused insecure http storage URL (set AllowInsecureHTTP to allow plain HTTP)",
		}
	default:
		return &TransferError{
			msg: fmt.Sprintf("%s refused unsupported storage URL scheme %q (only https is allowed)",
				what, parsed.Scheme),
		}
	}
}

// DownloadDataOptions are [DownloadData] and [Files.DownloadData]'s optional
// parameters.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type DownloadDataOptions struct {
	// Transfer controls how the request reaches object storage.
	Transfer TransferOptions
	// SeekPosition is the byte offset to start from, to resume; 0 is the start
	// of the file. An offset at or past the end is answered with HTTP 416 as a
	// [*TransferError].
	SeekPosition uint64
}

// CompleteUploadOptions are [Files.CompleteUpload]'s optional parameters.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type CompleteUploadOptions struct {
	// Password is the channel's password, "" for none (chpw).
	Password string
	// ETag is the ETag header the storage returned for the upload
	// ([UploadResult.ETag]); reserved for server revisions that inspect it.
	ETag string
}

// UploadResult is what the storage reported when storing an upload.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type UploadResult struct {
	_ [0]func()

	// ETag is the ETag response header the storage returned, "" when none.
	ETag string
}

// UploadOptions are [Files.Upload]'s optional parameters.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type UploadOptions struct {
	// Transfer controls how the request reaches object storage. Unset fields
	// inherit from [New]'s [Options.Transfer].
	Transfer TransferOptions
	// Password is the channel's password, "" for none.
	Password string
}

// DownloadOptions are [Files.Download]'s optional parameters.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type DownloadOptions struct {
	// Transfer controls how the request reaches object storage. Unset fields
	// inherit from [New]'s [Options.Transfer].
	Transfer TransferOptions
	// Password is the channel's password, "" for none.
	Password string
	// SeekPosition starts the download at this byte offset.
	SeekPosition uint64
	// MaxSize is the most bytes Download will hold in memory. Zero falls back
	// to [Options.MaxSize], and if that is also zero, 64 MiB.
	MaxSize uint64
}

// Rename is one file of a [Files.RenameFiles] batch.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type Rename struct {
	// OldPath is the file's current path from the channel's root.
	OldPath string
	// NewPath is the destination path in the same channel.
	NewPath string
}

func normalizePath(path string) (string, error) {
	full := path
	if !strings.HasPrefix(full, "/") {
		full = "/" + full
	}
	for i := range len(full) {
		if full[i] < 0x20 || full[i] == 0x7f {
			return "", fmt.Errorf("%w: the S3 file path %q has a control character",
				teamspeak.ErrInvalidCommand, path)
		}
	}
	for segment := range strings.SplitSeq(full[1:], "/") {
		switch segment {
		case "":
			return "", fmt.Errorf("%w: the S3 file path %q has an empty segment, or names no file",
				teamspeak.ErrInvalidCommand, path)
		case ".", "..":
			return "", fmt.Errorf("%w: the S3 file path %q has a %q segment",
				teamspeak.ErrInvalidCommand, path, segment)
		}
	}

	return full, nil
}

func normalizePaths(paths []string) ([]string, error) {
	keys := make([]string, 0, len(paths))
	for _, path := range paths {
		key, err := normalizePath(path)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}

	return keys, nil
}

func buildRequest(
	command string, spec *request.ResponseSpec, channelID teamspeak.ChannelID, password string,
	first [][2]string, rest [][][2]string,
) teamspeak.Request {
	params := make([][2]string, 0, 2+len(first))
	params = append(params, [2]string{"chid", strconv.FormatUint(uint64(channelID), 10)}, [2]string{"chpw", password})
	params = append(params, first...)
	req := request.NewRowed(command, params, []string{"chpw"}, rest)
	req = request.WithResponse(req, spec)

	return req.(teamspeak.Request) //nolint:forcetypeassert // NewRowed/WithResponse return Request
}

// InitUpload asks the server to sign an upload of size bytes to path in a
// channel's S3 file area. Pass the result to [Files.UploadData] or [UploadData]
// and then to [Files.CompleteUpload]; [Files.Upload] does all three.
//
// An upload replaces a file already at path. A client without upload power is
// refused with *teamspeak.ServerError 2049 (errcode.FileInvalidPermissions);
// from TeamSpeak 6 6.0.0-beta15 on, replacing an existing file also requires
// delete power (i_ft_file_delete_power, refused with 2049 without it).
// Uploading into a directory the channel's file list does not have yet also
// needs directory create power (2049 without it; an empty area takes any path).
// Server-disallowed path characters (from 6.0.0-beta15 on, `?`, `*`, `:`, `\`,
// `<`, `>`, `"` and `|`) are refused with 2054 (errcode.FileInvalidPath).
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) InitUpload(
	ctx context.Context, channelID teamspeak.ChannelID, path string, size uint64, opts FileOptions,
) (*UploadInfo, error) {
	key, signed, err := f.presign(ctx, channelID, path, http.MethodPut, size, opts)
	if err != nil {
		return nil, err
	}

	return &UploadInfo{ChannelID: channelID, Path: key, Size: size, URL: signed}, nil
}

// InitDownload asks the server to sign a download of path from a channel's S3
// file area. Pass the result to [Files.DownloadData] or [DownloadData];
// [Files.Download] does both.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) InitDownload(
	ctx context.Context, channelID teamspeak.ChannelID, path string, opts FileOptions,
) (*DownloadInfo, error) {
	key, signed, err := f.presign(ctx, channelID, path, http.MethodGet, 0, opts)
	if err != nil {
		return nil, err
	}

	return &DownloadInfo{ChannelID: channelID, Path: key, URL: signed}, nil
}

func succeeded(rows []map[string]string) (bool, error) {
	for _, row := range rows {
		if v, ok := row["success"]; ok {
			return v == "1", nil
		}
	}

	return false, teamspeak.ErrNoData
}

// CompleteUpload tells the server an upload is stored so it refreshes the
// channel's file list from storage.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) CompleteUpload(ctx context.Context, info *UploadInfo, opts CompleteUploadOptions) error {
	err := f.assertS3()
	if err != nil {
		return err
	}
	rows, err := f.client.Send(ctx, buildRequest(CommandUploadDone, specUploadDone,
		info.ChannelID, opts.Password, nil, nil))
	if err != nil {
		return err
	}
	ok, err := succeeded(rows)
	if err != nil {
		return err
	}
	if !ok {
		return &TransferError{
			msg: fmt.Sprintf("the server could not read the file list of channel %d from its storage", info.ChannelID),
		}
	}

	return nil
}

// List returns every file in a channel's S3 file area, in storage order, as
// last read by the server. From TeamSpeak 6 6.0.0-beta15 on, listing checks
// browse power (i_ft_file_browse_power) and refuses a missing channel with
// *teamspeak.ServerError 2568 (errcode.PermissionsClientInsufficient); earlier
// betas returned an empty list.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) List(ctx context.Context, channelID teamspeak.ChannelID, opts FileOptions) ([]Entry, error) {
	err := f.assertS3()
	if err != nil {
		return nil, err
	}
	rows, err := f.client.Send(ctx, buildRequest(CommandListFiles, specListFiles,
		channelID, opts.Password, nil, nil))
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if field, ok := row["b64_json"]; ok {
			return parseFileList(field)
		}
	}

	return nil, teamspeak.ErrNoData
}

// Delete deletes one file from a channel's S3 file area.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) Delete(ctx context.Context, channelID teamspeak.ChannelID, path string, opts FileOptions) error {
	return f.DeleteFiles(ctx, channelID, []string{path}, opts)
}

// DeleteFiles deletes one or more files from a channel's S3 file area in one
// command; an empty slice sends nothing.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) DeleteFiles(
	ctx context.Context, channelID teamspeak.ChannelID, paths []string, opts FileOptions,
) error {
	err := f.assertS3()
	if err != nil {
		return err
	}
	keys, err := normalizePaths(paths)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	// The single command deletes the file of its first row and passes over any
	// further row; the batch keeps the first row for the channel and password and
	// puts each file on its own following row, which works on both 6.0.0-beta15+
	// and earlier betas (where row 0 was skipped).
	var req teamspeak.Request
	if len(keys) == 1 {
		req = buildRequest(CommandDeleteFile, specDelete, channelID, opts.Password,
			[][2]string{{"key", keys[0]}}, nil)
	} else {
		chid := strconv.FormatUint(uint64(channelID), 10)
		rest := make([][][2]string, 0, len(keys))
		for _, key := range keys {
			rest = append(rest, [][2]string{{"chid", chid}, {"key", key}})
		}
		req = buildRequest(CommandDeleteFiles, specDelete, channelID, opts.Password, nil, rest)
	}
	rows, err := f.client.Send(ctx, req)
	if err != nil {
		return err
	}
	ok, err := succeeded(rows)
	if err != nil {
		return err
	}
	if !ok {
		if len(keys) == 1 {
			return &TransferError{msg: "the server could not delete " + keys[0] + " from its storage"}
		}

		return &TransferError{msg: fmt.Sprintf("the server could not delete the %d files from its storage", len(keys))}
	}

	return nil
}

// Rename renames or moves one file within a channel's S3 file area by copying
// it in storage and deleting the old one. A file already at newPath is
// replaced; there is no move to another channel.
//
// A client without rename power is refused with *teamspeak.ServerError 2568
// (errcode.PermissionsClientInsufficient); from TeamSpeak 6 6.0.0-beta15 on,
// replacing an existing file at newPath also requires delete power (2568
// without it), and renaming a path onto itself or using server-disallowed path
// characters (`?`, `*`, `:`, `\`, `<`, `>`, `"`, `|`) is refused with 2054
// (errcode.FileInvalidPath). Returns *TransferError when the server reports
// that it did not rename the file (for example, when oldPath does not exist or
// the storage refused the server's copy).
//
// TeamSpeak 6 6.0.0-beta15 signs the server's CopyObject request properly, so
// renames succeed on signature-verifying storages such as RustFS. Earlier betas
// (6.0.0-beta13.1 and 6.0.0-beta14) left x-amz-copy-source unsigned, causing
// signature-checking storages to refuse the copy and leave the file where it
// was.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) Rename(
	ctx context.Context, channelID teamspeak.ChannelID, oldPath, newPath string, opts FileOptions,
) error {
	err := f.assertS3()
	if err != nil {
		return err
	}
	keys, err := normalizePaths([]string{oldPath, newPath})
	if err != nil {
		return err
	}
	rows, err := f.client.Send(ctx, buildRequest(CommandRenameFile, specRename, channelID, opts.Password,
		[][2]string{{"key_old", keys[0]}, {"key_new", keys[1]}}, nil))
	if err != nil {
		return err
	}
	ok, err := succeeded(rows)
	if err != nil {
		return err
	}
	if !ok {
		return &TransferError{msg: "the server did not rename " + keys[0] + " to " + keys[1]}
	}

	return nil
}

// RenameFiles renames several files within a channel's S3 file area in one
// command; an empty slice sends nothing. The server reports only whether the
// last rename in the batch succeeded. See [Files.Rename] for permission, path,
// and CopyObject signing behavior.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) RenameFiles(
	ctx context.Context, channelID teamspeak.ChannelID, renames []Rename, opts FileOptions,
) error {
	err := f.assertS3()
	if err != nil {
		return err
	}
	chid := strconv.FormatUint(uint64(channelID), 10)
	rest := make([][][2]string, 0, len(renames))
	var last [2]string
	for _, rename := range renames {
		keys, pathErr := normalizePaths([]string{rename.OldPath, rename.NewPath})
		if pathErr != nil {
			return pathErr
		}
		last = [2]string{keys[0], keys[1]}
		rest = append(rest, [][2]string{{"chid", chid}, {"key_old", keys[0]}, {"key_new", keys[1]}})
	}
	if len(rest) == 0 {
		return nil
	}
	rows, err := f.client.Send(ctx, buildRequest(CommandRenameFiles, specRename, channelID, opts.Password, nil, rest))
	if err != nil {
		return err
	}
	ok, err := succeeded(rows)
	if err != nil {
		return err
	}
	if !ok {
		return &TransferError{msg: "the server reports that the last rename of the batch, " +
			last[0] + " to " + last[1] + ", was not done"}
	}

	return nil
}

// UploadData sends a signed upload's bytes using this handle's bound
// [Options.Transfer] defaults merged with opts.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) UploadData(
	ctx context.Context, info *UploadInfo, data io.Reader, opts TransferOptions,
) (UploadResult, error) {
	return UploadData(ctx, info, data, mergeTransfer(f.opts.Transfer, opts))
}

// DownloadData reads a signed download's bytes into dest using this handle's
// bound [Options.Transfer] defaults merged with opts.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) DownloadData(
	ctx context.Context, info *DownloadInfo, dest io.Writer, opts DownloadDataOptions,
) error {
	opts.Transfer = mergeTransfer(f.opts.Transfer, opts.Transfer)

	return DownloadData(ctx, info, dest, opts)
}

// Upload signs an upload, transfers data to storage, and notifies the server.
//
// A server refusal returns *teamspeak.ServerError (2049 without upload,
// delete-on-replace on 6.0.0-beta15+, or directory-create power; 2054 for
// server-disallowed path characters); a storage failure or notification refusal
// returns *TransferError.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) Upload(
	ctx context.Context, channelID teamspeak.ChannelID, path string, data []byte, opts UploadOptions,
) error {
	info, err := f.InitUpload(ctx, channelID, path, uint64(len(data)), FileOptions{Password: opts.Password})
	if err != nil {
		return err
	}
	res, err := f.UploadData(ctx, info, bytes.NewReader(data), opts.Transfer)
	if err != nil {
		return err
	}

	return f.CompleteUpload(ctx, info, CompleteUploadOptions{Password: opts.Password, ETag: res.ETag})
}

// Download signs a download and reads the file into memory up to MaxSize bytes.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) Download(
	ctx context.Context, channelID teamspeak.ChannelID, path string, opts DownloadOptions,
) ([]byte, error) {
	limit := f.downloadLimit(opts.MaxSize)
	info, err := f.InitDownload(ctx, channelID, path, FileOptions{Password: opts.Password})
	if err != nil {
		return nil, err
	}
	transfer := mergeTransfer(f.opts.Transfer, opts.Transfer)
	resp, skip, err := openDownload(ctx, info, opts.SeekPosition, transfer)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	var buf limitedBuffer
	buf.limit = limit
	if resp.ContentLength >= 0 {
		announced := uint64(resp.ContentLength)
		if announced > skip && announced-skip > limit {
			return nil, fmt.Errorf("%w: the download is %d bytes, over the %d the call holds in memory",
				ErrTransfer, announced-skip, limit)
		}
		if announced <= math.MaxInt32 {
			buf.buf.Grow(int(announced))
		}
	}
	err = writeBody(ctx, info, resp, skip, &buf)
	if err != nil {
		return nil, err
	}

	return buf.buf.Bytes(), nil
}

func (f *Files) assertS3() error {
	caps := f.client.ServerCapabilities()
	if !caps.HasExtension(teamspeak.ServerExtensionS3) {
		return &UnsupportedError{Family: caps.Family, Version: caps.Version, Extensions: caps.Extensions}
	}

	return nil
}

func (f *Files) downloadLimit(override uint64) uint64 {
	if override > 0 {
		return override
	}
	if f.opts.MaxSize > 0 {
		return f.opts.MaxSize
	}

	return defaultDownloadLimit
}

func (f *Files) presign(
	ctx context.Context, channelID teamspeak.ChannelID, path, verb string, length uint64, opts FileOptions,
) (string, string, error) {
	err := f.assertS3()
	if err != nil {
		return "", "", err
	}
	full, err := normalizePath(path)
	if err != nil {
		return "", "", err
	}
	rows, err := f.client.Send(ctx, buildRequest(CommandGetPresignedURL, specPresignedURL,
		channelID, opts.Password, nil, [][][2]string{{
			{"key", full},
			{"verb", verb},
			{"length", strconv.FormatUint(length, 10)},
		}}))
	if err != nil {
		return "", "", err
	}
	for _, row := range rows {
		if row["url"] == "" {
			continue
		}
		if row["key"] != "" {
			full = row["key"]
		}

		return full, row["url"], nil
	}

	return "", "", teamspeak.ErrNoData
}

// UploadData sends data to storage over a presigned upload [UploadInfo].
// Enforces https:// by default (unless [TransferOptions.AllowInsecureHTTP] is
// set), omits ambient cookies, and refuses HTTP 3xx redirects.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func UploadData(
	ctx context.Context, info *UploadInfo, data io.Reader, opts TransferOptions,
) (UploadResult, error) {
	what := "the upload of " + info.Path
	err := validatePresignedURL(what, info.URL, opts.AllowInsecureHTTP)
	if err != nil {
		return UploadResult{}, err
	}

	body := &exactBody{data: data, size: info.Size}
	var reader io.Reader = body
	if info.Size == 0 {
		reader = http.NoBody
		var extra [1]byte
		n, _ := io.ReadFull(data, extra[:])
		if n > 0 {
			return UploadResult{},
				fmt.Errorf("%w: file transfer sent more than the declared 0 bytes", ErrTransfer)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, info.URL, reader)
	if err != nil {
		return UploadResult{}, &TransferError{Err: noURL(err), msg: what + " could not be sent"}
	}
	req.ContentLength = int64(info.Size) //nolint:gosec // a size the server signs is under 5 GiB
	resp, err := opts.hardenedClient().Do(req)
	if err != nil {
		if body.err != nil && ctx.Err() == nil {
			return UploadResult{}, body.err
		}

		return UploadResult{}, requestFailed(ctx, what, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		return UploadResult{}, redirectRefused(what, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return UploadResult{}, storageRefused(what, resp)
	}

	return UploadResult{ETag: resp.Header.Get("ETag")}, nil
}

// DownloadData reads a file from storage into dest over a presigned download
// [DownloadInfo]. Enforces https:// by default (unless
// [TransferOptions.AllowInsecureHTTP] is set), omits ambient cookies, and
// refuses HTTP 3xx redirects. dest is not closed.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func DownloadData(ctx context.Context, info *DownloadInfo, dest io.Writer, opts DownloadDataOptions) error {
	resp, skip, err := openDownload(ctx, info, opts.SeekPosition, opts.Transfer)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	return writeBody(ctx, info, resp, skip, dest)
}

func openDownload(
	ctx context.Context, info *DownloadInfo, seek uint64, opts TransferOptions,
) (*http.Response, uint64, error) {
	what := "the download of " + info.Path
	err := validatePresignedURL(what, info.URL, opts.AllowInsecureHTTP)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.URL, http.NoBody)
	if err != nil {
		return nil, 0, &TransferError{Err: noURL(err), msg: what + " could not be sent"}
	}
	if seek > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatUint(seek, 10)+"-")
	}
	resp, err := opts.hardenedClient().Do(req)
	if err != nil {
		return nil, 0, requestFailed(ctx, what, err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		_ = resp.Body.Close()

		return nil, 0, redirectRefused(what, resp.StatusCode)
	}
	switch {
	case resp.StatusCode == http.StatusOK && seek > 0:
		return resp, seek, nil
	case resp.StatusCode == http.StatusOK, resp.StatusCode == http.StatusPartialContent && seek > 0:
		return resp, 0, nil
	}
	refusal := storageRefused(what, resp)
	_ = resp.Body.Close()

	return nil, 0, refusal
}

func writeBody(ctx context.Context, info *DownloadInfo, resp *http.Response, skip uint64, dest io.Writer) error {
	what := "the download of " + info.Path
	if skip > 0 {
		_, err := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(min(skip, math.MaxInt64))))
		if err != nil {
			return brokeOff(ctx, what, err)
		}
	}
	tracked := &trackedWriter{w: dest}
	_, err := io.Copy(tracked, resp.Body)
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %s: %w", ErrTransfer, what, ctx.Err())
	case tracked.err != nil:
		if errors.Is(err, ErrTransfer) {
			return err
		}

		return fmt.Errorf("%w: %s: %w", ErrTransfer, what, err)
	}

	return brokeOff(ctx, what, err)
}

var errMalformedFileList = fmt.Errorf("%w: the server answered s3ft_list_files with a malformed file list",
	teamspeak.ErrNoData)

func parseFileList(field string) ([]Entry, error) {
	if field == "" {
		return []Entry{}, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(field, "="))
	if err != nil {
		return nil, errMalformedFileList
	}
	var list struct {
		Contents *[]json.RawMessage `json:"contents"`
	}
	err = json.Unmarshal(raw, &list)
	if err != nil || list.Contents == nil {
		return nil, errMalformedFileList
	}

	out := make([]Entry, 0, len(*list.Contents))
	for _, item := range *list.Contents {
		entry, ok := parseFileEntry(item)
		if !ok {
			return nil, errMalformedFileList
		}
		out = append(out, entry)
	}

	return out, nil
}

func parseFileEntry(item json.RawMessage) (Entry, bool) {
	var file struct {
		Key          json.RawMessage `json:"key"`
		Size         json.RawMessage `json:"size"`
		LastModified json.RawMessage `json:"last_modified"`
	}
	var key string
	if json.Unmarshal(item, &file) != nil || !isJSONString(file.Key) || json.Unmarshal(file.Key, &key) != nil {
		return Entry{}, false
	}
	size, err := strconv.ParseUint(string(file.Size), 10, 64)
	if err != nil {
		return Entry{}, false
	}
	entry := Entry{Path: key, Size: size}
	if !strings.HasPrefix(key, "/") {
		entry.Path = "/" + key
	}
	var stamp string
	if isJSONString(file.LastModified) && json.Unmarshal(file.LastModified, &stamp) == nil {
		modified, parseErr := time.Parse(time.RFC3339, stamp)
		if parseErr == nil {
			entry.ModifiedAt = modified
		}
	}

	return entry, true
}

func isJSONString(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '"'
}

type exactBody struct {
	data io.Reader
	err  error
	size uint64
	read uint64
}

func (b *exactBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.read == b.size {
		var extra [1]byte
		n, err := io.ReadFull(b.data, extra[:])
		switch {
		case n > 0:
			b.err = fmt.Errorf("%w: file transfer sent more than the declared %d bytes", ErrTransfer, b.size)
		case err != nil && !errors.Is(err, io.EOF):
			b.err = fmt.Errorf("%w: upload: %w", ErrTransfer, err)
		default:
			return 0, io.EOF
		}

		return 0, b.err
	}
	if left := b.size - b.read; uint64(len(p)) > left {
		p = p[:left]
	}
	n, err := b.data.Read(p)
	b.read += uint64(n) //nolint:gosec // n is not negative
	switch {
	case errors.Is(err, io.EOF) && b.read < b.size:
		b.err = fmt.Errorf("%w: file transfer ended after %d of the declared %d bytes: %w",
			ErrTransfer, b.read, b.size, io.ErrUnexpectedEOF)
	case err != nil && !errors.Is(err, io.EOF):
		b.err = fmt.Errorf("%w: upload: %w", ErrTransfer, err)
	default:
		return n, nil
	}

	return n, b.err
}

type trackedWriter struct {
	w   io.Writer
	err error
}

func (t *trackedWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil {
		t.err = err
	}

	return n, err
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit uint64
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	held := uint64(b.buf.Len()) //nolint:gosec // a length is not negative
	if held+uint64(len(p)) > b.limit {
		return 0, fmt.Errorf("%w: the download is over the %d bytes the call holds in memory", ErrTransfer, b.limit)
	}

	return b.buf.Write(p)
}

func noURL(err error) error {
	if urlErr, ok := errors.AsType[*url.Error](err); ok {
		return urlErr.Err
	}

	return err
}

var errorCodePattern = regexp.MustCompile(`<Code>([^<]{1,128})</Code>`)

func redirectRefused(what string, status int) *TransferError {
	return &TransferError{
		Status: status,
		msg:    fmt.Sprintf("the storage redirected %s with HTTP %d (redirects are not followed)", what, status),
	}
}

func storageRefused(what string, resp *http.Response) *TransferError {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyLimit))
	msg := fmt.Sprintf("the storage refused %s: HTTP %d", what, resp.StatusCode)
	var code string
	if m := errorCodePattern.FindSubmatch(body); m != nil {
		code = string(m[1])
		msg += " " + code
	}

	return &TransferError{Status: resp.StatusCode, Code: code, msg: msg}
}

func requestFailedOr(ctx context.Context, what string, failure error) error {
	ctxErr := ctx.Err()
	if ctxErr != nil {
		return fmt.Errorf("%w: %s: %w", ErrTransfer, what, ctxErr)
	}

	return failure
}

func requestFailed(ctx context.Context, what string, err error) error {
	return requestFailedOr(ctx, what, &TransferError{Err: noURL(err), msg: what + " got no answer from the storage"})
}

func brokeOff(ctx context.Context, what string, err error) error {
	return requestFailedOr(ctx, what, &TransferError{Err: noURL(err), msg: what + " broke off"})
}
