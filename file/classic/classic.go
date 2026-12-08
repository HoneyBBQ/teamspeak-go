package classic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/internal/ftdial"
	"github.com/honeybbq/teamspeak-go/internal/request"
)

// ErrTransfer reports a classic file transfer that failed: dialling the
// transfer port, sending the key, moving the data, or verifying the stored
// file. errors.Is matches it, and the underlying error is wrapped too, so
// errors.Is(err, context.Canceled) holds for a transfer ctx ended, as does
// os.ErrDeadlineExceeded for one that went idle.
var ErrTransfer = errors.New("file transfer")

// ClientTransferID is the id the client gives a file transfer it negotiates
// (clientftfid). The server echoes it back, which is how the answer is matched
// to the request.
type ClientTransferID uint16

// ServerTransferID is the id the server gives a file transfer (serverftfid);
// [Files.Stop] takes it.
type ServerTransferID uint16

// Client is the narrow contract a TeamSpeak connection satisfies for classic
// file transfer control commands. Both *client.Client and *serverquery.Client
// implement it.
type Client interface {
	teamspeak.Executor
}

// HostClient is a [Client] that knows the resolved peer host of its active
// connection. Both *client.Client and *serverquery.Client implement it.
type HostClient interface {
	Client
	// RemoteHost returns the bare host (no port, no IPv6 brackets) of the
	// active connection, or "" when disconnected or unknown (such as WebQuery).
	RemoteHost() string
}

// AvatarClient is a [HostClient] representing a voice client with an identity
// unique identifier, required by [Files.UploadAvatar]. *client.Client
// implements it; *serverquery.Client does not.
type AvatarClient interface {
	HostClient
	// UID returns this client's unique identifier for the connected server.
	UID() teamspeak.UID
}

// Options configure a [Files] handle created by [New]. The zero value dials
// directly using the client's [HostClient.RemoteHost] and a 64 MiB default
// download limit.
type Options struct {
	// Transfer holds default transport settings (Dialer, Trace, Host,
	// IdleTimeout) applied to every transfer through this handle unless
	// overridden per call.
	Transfer TransferOptions
	// MaxSize is the default maximum number of bytes [Files.Download] holds in
	// memory when [DownloadOptions.MaxSize] is zero. Zero means 64 MiB.
	MaxSize uint64
}

// Files runs classic file transfer commands and data transfers over a bound
// TeamSpeak [Client]. Create one with [New].
type Files struct {
	client Client
	opts   Options
}

// New returns a classic file transfer handle bound to c with defaults opts.
// It panics if c is nil.
func New(c Client, opts Options) *Files {
	if c == nil {
		panic("classic: New needs a Client")
	}

	return &Files{client: c, opts: opts}
}

// nextClientTransferID allocates unique non-zero clientftfid values across all
// handles so concurrent negotiations on one connection never collide.
var nextClientTransferID atomic.Uint32

func allocateTransferID() uint64 {
	for {
		id := uint64(nextClientTransferID.Add(1) % 65536)
		if id != 0 {
			return id
		}
	}
}

// UploadInfo represents the credentials returned when an upload is negotiated.
//
// String, GoString and LogValue redact FileTransferKey so the value can reach
// fmt and log/slog safely. encoding/json preserves it for persistence.
type UploadInfo struct {
	// FileTransferKey is the key that authorizes the transfer on the file
	// transfer port (ftkey).
	FileTransferKey string
	// Size is the file's whole size in bytes, as the negotiation declared it.
	Size uint64
	// SeekPosition is where the upload continues from, in bytes: 0 for a new
	// file, and with Resume the size of the partial file the server holds
	// (seekpos). The data to send is the file from here on.
	SeekPosition uint64
	// ClientFileTransferID is the id the client chose for the transfer
	// (clientftfid).
	ClientFileTransferID ClientTransferID
	// ServerFileTransferID is the id the server assigned (serverftfid).
	ServerFileTransferID ServerTransferID
	// Port is the file transfer port to connect to (port), on the host the
	// connection to the server uses.
	Port uint16
}

// String describes the negotiation without its key.
func (i UploadInfo) String() string {
	return fmt.Sprintf(
		"{Port:%d Size:%d SeekPosition:%d ClientFileTransferID:%d ServerFileTransferID:%d FileTransferKey:redacted}",
		i.Port, i.Size, i.SeekPosition, i.ClientFileTransferID, i.ServerFileTransferID)
}

// GoString is String, so %#v redacts too.
func (i UploadInfo) GoString() string { return i.String() }

// LogValue describes the negotiation to log/slog without its key.
func (i UploadInfo) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("port", uint64(i.Port)),
		slog.Uint64("size", i.Size),
		slog.Uint64("seek_position", i.SeekPosition),
		slog.Uint64("client_file_transfer_id", uint64(i.ClientFileTransferID)),
		slog.Uint64("server_file_transfer_id", uint64(i.ServerFileTransferID)),
		slog.String("file_transfer_key", "redacted"),
	)
}

// DownloadInfo represents the credentials returned when a download is negotiated.
//
// String, GoString and LogValue redact FileTransferKey so the value can reach
// fmt and log/slog safely. encoding/json preserves it for persistence.
type DownloadInfo struct {
	// FileTransferKey is the key that authorizes the transfer on the file
	// transfer port (ftkey).
	FileTransferKey string
	// Size is the file's whole size in bytes (size), whatever SeekPosition is.
	Size uint64
	// SeekPosition is where the download starts from, in bytes, as it was
	// asked for: the server sends the file from here to its end, Size less
	// this many bytes.
	SeekPosition uint64
	// ClientFileTransferID is the id the client chose for the transfer
	// (clientftfid).
	ClientFileTransferID ClientTransferID
	// ServerFileTransferID is the id the server assigned (serverftfid).
	ServerFileTransferID ServerTransferID
	// Port is the file transfer port to connect to (port), on the host the
	// connection to the server uses.
	Port uint16
}

// String describes the negotiation without its key.
func (i DownloadInfo) String() string {
	return fmt.Sprintf(
		"{Port:%d Size:%d SeekPosition:%d ClientFileTransferID:%d ServerFileTransferID:%d FileTransferKey:redacted}",
		i.Port, i.Size, i.SeekPosition, i.ClientFileTransferID, i.ServerFileTransferID)
}

// GoString is String, so %#v redacts too.
func (i DownloadInfo) GoString() string { return i.String() }

// LogValue describes the negotiation to log/slog without its key.
func (i DownloadInfo) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("port", uint64(i.Port)),
		slog.Uint64("size", i.Size),
		slog.Uint64("seek_position", i.SeekPosition),
		slog.Uint64("client_file_transfer_id", uint64(i.ClientFileTransferID)),
		slog.Uint64("server_file_transfer_id", uint64(i.ServerFileTransferID)),
		slog.String("file_transfer_key", "redacted"),
	)
}

// FileOptions are the optional parameters of the file commands that take only
// a channel password.
type FileOptions struct {
	// Password is the channel's password, "" for none.
	Password string
}

// Entry is one entry of a directory listing.
type Entry struct {
	// Modified is when the entry was last changed (datetime).
	Modified time.Time
	// Name is the entry's name, without its directory (name).
	Name string
	// Size is the file's size in bytes (size); 0 for a directory.
	Size uint64
	// IsDirectory reports a directory. The listing sends type=0 for a
	// directory and type=1 for a file; GetInfo's answer carries no type, so
	// there it is always false.
	IsDirectory bool
}

// TreeEntry is one entry of a recursive listing.
type TreeEntry struct { //nolint:govet // embedded field must precede regular fields
	Entry

	// Path is the entry's full path from the channel's top, such as
	// "/docs/inner/a.txt".
	Path string
}

// RenameOptions describe a move, optionally into another channel.
type RenameOptions struct {
	// Password is the source channel's password, "" for none.
	Password string
	// TargetChannelPassword is the target channel's password, "" for none.
	TargetChannelPassword string
	// TargetChannelID moves the file into another channel's file area; 0
	// keeps it in the same channel.
	TargetChannelID teamspeak.ChannelID
}

// StopOptions are [Files.Stop]'s optional parameters.
type StopOptions struct {
	// RemovePartialFile deletes what was transferred so far, which is usually
	// what you want after a failed upload.
	RemovePartialFile bool
}

// ActiveTransfer is a file transfer in progress.
type ActiveTransfer struct {
	_ [0]func()

	// Path is the directory the file is in (path).
	Path string
	// Name is the file's name (name).
	Name string
	// Sender is the transfer's sender, as the server names it (sender).
	Sender string
	// Size is the file's size in bytes (size).
	Size uint64
	// SizeDone is how many bytes have been transferred (sizedone).
	SizeDone uint64
	// Runtime is how long the transfer has been running, reported in whole
	// seconds.
	Runtime time.Duration
	// Status is the transfer's state as the server reports it (status). The
	// server's values are not documented, so it is the number sent.
	Status int
	// CurrentSpeed is the current speed in bytes per second.
	CurrentSpeed float32
	// AverageSpeed is the average speed since the transfer began
	// (average_speed), in bytes per second.
	AverageSpeed float32
	// ClientFileTransferID is the id the transferring client chose
	// (clientftfid).
	ClientFileTransferID ClientTransferID
	// ServerFileTransferID is the id the server assigned (serverftfid).
	ServerFileTransferID ServerTransferID
	// ClientID is the client transferring the file (clid).
	ClientID teamspeak.ClientID
}

// InitUploadOptions are [Files.InitUpload]'s optional parameters.
type InitUploadOptions struct {
	// Password is the channel's password, "" for none.
	Password string
	// Overwrite replaces a file of the same name, which the server otherwise
	// refuses.
	Overwrite bool
	// Resume continues an earlier, interrupted upload of the same file. The
	// server keeps what the interrupted upload had received, and the answer's
	// SeekPosition says how much that is: send the file from there.
	Resume bool
}

// InitDownloadOptions are [Files.InitDownload]'s optional parameters.
type InitDownloadOptions struct {
	// Password is the channel's password, "" for none.
	Password string
	// SeekPosition is the byte offset to start from, to resume a download; 0
	// is the start of the file. The answer's Size stays the whole file's, and
	// the bytes sent are those from here to the end.
	SeekPosition uint64
}

// UploadOptions are [Files.Upload]'s optional parameters.
type UploadOptions struct {
	// Password is the channel's password, "" for none.
	Password string
	// Transfer configures the connection that carries the bytes: the dialer,
	// host override, idle timeout and trace. Unset fields inherit from [New]'s
	// [Options.Transfer].
	Transfer TransferOptions
	// Overwrite replaces a file of the same name, which the server otherwise
	// refuses. It cannot go with Resume.
	Overwrite bool
	// Resume continues an interrupted upload of the same file. data is still
	// the whole file: the server says how much of the file it already holds,
	// and only the rest is sent.
	Resume bool
}

// DownloadOptions are [Files.Download]'s optional parameters.
type DownloadOptions struct {
	// Password is the channel's password, "" for none.
	Password string
	// Transfer configures the connection that carries the bytes. Unset fields
	// inherit from [New]'s [Options.Transfer].
	Transfer TransferOptions
	// SeekPosition starts the download there: the bytes are the file's from
	// that offset to its end, which is how to resume a partial download.
	SeekPosition uint64
	// MaxSize is the most bytes Download will hold in memory. Zero falls back
	// to [Options.MaxSize], and if that is also zero, 64 MiB.
	MaxSize uint64
}

// RecursiveOptions are [Files.ListRecursive]'s optional parameters.
type RecursiveOptions struct {
	// Password is the channel's password, "" for none.
	Password string
	// MaxDepth bounds how deep the listing goes, counted as find's -maxdepth
	// counts: 1 lists only the entries of the path itself, 2 adds the entries
	// of its directories, and so on. Zero is the default, 16; a negative value
	// is refused with teamspeak.ErrInvalidCommand.
	MaxDepth int
}

const (
	// defaultDownloadLimit is the maximum bytes Download holds in memory when
	// both DownloadOptions.MaxSize and Options.MaxSize are zero.
	defaultDownloadLimit = 64 << 20
	// defaultMaxDepth is how far ListRecursive goes down unless told otherwise.
	defaultMaxDepth = 16
	// Timestamps above these are not seconds: TS6 sends ftgetfilelist datetime
	// in milliseconds and ftgetfileinfo in nanoseconds, while TS3 sends seconds.
	maxUnixSeconds = 1e11
	maxUnixMillis  = 1e14
	maxUnixMicros  = 1e17
)

// List returns the directory listing for one path in a channel's file area.
func (f *Files) List(
	ctx context.Context, channelID teamspeak.ChannelID, path string, opts FileOptions,
) ([]Entry, error) {
	rows, err := f.list(ctx, "ftgetfilelist", [][2]string{
		{"cid", strconv.FormatUint(uint64(channelID), 10)},
		{"path", asPath(path)},
		{"cpw", opts.Password},
	}, []string{"cpw"})
	if err != nil {
		return nil, err
	}

	out := make([]Entry, 0, len(rows))
	for _, row := range rows {
		out = append(out, parseEntry(row))
	}

	return out, nil
}

// GetInfo returns the size and timestamp of one file.
func (f *Files) GetInfo(
	ctx context.Context, channelID teamspeak.ChannelID, path string, opts FileOptions,
) (Entry, error) {
	row, err := f.queryRow(ctx, "ftgetfileinfo", "", [][2]string{
		{"cid", strconv.FormatUint(uint64(channelID), 10)},
		{"name", asPath(path)},
		{"cpw", opts.Password},
	}, []string{"cpw"})
	if err != nil {
		return Entry{}, err
	}

	return parseEntry(row), nil
}

// Delete removes one or more files in one command; deleting none does nothing.
func (f *Files) Delete(ctx context.Context, channelID teamspeak.ChannelID, paths []string, opts FileOptions) error {
	if len(paths) == 0 {
		return nil
	}

	names := make([]string, 0, len(paths))
	for _, path := range paths {
		names = append(names, asPath(path))
	}

	raw := request.NewListWithParams("ftdeletefile", [][2]string{
		{"cid", strconv.FormatUint(uint64(channelID), 10)},
		{"cpw", opts.Password},
	}, []string{"cpw"}, "name", names)
	req := raw.(teamspeak.Request) //nolint:forcetypeassert // NewListWithParams returns a Request
	_, err := f.client.Send(ctx, req)

	return err
}

// CreateDirectory creates a directory. The parent must exist: a path under a
// missing one is refused with 2052, "file input/output error", on TeamSpeak 3
// and 6.
func (f *Files) CreateDirectory(
	ctx context.Context, channelID teamspeak.ChannelID, dirname string, opts FileOptions,
) error {
	return f.exec(ctx, "ftcreatedir", [][2]string{
		{"cid", strconv.FormatUint(uint64(channelID), 10)},
		{"dirname", asPath(dirname)},
		{"cpw", opts.Password},
	}, []string{"cpw"})
}

// Rename renames or moves a file, optionally into another channel.
func (f *Files) Rename(
	ctx context.Context, channelID teamspeak.ChannelID, oldName, newName string, opts RenameOptions,
) error {
	params := [][2]string{
		{"cid", strconv.FormatUint(uint64(channelID), 10)},
		{"oldname", asPath(oldName)},
		{"newname", asPath(newName)},
		{"cpw", opts.Password},
	}
	if opts.TargetChannelID != 0 {
		params = append(params,
			[2]string{"tcid", strconv.FormatUint(uint64(opts.TargetChannelID), 10)},
			[2]string{"tcpw", opts.TargetChannelPassword})
	}

	return f.exec(ctx, "ftrenamefile", params, []string{"cpw", "tcpw"})
}

// Stop cancels a running transfer.
//
// Stop only your own active transfers: TeamSpeak 6 crashes on an ftstop for a
// transfer that does not exist or has already expired (about 10 seconds after
// negotiation if never dialled).
func (f *Files) Stop(ctx context.Context, serverFileTransferID ServerTransferID, opts StopOptions) error {
	return f.exec(ctx, "ftstop", [][2]string{
		{"serverftfid", strconv.FormatUint(uint64(serverFileTransferID), 10)},
		{"delete", boolStr(opts.RemovePartialFile)},
	}, nil)
}

// ListActive returns file transfers currently in progress. Requires the
// file-transfer-info permission.
func (f *Files) ListActive(ctx context.Context) ([]ActiveTransfer, error) {
	rows, err := f.list(ctx, "ftlist", nil, nil)
	if err != nil {
		return nil, err
	}

	out := make([]ActiveTransfer, 0, len(rows))
	for _, row := range rows {
		out = append(out, ActiveTransfer{
			ClientID:             teamspeak.ClientID(fieldUint16(row, "clid")),
			Path:                 row["path"],
			Name:                 row["name"],
			Size:                 fieldUint(row, "size"),
			SizeDone:             fieldUint(row, "sizedone"),
			ClientFileTransferID: ClientTransferID(fieldUint16(row, "clientftfid")),
			ServerFileTransferID: ServerTransferID(fieldUint16(row, "serverftfid")),
			Sender:               row["sender"],
			Status:               fieldEnum(row, "status"),
			CurrentSpeed:         fieldFloat32(row, "current_speed"),
			AverageSpeed:         fieldFloat32(row, "average_speed"),
			Runtime:              fieldDuration(row, "runtime", time.Second),
		})
	}

	return out, nil
}

// InitUpload negotiates an upload and returns the key and port to dial.
// Pass the result to [Files.UploadData] or [UploadData] to send the bytes.
func (f *Files) InitUpload(
	ctx context.Context, channelID teamspeak.ChannelID, path string, size uint64, opts InitUploadOptions,
) (*UploadInfo, error) {
	row, err := f.transferRow(ctx, "ftinitupload", [][2]string{
		{"clientftfid", strconv.FormatUint(allocateTransferID(), 10)},
		{"name", asPath(path)},
		{"cid", strconv.FormatUint(uint64(channelID), 10)},
		{"cpw", opts.Password},
		{"size", strconv.FormatUint(size, 10)},
		{"overwrite", boolStr(opts.Overwrite)},
		{"resume", boolStr(opts.Resume)},
		// proto is required: omitting it fails the whole call with 1539.
		{"proto", "0"},
	})
	if err != nil {
		return nil, err
	}
	port, err := transferPort(row)
	if err != nil {
		return nil, err
	}

	return &UploadInfo{
		FileTransferKey:      row["ftkey"],
		Port:                 port,
		Size:                 size,
		SeekPosition:         fieldUint(row, "seekpos"),
		ClientFileTransferID: ClientTransferID(fieldUint16(row, "clientftfid")),
		ServerFileTransferID: ServerTransferID(fieldUint16(row, "serverftfid")),
	}, nil
}

// InitDownload negotiates a download and returns the key, port and size to
// dial. Pass the result to [Files.DownloadData] or [DownloadData].
func (f *Files) InitDownload(
	ctx context.Context, channelID teamspeak.ChannelID, path string, opts InitDownloadOptions,
) (*DownloadInfo, error) {
	row, err := f.transferRow(ctx, "ftinitdownload", [][2]string{
		{"clientftfid", strconv.FormatUint(allocateTransferID(), 10)},
		{"name", asPath(path)},
		{"cid", strconv.FormatUint(uint64(channelID), 10)},
		{"cpw", opts.Password},
		{"seekpos", strconv.FormatUint(opts.SeekPosition, 10)},
		{"proto", "0"},
	})
	if err != nil {
		return nil, err
	}
	port, err := transferPort(row)
	if err != nil {
		return nil, err
	}

	return &DownloadInfo{
		FileTransferKey:      row["ftkey"],
		Port:                 port,
		Size:                 fieldUint(row, "size"),
		SeekPosition:         opts.SeekPosition,
		ClientFileTransferID: ClientTransferID(fieldUint16(row, "clientftfid")),
		ServerFileTransferID: ServerTransferID(fieldUint16(row, "serverftfid")),
	}, nil
}

// UploadData sends a negotiated upload's bytes using this handle's resolved
// host and bound transport defaults merged with opts.
func (f *Files) UploadData(ctx context.Context, info *UploadInfo, data io.Reader, opts TransferOptions) error {
	merged := mergeTransfer(f.opts.Transfer, opts)
	host, err := f.resolveHost(merged.Host)
	if err != nil {
		return err
	}

	return UploadData(ctx, host, info, data, merged)
}

// DownloadData receives a negotiated download's bytes into dest using this
// handle's resolved host and bound transport defaults merged with opts.
func (f *Files) DownloadData(ctx context.Context, info *DownloadInfo, dest io.Writer, opts TransferOptions) error {
	merged := mergeTransfer(f.opts.Transfer, opts)
	host, err := f.resolveHost(merged.Host)
	if err != nil {
		return err
	}

	return DownloadData(ctx, host, info, dest, merged)
}

// Upload uploads data as one file in one call: it resolves the host,
// negotiates with [Files.InitUpload], sends the bytes with [UploadData], and
// verifies the stored size with [Files.GetInfo].
func (f *Files) Upload(
	ctx context.Context, channelID teamspeak.ChannelID, path string, data []byte, opts UploadOptions,
) error {
	merged := mergeTransfer(f.opts.Transfer, opts.Transfer)
	host, err := f.resolveHost(merged.Host)
	if err != nil {
		return err
	}

	info, err := f.InitUpload(ctx, channelID, path, uint64(len(data)), InitUploadOptions{
		Password:  opts.Password,
		Overwrite: opts.Overwrite,
		Resume:    opts.Resume,
	})
	if err != nil {
		return err
	}
	rest := data
	if info.SeekPosition <= uint64(len(data)) {
		rest = data[info.SeekPosition:]
	}

	negotiated := time.Now()
	err = UploadData(ctx, host, info, bytes.NewReader(rest), merged)
	if err != nil {
		f.stopIfNeverDialled(ctx, info.ServerFileTransferID, negotiated, err)

		return err
	}

	return f.verifyStored(ctx, channelID, path, uint64(len(data)), opts.Password)
}

// Download downloads one file into memory in one call: it resolves the host,
// negotiates with [Files.InitDownload], enforces MaxSize before dialling, and
// receives the bytes with [DownloadData].
func (f *Files) Download(
	ctx context.Context, channelID teamspeak.ChannelID, path string, opts DownloadOptions,
) ([]byte, error) {
	merged := mergeTransfer(f.opts.Transfer, opts.Transfer)
	host, err := f.resolveHost(merged.Host)
	if err != nil {
		return nil, err
	}

	info, err := f.InitDownload(ctx, channelID, path, InitDownloadOptions{
		Password:     opts.Password,
		SeekPosition: opts.SeekPosition,
	})
	if err != nil {
		return nil, err
	}
	limit := f.downloadLimit(opts.MaxSize)
	wanted, err := bytesToMove(info.Size, info.SeekPosition)
	if err != nil {
		return nil, err
	}
	if wanted > limit {
		_ = f.Stop(context.WithoutCancel(ctx), info.ServerFileTransferID, StopOptions{})

		return nil, fmt.Errorf("%w: %s is %d bytes from %d, over the %d the call holds in memory",
			ErrTransfer, path, wanted, info.SeekPosition, limit)
	}

	var buf bytes.Buffer
	if wanted <= math.MaxInt32 {
		buf.Grow(int(wanted))
	}
	negotiated := time.Now()
	err = DownloadData(ctx, host, info, &buf, merged)
	if err != nil {
		f.stopIfNeverDialled(ctx, info.ServerFileTransferID, negotiated, err)

		return nil, err
	}

	return buf.Bytes(), nil
}

// ListRecursive lists a directory of a channel's file area and every directory
// under it, up to MaxDepth levels (16 by default).
func (f *Files) ListRecursive(
	ctx context.Context, channelID teamspeak.ChannelID, path string, opts RecursiveOptions,
) ([]TreeEntry, error) {
	if opts.MaxDepth < 0 {
		return nil, fmt.Errorf("%w: a negative depth", teamspeak.ErrInvalidCommand)
	}
	if opts.MaxDepth == 0 {
		opts.MaxDepth = defaultMaxDepth
	}
	var out []TreeEntry

	return out, f.walkFiles(ctx, channelID, asPath(path), 1, opts, &out)
}

func (f *Files) walkFiles(
	ctx context.Context, channelID teamspeak.ChannelID, dir string, depth int, opts RecursiveOptions, out *[]TreeEntry,
) error {
	entries, err := f.List(ctx, channelID, dir, FileOptions{Password: opts.Password})
	if err != nil {
		return err
	}
	prefix := strings.TrimSuffix(dir, "/") + "/"
	for _, entry := range entries {
		full := prefix + entry.Name
		*out = append(*out, TreeEntry{Path: full, Entry: entry})
		if entry.IsDirectory && depth < opts.MaxDepth {
			err = f.walkFiles(ctx, channelID, full, depth+1, opts, out)
			if err != nil {
				return err
			}
		}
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

func (f *Files) resolveHost(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if f.opts.Transfer.Host != "" {
		return f.opts.Transfer.Host, nil
	}
	if hc, ok := f.client.(HostClient); ok {
		if host := hc.RemoteHost(); host != "" {
			return host, nil
		}
	}

	return "", fmt.Errorf(
		"%w: no file transfer host (connect a HostClient or set TransferOptions.Host)", ErrTransfer)
}

func mergeTransfer(base, override TransferOptions) TransferOptions {
	merged := base
	if override.Dialer != nil {
		merged.Dialer = override.Dialer
	}
	if override.Trace != nil {
		merged.Trace = override.Trace
	}
	if override.Host != "" {
		merged.Host = override.Host
	}
	if override.IdleTimeout != 0 {
		merged.IdleTimeout = override.IdleTimeout
	}

	return merged
}

func (f *Files) stopIfNeverDialled(ctx context.Context, id ServerTransferID, negotiated time.Time, err error) {
	if !ftdial.ShouldStop(err, negotiated) {
		return
	}
	_ = f.Stop(context.WithoutCancel(ctx), id, StopOptions{})
}

func (f *Files) verifyStored(
	ctx context.Context, channelID teamspeak.ChannelID, path string, size uint64, password string,
) error {
	info, err := f.GetInfo(ctx, channelID, path, FileOptions{Password: password})
	switch {
	case errors.Is(err, errcode.PermissionsClientInsufficient):
		return nil
	case errors.Is(err, errcode.FileNotFound), errors.Is(err, errcode.FileIOError):
		return fmt.Errorf("%w: the server closed the upload but has no file %s: %w", ErrTransfer, path, err)
	case err != nil:
		return err
	case info.Size != size:
		return fmt.Errorf("%w: the server closed the upload but holds %d of the %d bytes of %s",
			ErrTransfer, info.Size, size, path)
	}

	return nil
}

func (f *Files) send(
	ctx context.Context, command string, params [][2]string, passwords []string,
) ([]map[string]string, error) {
	raw := request.NewRowed(command, params, passwords, nil)
	req := raw.(teamspeak.Request) //nolint:forcetypeassert // NewRowed returns a Request

	return f.client.Send(ctx, req)
}

func (f *Files) exec(ctx context.Context, command string, params [][2]string, passwords []string) error {
	_, err := f.send(ctx, command, params, passwords)

	return err
}

func (f *Files) list(
	ctx context.Context, command string, params [][2]string, passwords []string,
) ([]map[string]string, error) {
	rows, err := f.send(ctx, command, params, passwords)
	if errors.Is(err, errcode.DatabaseEmptyResult) {
		return nil, nil
	}

	return rows, err
}

func (f *Files) queryRow(
	ctx context.Context, command, key string, params [][2]string, passwords []string,
) (map[string]string, error) {
	rows, err := f.send(ctx, command, params, passwords)
	if err != nil {
		return nil, err
	}

	return requireRow(rows, command, key)
}

func (f *Files) transferRow(ctx context.Context, command string, params [][2]string) (map[string]string, error) {
	rows, err := f.send(ctx, command, params, []string{"cpw"})
	if err != nil {
		return nil, err
	}
	err = transferRefusal(rows)
	if err != nil {
		return nil, err
	}

	return requireRow(rows, command, "ftkey")
}

func requireRow(rows []map[string]string, command, key string) (map[string]string, error) {
	if len(rows) == 0 || (key != "" && rows[0][key] == "") {
		return nil, fmt.Errorf("%w: %s", teamspeak.ErrNoData, command)
	}

	return rows[0], nil
}

// transferRefusal extracts the refusal a ServerQuery negotiation reports inside
// a successful answer row (error id=0 with status=2058 and no ftkey).
func transferRefusal(rows []map[string]string) error {
	if len(rows) == 0 || rows[0]["ftkey"] != "" {
		return nil
	}
	status, err := strconv.ParseUint(rows[0]["status"], 10, 32)
	if err == nil && status != 0 {
		return &teamspeak.ServerError{Code: errcode.Code(status), Message: rows[0]["msg"]}
	}

	return nil
}

func transferPort(row map[string]string) (uint16, error) {
	port := fieldUint(row, "port")
	if port < 1 || port > math.MaxUint16 {
		return 0, fmt.Errorf("%w: the server named the file transfer port %q, not 1 to 65535",
			ErrTransfer, row["port"])
	}

	return uint16(port), nil
}

func parseEntry(row map[string]string) Entry {
	return Entry{
		Name:        row["name"],
		Size:        fieldUint(row, "size"),
		Modified:    fieldTime(row, "datetime"),
		IsDirectory: row["type"] == "0",
	}
}

func asPath(path string) string {
	if path == "" || path[0] != '/' {
		return "/" + path
	}

	return path
}

func boolStr(v bool) string {
	if v {
		return "1"
	}

	return "0"
}

func fieldUint(row map[string]string, key string) uint64 {
	raw := row[key]
	if raw == "" {
		return 0
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0
	}

	return value
}

func fieldUint16(row map[string]string, key string) uint16 {
	value := fieldUint(row, key)
	if value > math.MaxUint16 {
		return math.MaxUint16
	}

	return uint16(value)
}

func fieldInt(row map[string]string, key string) int64 {
	raw := row[key]
	if raw == "" {
		return 0
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0
	}

	return value
}

func fieldEnum(row map[string]string, key string) int {
	value := fieldInt(row, key)
	if value > math.MaxInt32 {
		return math.MaxInt32
	}
	if value < math.MinInt32 {
		return math.MinInt32
	}

	return int(value)
}

func fieldFloat32(row map[string]string, key string) float32 {
	value, err := strconv.ParseFloat(row[key], 32)
	if err != nil {
		return 0
	}

	return float32(value)
}

func fieldTime(row map[string]string, key string) time.Time {
	value := fieldInt(row, key)
	switch {
	case value <= 0:
		return time.Time{}
	case value < maxUnixSeconds:
		return time.Unix(value, 0)
	case value < maxUnixMillis:
		return time.UnixMilli(value)
	case value < maxUnixMicros:
		return time.UnixMicro(value)
	default:
		return time.Unix(0, value)
	}
}

func fieldDuration(row map[string]string, key string, unit time.Duration) time.Duration {
	value := fieldUint(row, key)
	if value > math.MaxInt64 {
		return time.Duration(math.MaxInt64)
	}
	count := int64(value)
	if count > math.MaxInt64/int64(unit) {
		return time.Duration(math.MaxInt64)
	}

	return time.Duration(count) * unit
}
