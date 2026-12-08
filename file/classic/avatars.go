package classic

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // the avatar's name on the wire is its MD5, not a security use
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"
	"github.com/honeybbq/teamspeak-go/errcode"
)

// AvatarPath returns the classic channel 0 path under which the server stores
// uid's avatar: "/<teamspeak.AvatarFileName(uid)>".
func AvatarPath(uid teamspeak.UID) (string, error) {
	name, err := teamspeak.AvatarFileName(uid)
	if err != nil {
		return "", err
	}

	return "/" + name, nil
}

// IconPath returns the classic channel 0 path under which icons are uploaded,
// downloaded and deleted: "/<teamspeak.IconFileName(id)>" ("/icon_<id>").
func IconPath(id teamspeak.IconID) string {
	return "/" + teamspeak.IconFileName(id)
}

func (f *Files) uploadChannel0(
	ctx context.Context, name, stored string, data []byte, opts TransferOptions,
) error {
	merged := mergeTransfer(f.opts.Transfer, opts)
	host, err := f.resolveHost(merged.Host)
	if err != nil {
		return err
	}

	info, err := f.InitUpload(ctx, 0, name, uint64(len(data)), InitUploadOptions{Overwrite: true})
	if err != nil {
		return err
	}
	negotiated := time.Now()
	err = UploadData(ctx, host, info, bytes.NewReader(data), merged)
	if err != nil {
		f.stopIfNeverDialled(ctx, info.ServerFileTransferID, negotiated, err)

		return err
	}

	return f.verifyStored(ctx, 0, stored, uint64(len(data)), "")
}

func (f *Files) downloadChannel0(
	ctx context.Context, name string, opts TransferOptions,
) ([]byte, bool, error) {
	merged := mergeTransfer(f.opts.Transfer, opts)
	host, err := f.resolveHost(merged.Host)
	if err != nil {
		return nil, false, err
	}

	info, err := f.InitDownload(ctx, 0, name, InitDownloadOptions{})
	if errors.Is(err, errcode.FileNotFound) || errors.Is(err, errcode.FileInvalidPath) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	limit := f.downloadLimit(0)
	wanted, err := bytesToMove(info.Size, info.SeekPosition)
	if err != nil {
		return nil, false, err
	}
	if wanted > limit {
		_ = f.Stop(context.WithoutCancel(ctx), info.ServerFileTransferID, StopOptions{})

		return nil, false, fmt.Errorf("%w: %s is %d bytes, over the %d the call holds in memory",
			ErrTransfer, name, wanted, limit)
	}

	var buf bytes.Buffer
	if wanted <= math.MaxInt32 {
		buf.Grow(int(wanted))
	}
	negotiated := time.Now()
	err = DownloadData(ctx, host, info, &buf, merged)
	if err != nil {
		f.stopIfNeverDialled(ctx, info.ServerFileTransferID, negotiated, err)

		return nil, false, err
	}

	return buf.Bytes(), true, nil
}

// UploadAvatar uploads data as this client's avatar and sets
// client_flag_avatar to its MD5, returning the lower-case hex MD5.
//
// Requires the bound [Client] to satisfy [AvatarClient] (such as
// *client.Client); otherwise it fails with teamspeak.ErrInvalidCommand before
// sending any command.
func (f *Files) UploadAvatar(ctx context.Context, data []byte, opts TransferOptions) (string, error) {
	owner, ok := f.client.(AvatarClient)
	if !ok {
		return "", fmt.Errorf("%w: uploading an avatar requires an AvatarClient", teamspeak.ErrInvalidCommand)
	}
	sum := md5.Sum(data) //nolint:gosec // see the import
	digest := hex.EncodeToString(sum[:])
	stored, err := AvatarPath(owner.UID())
	if err != nil {
		return "", err
	}
	err = f.uploadChannel0(ctx, "/avatar_"+digest, stored, data, opts)
	if err != nil {
		return "", err
	}
	err = teamspeak.NewCommands(f.client).UpdateClient(ctx, teamspeak.ClientUpdateOptions{Avatar: &digest})
	if err != nil {
		return "", err
	}

	return digest, nil
}

// DownloadAvatar returns the classic avatar of the client with this unique
// identifier. The bool is false when the server has none for it (error 2051 on
// TeamSpeak 6, 2054 on TeamSpeak 3).
func (f *Files) DownloadAvatar(
	ctx context.Context, uid teamspeak.UID, opts TransferOptions,
) ([]byte, bool, error) {
	path, err := AvatarPath(uid)
	if err != nil {
		return nil, false, err
	}

	return f.downloadChannel0(ctx, path, opts)
}

// RemoveAvatar deletes this connection's own classic avatar (ftdeletefile cid=0
// name=/avatar_), clearing client_flag_avatar. It reports whether an avatar was
// removed; false means there was none (error 2054).
func (f *Files) RemoveAvatar(ctx context.Context) (bool, error) {
	err := f.Delete(ctx, 0, []string{"/avatar_"}, FileOptions{})
	if errors.Is(err, errcode.FileInvalidPath) {
		return false, nil
	}

	return err == nil, err
}

// UploadIcon uploads data as a classic icon in channel 0 and returns its
// CRC-32 id (teamspeak.IconIDOf). Pass the id to SetChannelIcon,
// SetServerGroupIcon, SetChannelGroupIcon, SetClientIcon or SetServerIcon.
//
// Needs b_icon_manage (error 2568 without it). Over i_max_icon_filesize the
// server refuses negotiation with errcode.PermissionInvalidSize (2565).
func (f *Files) UploadIcon(ctx context.Context, data []byte, opts TransferOptions) (teamspeak.IconID, error) {
	id := teamspeak.IconIDOf(data)
	path := IconPath(id)
	err := f.uploadChannel0(ctx, path, path, data, opts)
	if err != nil {
		return 0, err
	}

	return id, nil
}

// DownloadIcon returns a classic icon's bytes. The bool is false when the
// server has no file for the id.
func (f *Files) DownloadIcon(ctx context.Context, id teamspeak.IconID, opts TransferOptions) ([]byte, bool, error) {
	return f.downloadChannel0(ctx, IconPath(id), opts)
}

// RemoveIcon deletes a classic icon's file (ftdeletefile cid=0 name=/icon_<id>).
// Needs b_icon_manage. A record that still names the icon keeps naming it.
func (f *Files) RemoveIcon(ctx context.Context, id teamspeak.IconID) error {
	return f.Delete(ctx, 0, []string{IconPath(id)}, FileOptions{})
}
