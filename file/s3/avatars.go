package s3

import (
	"context"
	"crypto/md5" //nolint:gosec // the avatar's flag on the wire is its MD5, not a security use
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	teamspeak "github.com/honeybbq/teamspeak-go"
)

// AvatarPath returns the S3 channel 0 object path for uid's avatar:
// "/<teamspeak.AvatarFileName(uid)>" ("/avatar_<a-p>").
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func AvatarPath(uid teamspeak.UID) (string, error) {
	name, err := teamspeak.AvatarFileName(uid)
	if err != nil {
		return "", err
	}

	return "/" + name, nil
}

// IconPath returns the S3 channel 0 object path for an icon:
// "/icons/<teamspeak.IconFileName(id)>" ("/icons/icon_<id>").
//
// Unlike classic file transfer (which addresses "/icon_<id>"), TeamSpeak 6 S3
// servers do not rewrite channel 0 icon keys and the official TeamSpeak 6
// client stores and fetches icons under "/icons/icon_<id>".
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func IconPath(id teamspeak.IconID) string {
	return "/icons/" + teamspeak.IconFileName(id)
}

// RemoveOptions are [Files.RemoveAvatar] and [Files.RemoveIcon]'s optional
// parameters. It has no fields yet and is reserved for future extensions.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type RemoveOptions struct{}

func (f *Files) ownAvatarPath() (string, error) {
	owner, ok := f.client.(AvatarClient)
	if !ok {
		return "", fmt.Errorf("%w: this operation requires an AvatarClient", teamspeak.ErrInvalidCommand)
	}

	return AvatarPath(owner.UID())
}

func (f *Files) downloadChannel0(ctx context.Context, path string, opts TransferOptions) ([]byte, bool, error) {
	data, err := f.Download(ctx, 0, path, DownloadOptions{Transfer: opts})
	var failure *TransferError
	if errors.As(err, &failure) && failure.Status == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	return data, true, nil
}

// UploadAvatar uploads data as this client's avatar over S3 at [AvatarPath] in
// channel 0 and sets client_flag_avatar to its lower-case hex MD5. Requires
// the bound [Client] to satisfy [AvatarClient].
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) UploadAvatar(ctx context.Context, data []byte, opts TransferOptions) (string, error) {
	path, err := f.ownAvatarPath()
	if err != nil {
		return "", err
	}
	sum := md5.Sum(data) //nolint:gosec // see the import
	digest := hex.EncodeToString(sum[:])
	err = f.Upload(ctx, 0, path, data, UploadOptions{Transfer: opts})
	if err != nil {
		return "", err
	}
	err = teamspeak.NewCommands(f.client).UpdateClient(ctx, teamspeak.ClientUpdateOptions{Avatar: &digest})
	if err != nil {
		return "", err
	}

	return digest, nil
}

// DownloadAvatar returns the S3 avatar of uid from [AvatarPath] in channel 0.
// The bool is false when the storage answers HTTP 404.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) DownloadAvatar(
	ctx context.Context, uid teamspeak.UID, opts TransferOptions,
) ([]byte, bool, error) {
	path, err := AvatarPath(uid)
	if err != nil {
		return nil, false, err
	}

	return f.downloadChannel0(ctx, path, opts)
}

// RemoveAvatar deletes this client's own S3 avatar from channel 0 and clears
// client_flag_avatar. Requires the bound [Client] to satisfy [AvatarClient].
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) RemoveAvatar(ctx context.Context, _ RemoveOptions) error {
	path, err := f.ownAvatarPath()
	if err != nil {
		return err
	}
	err = f.Delete(ctx, 0, path, FileOptions{})
	if err != nil {
		return err
	}
	empty := ""

	return teamspeak.NewCommands(f.client).UpdateClient(ctx, teamspeak.ClientUpdateOptions{Avatar: &empty})
}

// UploadIcon uploads data as an S3 icon at [IconPath] ("/icons/icon_<id>") in
// channel 0 and returns its CRC-32 id (teamspeak.IconIDOf).
//
// Needs b_icon_manage and i_max_icon_filesize; when channel 0 already holds
// files (such as an avatar) and no icon has been uploaded under "/icons/" yet,
// TeamSpeak 6 also checks i_ft_directory_create_power.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) UploadIcon(ctx context.Context, data []byte, opts TransferOptions) (teamspeak.IconID, error) {
	id := teamspeak.IconIDOf(data)
	err := f.Upload(ctx, 0, IconPath(id), data, UploadOptions{Transfer: opts})
	if err != nil {
		return 0, err
	}

	return id, nil
}

// DownloadIcon returns an S3 icon's bytes from [IconPath] ("/icons/icon_<id>")
// in channel 0. The bool is false when the storage answers HTTP 404.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) DownloadIcon(ctx context.Context, id teamspeak.IconID, opts TransferOptions) ([]byte, bool, error) {
	return f.downloadChannel0(ctx, IconPath(id), opts)
}

// RemoveIcon deletes an S3 icon at [IconPath] ("/icons/icon_<id>") in channel
// 0. Needs b_icon_manage.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (f *Files) RemoveIcon(ctx context.Context, id teamspeak.IconID, _ RemoveOptions) error {
	return f.Delete(ctx, 0, IconPath(id), FileOptions{})
}
