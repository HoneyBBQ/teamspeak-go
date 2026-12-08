package s3

import (
	"errors"
	"strings"

	teamspeak "github.com/honeybbq/teamspeak-go"
)

// ErrTransfer is the sentinel error wrapped by every [*TransferError] and by
// local S3 transfer failures (wrong body length, exceeding MaxSize, writer
// error, or context cancellation).
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
var ErrTransfer = errors.New("S3 file transfer")

// TransferError reports an S3 file transfer that failed: the storage answered
// a request with an HTTP error or redirect, a presigned URL failed egress
// validation, a request got no answer, or the server reported that its own
// request to the storage failed. The message names the file, never the
// presigned URL. It wraps [ErrTransfer], and Err when set.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type TransferError struct {
	// Err is why no answer came, or nil.
	Err error
	// Code is the error code in the storage's answer (NoSuchKey,
	// SignatureDoesNotMatch), "" if it sent none.
	Code string
	// msg describes the failure, without Err.
	msg string
	// Status is the HTTP status the storage answered with: 404 for a missing
	// object, 403 for an expired signature, 3xx for a refused redirect, or 0
	// when no answer came or the server reported the failure.
	Status int
}

// Error describes the failure, and why no answer came when that is known.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (e *TransferError) Error() string {
	if e.Err == nil {
		return e.msg
	}

	return e.msg + ": " + e.Err.Error()
}

// Unwrap returns [ErrTransfer], and Err when it is set.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (e *TransferError) Unwrap() []error {
	if e.Err == nil {
		return []error{ErrTransfer}
	}

	return []error{ErrTransfer, e.Err}
}

// UnsupportedError reports that the connected server does not advertise the
// "s3" capability extension. Control commands return this before sending any
// request.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
type UnsupportedError struct {
	// Family is the server generation the client reported.
	Family teamspeak.ServerFamily
	// Version is the virtualserver_version the server sent; empty before the
	// client has connected.
	Version string
	// Extensions are the extensions the server named, "s3" not among them.
	Extensions []string
}

// Error describes the server and the extensions it named.
//
// Experimental: TeamSpeak does not document S3 file transfer; this may change in a minor release.
func (e *UnsupportedError) Error() string {
	what := "an unknown server"
	if e.Family != teamspeak.ServerFamilyUnknown {
		what = e.Family.String()
	}
	if e.Version != "" {
		what += " (" + e.Version + ")"
	}
	named := "none"
	if len(e.Extensions) > 0 {
		named = strings.Join(e.Extensions, ", ")
	}

	return "S3 file transfer needs a server that names s3 among its extensions; this is " + what +
		", which names " + named
}
