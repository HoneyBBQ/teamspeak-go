package request

import "slices"

// Correlation describes a voice-protocol command answer that arrives matched
// on an echoed request field wherever it falls against the command's error
// line.
type Correlation struct {
	// Key is the request parameter the answer echoes back (for example
	// "clientftfid", "clid" or "return_code").
	Key string
	// Failure is a notification that reports failure rather than data. Its
	// status is an ordinary server error id.
	Failure string
	// Notifications are the notification names that answer the command,
	// including Failure.
	Notifications []string
	// EndsCommand reports that the answer ends the command with no error line
	// following it. An error still ends the command when the server refuses it.
	EndsCommand bool
}

// ResponseSpec describes how the TeamSpeak voice protocol delivers one
// command's response rows when they arrive as named notifications rather than
// plain nameless rows.
//
// Stable voice commands live in client's response table; experimental protocol
// packages (file/s3, stream) attach their own ResponseSpecs to requests via
// WithResponse so the stable client package carries no undocumented command
// names.
type ResponseSpec struct {
	// Correlated is set for answers matched on a request field wherever they
	// fall against the error.
	Correlated *Correlation
	// Notifications carry the data and are sent before the command's error.
	Notifications []string
	// OwnRowsOnly keeps only rows whose invokerid is the client itself.
	OwnRowsOnly bool
}

// Declares reports whether the spec names notification as an answer, before or
// after the error.
func (s *ResponseSpec) Declares(notification string) bool {
	if s == nil {
		return false
	}
	if slices.Contains(s.Notifications, notification) {
		return true
	}

	return s.Correlated != nil && slices.Contains(s.Correlated.Notifications, notification)
}

// IsInline reports whether notification is one of the answers sent before the
// error.
func (s *ResponseSpec) IsInline(notification string) bool {
	return s != nil && slices.Contains(s.Notifications, notification)
}
