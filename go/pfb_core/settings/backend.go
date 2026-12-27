package settings

import (
	"context"
	"encoding/json"
)

// Stored is a backend's configuration: Initialized is false only for a FileBackend that holds nothing yet.
type Stored struct {
	Initialized bool
	Revision    uint64
	Projections map[string]map[string]json.RawMessage // projection → field → JSON value, as stored: the Store validates it
	// PendingToken is the platform's opaque token of this read, as JSON (nil: none). Core hands it back and never looks inside.
	PendingToken json.RawMessage
	// ApplySettings is what the platform's apply uses of the settings of this read (nil: none; issue #5990). Core hands it back in
	// the apply's request and never looks inside.
	ApplySettings []byte
	// PendingApply: the platform holds a change that waits for an apply (issue #4038), as this read answered it.
	PendingApply bool
	// FileToken names the change a PlatformFile's document holds for an apply ("": none). Core records the one it applied, and
	// the change waits while the two differ (issue #5713). TokenFault says why it is not the document's own ("": it is).
	FileToken, TokenFault string
	// FeedIDs are, for ipv4, ipv6 and dnsbl, the feeds that have another ID than before, as [before, after] in the order in which they got it
	// (issue #6119): what Core holds of the one before is the other's.
	FeedIDs map[string][][2]string
	// Lifecycle and PkgOp: the install lifecycle a package resync could not hand Core (#3977), which waits for the apply that
	// carries it (issue #4599); empty for none.
	Lifecycle, PkgOp string
}

// Backend is where a Store's settings live. A Store calls it one call at a time. A call that ctx ends before it finishes
// returns an error that wraps ctx's (a *BackendError never does): the method's deadline reaches the backend.
type Backend interface {
	Read(ctx context.Context) (Stored, error)
	// Write stores values (every field of every projection, already validated by the Store) and returns the new revision.
	// expected is the revision of the Store's last read (0: create the first configuration, FileBackend only); a backend may
	// refuse a write over a configuration that moved since (FileBackend does; the pfSense adapter does not, issue #5330).
	// A *ConflictError or *ValidationError refuses it: nothing was written. Any other error is a failure; when the new revision took effect
	// before the failure (a directory sync after the rename) it is returned beside the error, else the revision is 0.
	// renamed names, for each value a load sanitised, the stored value it came from, so a backend that matches list items by
	// their key finds the item it holds (nil: none).
	Write(ctx context.Context, expected uint64, values map[string]map[string]any, renamed Renamed) (uint64, error)
}

// Renamed is projection → field → stored value → the value a load sanitised it to (Field.Sanitize).
type Renamed map[string]map[string]map[string]string

// BackendError reports that a backend could not be read or written: the API's unavailable.
type BackendError struct{ Err error }

func (e *BackendError) Error() string { return e.Err.Error() }

func (e *BackendError) Unwrap() error { return e.Err }
