package recfile

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
)

// LocalVersions are the versions this node understands. A recommendation file
// is checked against them before the node accepts it.
type LocalVersions struct {
	// Format is the recommendation file format version this node knows.
	Format string
	// SuiteVersion and CategoryListVersion are the versions this node holds.
	// A file that names other versions is not refused here: its items are
	// shown as not comparable (see Comparable) instead.
	SuiteVersion        string
	CategoryListVersion string
}

var (
	// ErrUnknownFormat is returned when the file names a format version the
	// node does not know.
	ErrUnknownFormat = errors.New("recfile: unknown format version")
	// ErrStaleIssue is returned when the file issue is not greater than the
	// last issue the node has seen: it is stale or a replay.
	ErrStaleIssue = errors.New("recfile: issue is not newer than the last seen issue")
	// ErrBadModelRef is returned when an item carries a model reference with a
	// malformed hash or a non-https source.
	ErrBadModelRef = errors.New("recfile: model reference is invalid")
)

// Check refuses a recommendation file the node must not accept.
//
// It refuses a format version the node does not know, an issue that is not
// greater than lastIssue (stale or replayed), and items whose model reference
// is invalid (bad hash or non-https source).
//
// A suite or category-list version mismatch is deliberately not refused: such
// items are shown as not comparable instead, so the file itself is still
// accepted. Unknown fields are already dropped by Parse, so a file carrying
// fields this node does not know still checks ok.
func Check(file File, local LocalVersions, lastIssue uint64) error {
	if file.FormatVersion != local.Format {
		return fmt.Errorf("%w: %q", ErrUnknownFormat, file.FormatVersion)
	}
	if file.Issue <= lastIssue {
		return fmt.Errorf("%w: %d", ErrStaleIssue, file.Issue)
	}
	for _, it := range file.Items {
		if it.Model == nil {
			// An item that carries no model reference is not a model item.
			continue
		}
		if err := checkModelRef(*it.Model); err != nil {
			return err
		}
	}
	return nil
}

// checkModelRef refuses a model reference the node must not show.
func checkModelRef(ref ModelRef) error {
	if !isSHA256Hex(ref.SHA256) {
		return fmt.Errorf("%w: the model hash is not a sha-256 digest", ErrBadModelRef)
	}
	if !isHTTPSURL(ref.Source) {
		return fmt.Errorf("%w: the model source is not https", ErrBadModelRef)
	}
	return nil
}

// isSHA256Hex reports whether s is a sha-256 digest (32 bytes) in hexadecimal.
func isSHA256Hex(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

// isHTTPSURL reports whether s is an https URL that names a host.
func isHTTPSURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if u.Scheme != "https" {
		return false
	}
	return u.Host != ""
}
