package grant

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"skeinworks/shim/internal/node/canon"
)

// One named error per refusal rule of plan 6.4a. A caller that only needs to
// tell the rules apart compares with errors.Is.
var (
	// ErrToolCallChanged refuses a reduce that adds or edits a tool call shape.
	ErrToolCallChanged = errors.New("grant: a reduce may not add or edit the tool call")
	// ErrExpiryNotPositive refuses an expires_at that is zero or negative.
	ErrExpiryNotPositive = errors.New("grant: expires_at must be a positive number of milliseconds")
	// ErrExpiryRenewed refuses a reduce that moves expires_at later.
	ErrExpiryRenewed = errors.New("grant: a reduce may not renew expires_at")
	// ErrMaxCallsNotPositive refuses a max_calls that is zero or negative.
	ErrMaxCallsNotPositive = errors.New("grant: max_calls must be a positive number")
	// ErrMaxCallsRaised refuses a reduce that raises max_calls.
	ErrMaxCallsRaised = errors.New("grant: a reduce may not raise max_calls")
	// ErrNetworkRaised refuses a reduce that switches network from off to on.
	ErrNetworkRaised = errors.New("grant: a reduce may not switch network on")
	// ErrSendingRaised refuses a reduce that switches sending from off to on.
	ErrSendingRaised = errors.New("grant: a reduce may not switch sending on")
	// ErrPathNotCanonical refuses a path prefix that is not a canonical
	// relative path: absolute, escaping, or holding an empty or dot segment.
	ErrPathNotCanonical = errors.New("grant: path prefix is not a canonical relative path")
	// ErrPathPrefixWidened refuses any path prefix change that is not a move to
	// a deeper canonical subdirectory.
	ErrPathPrefixWidened = errors.New("grant: a reduce may only narrow path_prefix to a deeper subdirectory")
	// ErrSetElementAdded refuses a set that gained an element. A reduce may
	// only delete elements; an edited element is a new element.
	ErrSetElementAdded = errors.New("grant: a reduce may only delete elements from a set")
	// ErrCapabilitySetEmptied refuses emptying a set that bounds a capability
	// the new scope still switches on.
	ErrCapabilitySetEmptied = errors.New("grant: a set that bounds a capability still on may not be emptied")
	// ErrPatternEmptiedWithTools refuses emptying patterns while tools stay
	// non-empty.
	ErrPatternEmptiedWithTools = errors.New("grant: patterns may not be emptied while tools stay non-empty")
	// ErrAllSetsEmptied refuses a reduce that empties every set: that is a
	// grant.revoke, not a grant.reduce.
	ErrAllSetsEmptied = errors.New("grant: emptying every set is a grant.revoke, not a grant.reduce")
)

// VerifyReduce is the power-reducing grant verifier: the one pure function
// every node runs identically to accept or reject a grant.reduce body. It
// takes the scope the grant holds now and the scope the reduce asks for and
// returns nil only when the new scope is strictly weaker.
//
// The rules, in the order they are checked:
//
//   - expires_at must stay a positive number and may not move later; equal is
//     allowed, a renewal is not.
//   - max_calls must stay a positive number and may not rise.
//   - network and sending may go from on to off, never from off to on.
//   - path_prefix may only be replaced by a deeper canonical subdirectory, by
//     canonical relative-path containment and never by string prefix.
//   - tools, patterns, fqdns, urls, repositories and recipients may only lose
//     elements; an element may never be edited.
//   - a set that bounds a capability still switched on may not be emptied.
//   - patterns may not be emptied while tools stay non-empty.
//   - emptying every set is a grant.revoke and is refused here.
//
// There is no I/O and no clock: expires_at is compared as numbers only.
func VerifyReduce(old, new Scope) error {
	if new.ExpiresAtMs <= 0 {
		return ErrExpiryNotPositive
	}
	if new.ExpiresAtMs > old.ExpiresAtMs {
		return ErrExpiryRenewed
	}
	if new.MaxCalls <= 0 {
		return ErrMaxCallsNotPositive
	}
	if new.MaxCalls > old.MaxCalls {
		return ErrMaxCallsRaised
	}
	if new.Network && !old.Network {
		return ErrNetworkRaised
	}
	if new.Sending && !old.Sending {
		return ErrSendingRaised
	}
	if err := verifyPathPrefix(old.PathPrefix, new.PathPrefix); err != nil {
		return err
	}
	// G5-30: a tool call shape may be kept as it is or dropped, never added
	// or edited.
	if new.ToolCall != nil && !new.ToolCall.Equal(old.ToolCall) {
		return ErrToolCallChanged
	}
	for _, p := range setPairs(old, new) {
		if added := addedElements(p.old, p.next); len(added) > 0 {
			return fmt.Errorf("%w: %s gained %d element(s)", ErrSetElementAdded, p.name, len(added))
		}
	}
	if capabilityEmptied(old, new) {
		return ErrCapabilitySetEmptied
	}
	if len(new.Patterns) == 0 && len(old.Patterns) > 0 && len(new.Tools) > 0 {
		return ErrPatternEmptiedWithTools
	}
	if allSetsEmpty(new) && anySetSet(old) {
		return ErrAllSetsEmptied
	}
	return nil
}

// VerifyReduceBody decodes two canonical grant.reduce scope bodies and applies
// VerifyReduce. A body that names a field the scope does not have is refused,
// and so is a body with trailing content: anything the rules do not name is
// rejected rather than quietly dropped.
func VerifyReduceBody(oldRaw, newRaw []byte) error {
	oldScope, err := decodeScope(oldRaw)
	if err != nil {
		return err
	}
	newScope, err := decodeScope(newRaw)
	if err != nil {
		return err
	}
	return VerifyReduce(oldScope, newScope)
}

// decodeScope decodes one canonical scope body, refusing unknown fields.
func decodeScope(raw []byte) (Scope, error) {
	var s Scope
	if err := json.Unmarshal(raw, &s); err != nil {
		return Scope{}, fmt.Errorf("grant: scope body: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var strict Scope
	if err := dec.Decode(&strict); err != nil {
		return Scope{}, fmt.Errorf("grant: scope body names a field the scope does not have: %w", err)
	}
	if dec.More() {
		return Scope{}, errors.New("grant: scope body holds more than one scope")
	}
	return strict, nil
}

// verifyPathPrefix applies the path rule: the prefix may stay as it is or be
// replaced by a strictly deeper canonical subdirectory.
func verifyPathPrefix(oldPrefix, newPrefix string) error {
	if oldPrefix != "" && !IsCanonicalRelativePath(oldPrefix) {
		return ErrPathNotCanonical
	}
	if newPrefix == oldPrefix {
		return nil
	}
	if newPrefix == "" {
		return ErrPathPrefixWidened
	}
	if !IsCanonicalRelativePath(newPrefix) {
		return ErrPathNotCanonical
	}
	if oldPrefix == "" {
		return ErrPathPrefixWidened
	}
	if !CanonicalContains(oldPrefix, newPrefix) {
		return ErrPathPrefixWidened
	}
	return nil
}

// CanonicalContains reports whether child is a strictly deeper canonical
// subdirectory of parent. It is canonical relative-path containment and never a
// string prefix: "proj" does not contain "project". Absolute paths, ".."
// escapes, empty segments and dot segments are refused by lexical rules only;
// there is no file system here and no symlink is followed.
func CanonicalContains(parent, child string) bool {
	ps, ok := pathSegments(parent)
	if !ok {
		return false
	}
	cs, ok := pathSegments(child)
	if !ok {
		return false
	}
	if len(cs) <= len(ps) {
		return false
	}
	for i := range ps {
		if cs[i] != ps[i] {
			return false
		}
	}
	return true
}

// IsCanonicalRelativePath reports whether p is a canonical relative path: not
// empty, not absolute, no backslash, and no empty, "." or ".." segment.
func IsCanonicalRelativePath(p string) bool {
	_, ok := pathSegments(p)
	return ok
}

// pathSegments splits a canonical relative path into its segments, or reports
// that p is not one.
func pathSegments(p string) ([]string, bool) {
	if p == "" {
		return nil, false
	}
	if strings.HasPrefix(p, "/") {
		return nil, false
	}
	if strings.Contains(p, "\\") {
		return nil, false
	}
	parts := strings.Split(p, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return nil, false
		}
	}
	return parts, true
}

// CanonicalScope returns the canonical JSON bytes of a scope through canon. It
// is the package level form of Scope.Canonical for callers that hold raw bytes.
func CanonicalScope(s Scope) ([]byte, error) {
	return canon.Marshal(s.Normalized())
}
