package toolpolicy

import (
	"errors"
	"path"
	"reflect"
	"sort"
	"strings"
)

// G5-03: the taint rules of plan 6.2 as pure functions over small structs.
// No storage, no clock, no timers. Nothing in this file reads the wall clock
// and nothing here can make content trusted except a signed trust marker that
// carries the hash of the signing entry.

// SourceKind names where content came from.
type SourceKind string

const (
	SourceFetched           SourceKind = "fetched"
	SourceNetworkResult     SourceKind = "network_result"
	SourceOutsideFile       SourceKind = "outside_file"
	SourceOtherAgent        SourceKind = "other_agent"
	SourceTaintedTurnResult SourceKind = "tainted_turn_result"
	SourceHuman             SourceKind = "human"
	SourceOwnWorkspaceFile  SourceKind = "own_workspace_file"
)

// SourceKinds returns every known source kind.
func SourceKinds() []SourceKind {
	return []SourceKind{
		SourceFetched,
		SourceNetworkResult,
		SourceOutsideFile,
		SourceOtherAgent,
		SourceTaintedTurnResult,
		SourceHuman,
		SourceOwnWorkspaceFile,
	}
}

// Taints reports whether a source kind taints the content it brings. An
// unknown kind taints: default deny.
func Taints(kind SourceKind) bool {
	switch kind {
	case SourceFetched, SourceNetworkResult, SourceOutsideFile, SourceOtherAgent, SourceTaintedTurnResult:
		return true
	case SourceHuman, SourceOwnWorkspaceFile:
		return false
	default:
		return true
	}
}

// ContentMark is the taint bit of a piece of content and where it came from.
type ContentMark struct {
	Tainted bool
	Source  SourceKind
	// Agent is the member id of the authoring agent member when Source is
	// SourceOtherAgent. It is empty for every other source.
	Agent string
}

// Mark builds the mark a source kind carries.
func Mark(kind SourceKind, agent string) ContentMark {
	return ContentMark{Tainted: Taints(kind), Source: kind, Agent: agent}
}

// MergeMarks combines two marks. Taint only ever accumulates: the result is
// tainted if either input is. An agent id never lowers a mark.
func MergeMarks(a, b ContentMark) ContentMark {
	out := a
	if b.Tainted && !a.Tainted {
		out = b
	} else if out.Source == "" {
		out.Source = b.Source
	}
	if out.Agent == "" {
		out.Agent = b.Agent
	}
	return out
}

// Inherit returns the mark a reply carries when it was produced in a context
// that was already tainted. A reply produced in a tainted context is tainted
// when it is later read. A mark that is already tainted keeps its original,
// more specific source. Inherit never clears a taint.
func Inherit(mark ContentMark, taintedContext bool) ContentMark {
	if !taintedContext || mark.Tainted {
		return mark
	}
	return ContentMark{Tainted: true, Source: SourceTaintedTurnResult}
}

// AuthorMark classifies a message written by member author as read by member
// viewer. authorIsAgent says whether the author is an agent member.
//
// D121: many agent bots, each its own member with its own key, added to a room
// only by an admin. A message written by any agent member counts as
// other_agent to every other member, including other agents, and bot-to-bot
// messages count as other_agent in a solo install too. An empty or unknown
// author is other_agent: default deny. A human member's message is not
// other_agent by authorship; it may still be tainted by the context it was
// produced in (Inherit).
func AuthorMark(author, viewer string, authorIsAgent bool) ContentMark {
	if !authorIsAgent {
		return ContentMark{}
	}
	if author == "" || author != viewer {
		return ContentMark{Tainted: true, Source: SourceOtherAgent, Agent: author}
	}
	return ContentMark{}
}

// AgentMark is AuthorMark for an author known to be an agent member.
func AgentMark(author, viewer string) ContentMark {
	return AuthorMark(author, viewer, true)
}

// WorkspaceOrigin is how a workspace came into being.
type WorkspaceOrigin string

const (
	OriginCreatedEmpty WorkspaceOrigin = "created_empty"
	OriginCloned       WorkspaceOrigin = "cloned"
	OriginDownloaded   WorkspaceOrigin = "downloaded"
	OriginImported     WorkspaceOrigin = "imported"
)

// Provenance is the trust state of one workspace path.
type Provenance struct {
	Trusted   bool
	Untrusted bool
	Dirty     bool
}

// TrustMark is the owner-trust marker of a subtree. It is set only by a signed
// action and carries the hash of the signing entry. An empty Subtree is the
// workspace root.
type TrustMark struct {
	Subtree   string
	EntryHash string
}

// WorkspaceState is the fold-free taint state of one workspace: per-path
// provenance and an owner-trust marker per subtree.
type WorkspaceState struct {
	origin  WorkspaceOrigin
	paths   map[string]Provenance
	markers map[string]TrustMark
}

var (
	ErrNoEntryHash   = errors.New("toolpolicy: a trust marker needs the signing entry hash")
	ErrUnknownOrigin = errors.New("toolpolicy: unknown workspace origin")
	ErrBadPath       = errors.New("toolpolicy: workspace path is not a relative path")
)

// NewWorkspaceState builds the state a workspace starts with. A workspace
// created empty starts trusted; a cloned, downloaded or imported one starts
// untrusted until the owner marks it (or a subtree) trusted with a signed
// action.
func NewWorkspaceState(origin WorkspaceOrigin) (WorkspaceState, error) {
	switch origin {
	case OriginCreatedEmpty, OriginCloned, OriginDownloaded, OriginImported:
	default:
		return WorkspaceState{}, ErrUnknownOrigin
	}
	return WorkspaceState{origin: origin, paths: map[string]Provenance{}, markers: map[string]TrustMark{}}, nil
}

// Origin reports how the workspace came into being.
func (w WorkspaceState) Origin() WorkspaceOrigin { return w.origin }

// MarkUntrusted marks paths as having arrived from outside. It only ever moves
// a mark toward untrusted.
func (w *WorkspaceState) MarkUntrusted(paths ...string) error {
	return w.mark(paths, func(p Provenance) Provenance {
		p.Untrusted = true
		p.Trusted = false
		return p
	})
}

// MarkDirty marks paths as changed by a tool or during a tainted turn. It only
// ever moves a mark toward untrusted.
func (w *WorkspaceState) MarkDirty(paths ...string) error {
	return w.mark(paths, func(p Provenance) Provenance {
		p.Dirty = true
		p.Trusted = false
		return p
	})
}

func (w *WorkspaceState) mark(paths []string, fn func(Provenance) Provenance) error {
	if w.paths == nil {
		w.paths = map[string]Provenance{}
	}
	for _, raw := range paths {
		p, err := normPath(raw)
		if err != nil {
			return err
		}
		w.paths[p] = fn(w.paths[p])
	}
	return nil
}

// MarkTrusted sets the owner-trust marker of a subtree. It is the only way a
// mark moves back toward trusted, and it requires the hash of the signing
// entry: a clock, an agent or the server never makes anything trusted. The
// marker is a reset point: it clears the untrusted and dirty marks recorded on
// paths under the subtree at the time it is set; anything marked after it
// stays marked.
func (w *WorkspaceState) MarkTrusted(subtree, entryHash string) error {
	if entryHash == "" {
		return ErrNoEntryHash
	}
	sub, err := normPath(subtree)
	if err != nil {
		return err
	}
	if w.markers == nil {
		w.markers = map[string]TrustMark{}
	}
	w.markers[sub] = TrustMark{Subtree: sub, EntryHash: entryHash}
	for p := range w.paths {
		if under(p, sub) {
			delete(w.paths, p)
		}
	}
	return nil
}

// TrustMarker returns the owner-trust marker of a subtree; ok is false while
// no marker is set for it.
func (w WorkspaceState) TrustMarker(subtree string) (TrustMark, bool) {
	sub, err := normPath(subtree)
	if err != nil {
		return TrustMark{}, false
	}
	m, ok := w.markers[sub]
	return m, ok
}

// Provenance resolves the trust state of one path: the workspace default, then
// the deepest subtree marker, then the path's own record. Worst wins.
func (w WorkspaceState) Provenance(p string) (Provenance, error) {
	norm, err := normPath(p)
	if err != nil {
		return Provenance{}, err
	}
	out := w.originProvenance()
	if _, ok := w.deepestMarker(norm); ok {
		out = Provenance{Trusted: true}
	}
	if rec, ok := w.paths[norm]; ok {
		if rec.Untrusted {
			out.Untrusted, out.Trusted = true, false
		}
		if rec.Dirty {
			out.Dirty, out.Trusted = true, false
		}
	}
	return out, nil
}

func (w WorkspaceState) originProvenance() Provenance {
	if w.origin == OriginCreatedEmpty {
		return Provenance{Trusted: true}
	}
	return Provenance{Untrusted: true}
}

func (w WorkspaceState) deepestMarker(p string) (TrustMark, bool) {
	var best TrustMark
	found := false
	for sub, m := range w.markers {
		if under(p, sub) && (!found || len(sub) > len(best.Subtree)) {
			best, found = m, true
		}
	}
	return best, found
}

// FolderTrusted reports whether a mounted folder is trusted for medium-risk
// execution and for grant options 2 to 4. A folder with any untrusted or dirty
// path anywhere in its tree is untrusted.
func (w WorkspaceState) FolderTrusted(root string) bool {
	norm, err := normPath(root)
	if err != nil {
		return false
	}
	p, err := w.Provenance(norm)
	if err != nil || p.Untrusted || p.Dirty {
		return false
	}
	for path, rec := range w.paths {
		if !under(path, norm) {
			continue
		}
		if rec.Untrusted || rec.Dirty {
			return false
		}
	}
	return true
}

// AnyUntrusted reports whether any path in the workspace is untrusted or dirty.
func (w WorkspaceState) AnyUntrusted() bool {
	for _, rec := range w.paths {
		if rec.Untrusted || rec.Dirty {
			return true
		}
	}
	p, err := w.Provenance("")
	if err != nil {
		return true
	}
	return p.Untrusted || p.Dirty
}

// Paths returns every path that carries a record, sorted.
func (w WorkspaceState) Paths() []string {
	out := make([]string, 0, len(w.paths))
	for p := range w.paths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ToolClass is the kind of tool that writes a path.
type ToolClass string

const (
	ToolArchive        ToolClass = "archive"
	ToolFetch          ToolClass = "fetch"
	ToolVersionControl ToolClass = "version_control"
)

// ToolProvenance is the mark a tool writes to the paths it creates or changes.
// A fetch or an archive brings outside content in: untrusted. Version control
// changes existing paths: dirty. A tainted turn taints everything it touches.
// An unknown class is the worst mark: default deny.
func ToolProvenance(class ToolClass, taintedTurn bool) Provenance {
	p := Provenance{}
	switch class {
	case ToolFetch, ToolArchive:
		p.Untrusted = true
	case ToolVersionControl:
		p.Dirty = true
	default:
		p.Untrusted, p.Dirty = true, true
	}
	if taintedTurn {
		p.Untrusted, p.Dirty = true, true
	}
	p.Trusted = !p.Untrusted && !p.Dirty
	return p
}

// GrantOptionAllowed reports whether a grant option may run against a mounted
// folder. Options 2 to 4 need the folder trusted; option 1 needs nothing extra.
// Any other option is refused: default deny.
func GrantOptionAllowed(w WorkspaceState, root string, option int) bool {
	switch option {
	case 1:
		return true
	case 2, 3, 4:
		return w.FolderTrusted(root)
	default:
		return false
	}
}

// MediumRiskAllowed reports whether medium-risk execution may run against a
// mounted folder.
func MediumRiskAllowed(w WorkspaceState, root string) bool { return w.FolderTrusted(root) }

func under(p, sub string) bool {
	if sub == "" {
		return true
	}
	return p == sub || strings.HasPrefix(p, sub+"/")
}

func normPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || path.IsAbs(p) {
		return "", ErrBadPath
	}
	cleaned := path.Clean(p)
	if cleaned == "." {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", ErrBadPath
	}
	return cleaned, nil
}

// contextTaintFields and contextTrustedFields name the Context fields this
// adapter fills, in order of preference. G5-01 owns the Context type; this
// slice does not redefine it and does not assume more about its shape than
// these names. A field that is not present is left at its zero value.
var contextTaintFields = []string{"Tainted", "WorkspaceTainted", "TaintedContext"}
var contextTrustedFields = []string{"WorkspaceTrusted", "TrustedWorkspace", "Trusted"}

// Context adapts the workspace state to G5-01's Context. The workspace is
// tainted for the turn if the turn is already tainted or any path in the
// workspace is untrusted or dirty. The folder is trusted if the whole
// workspace tree is.
func (w WorkspaceState) Context(taintedTurn bool) Context {
	var ctx Context
	setFirstField(&ctx, contextTaintFields, taintedTurn || w.AnyUntrusted())
	setFirstField(&ctx, contextTrustedFields, w.FolderTrusted(""))
	return ctx
}

func setFirstField(target *Context, names []string, val bool) {
	v := reflect.ValueOf(target).Elem()
	for _, name := range names {
		f := v.FieldByName(name)
		if f.IsValid() && f.Kind() == reflect.Bool && f.CanSet() {
			f.SetBool(val)
			return
		}
	}
}
