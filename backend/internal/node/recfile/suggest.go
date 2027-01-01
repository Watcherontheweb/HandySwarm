package recfile

// G10-10: the community suggestion inbox. A verified recommendations file is
// turned into recassist inbox items. Model items carry a modeldl download
// request and only ever lead to a passkey approval request or a local
// import; nothing here downloads. Settings tips carry the node's own local
// test result when there is one and are marked untested otherwise. Every item
// is sourced "community" and carries the file's evidence and sample size.
//
// Reachability: nothing mounts this yet; the node wiring for Gate 10
// (recfile and community on /v1) is a later slice.

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/modeldl"
	"skeinworks/shim/internal/node/recassist"
)

// SourceCommunity is the source every inbox item from a recommendations file
// carries.
const SourceCommunity = "community"

// Text the inbox shows so a user can see what an item can and cannot do.
const (
	NoteNeedsApproval = "download needs your passkey approval; nothing downloads on its own"
	NoteLocalImport   = "a local copy was already tested here: import it locally instead of downloading"
	NoteUntested      = "untested here"
	NoteTestedHere    = "tested here"
)

// itemStats are the optional per-item evidence fields a recommendations file
// may carry. File (recfile.go) does not model them yet, so they are read from
// the raw file bytes; Parse ignores them.
type itemStats struct {
	Evidence   string   `json:"evidence"`
	SampleSize *int     `json:"sample_size"`
	Confidence *float64 `json:"confidence"`
}

// LocalKey is the key a local test result is filed under for an item: the
// model name for a model item, otherwise the category, subtype and title.
func LocalKey(it Item) string {
	if it.Kind == KindModel && it.Model != nil {
		return it.Model.Name
	}
	return it.Category + "/" + it.Subtype + "/" + it.Title
}

// ToInbox maps a parsed file to inbox items. A file parsed into File carries
// no per-item evidence counts, so sample size and confidence are zero; use
// ToInboxRaw to keep the counts the file carries.
func ToInbox(f File, localResults map[string]float64) []recassist.Item {
	return toInbox(f, nil, localResults)
}

// ToInboxRaw parses raw (already verified by the caller) and maps it to
// inbox items, carrying each item's evidence, sample size and confidence from
// the file.
func ToInboxRaw(raw []byte, localResults map[string]float64) ([]recassist.Item, error) {
	f, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	var shape struct {
		Items []itemStats `json:"items"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return nil, fmt.Errorf("recfile: the evidence fields cannot be read")
	}
	if len(shape.Items) != len(f.Items) {
		shape.Items = nil
	}
	return toInbox(f, shape.Items, localResults), nil
}

func toInbox(f File, stats []itemStats, local map[string]float64) []recassist.Item {
	versions := "format " + f.FormatVersion + ", suite " + f.SuiteVersion + ", categories " + f.CategoryListVersion + ", issue " + strconv.FormatUint(f.Issue, 10)
	out := make([]recassist.Item, 0, len(f.Items))
	for i, it := range f.Items {
		var st itemStats
		if i < len(stats) {
			st = stats[i]
		}
		in, ok := toItem(it, st, versions, f.Issue, local)
		if !ok {
			continue
		}
		if recassist.Validate(in) != nil {
			continue
		}
		out = append(out, in)
	}
	return out
}

func toItem(it Item, st itemStats, versions string, issue uint64, local map[string]float64) (recassist.Item, bool) {
	evidence := strings.TrimSpace(st.Evidence)
	if evidence == "" {
		evidence = "community recommendations file, issue " + strconv.FormatUint(issue, 10)
	}
	in := recassist.Item{
		Title:    strings.TrimSpace(it.Title),
		Source:   SourceCommunity,
		Versions: versions,
	}
	if st.SampleSize != nil && *st.SampleSize >= 0 {
		in.SampleSize = *st.SampleSize
	}
	if st.Confidence != nil && !math.IsNaN(*st.Confidence) && *st.Confidence >= 0 && *st.Confidence <= 1 {
		in.Confidence = *st.Confidence
	}
	result, tested := local[LocalKey(it)]
	if tested && (math.IsNaN(result) || math.IsInf(result, 0)) {
		tested = false
	}
	switch it.Kind {
	case KindModel:
		if it.Model == nil {
			return recassist.Item{}, false
		}
		req := &modeldl.Request{
			Model:     it.Model.Name,
			SourceURL: it.Model.Source,
			SHA256:    it.Model.SHA256,
			Licence:   it.Model.Licence,
			SizeBytes: it.Model.Size,
			Requester: modeldl.RequesterCommunity,
		}
		if modeldl.Validate(*req) != nil {
			return recassist.Item{}, false
		}
		in.Kind = recassist.KindModel
		in.Request = req
		if tested {
			evidence += "; " + NoteLocalImport + " (" + NoteTestedHere + ": " + strconv.FormatFloat(result, 'g', -1, 64) + ")"
			in.Verified = true
		} else {
			evidence += "; " + NoteNeedsApproval
		}
	case KindSetting:
		in.Kind = recassist.KindTweak
		if tested {
			evidence += "; " + NoteTestedHere + ": " + strconv.FormatFloat(result, 'g', -1, 64)
			in.Verified = true
		} else {
			evidence += "; " + NoteUntested
		}
	case KindBuy:
		in.Kind = recassist.KindBuy
	default:
		return recassist.Item{}, false
	}
	in.Evidence = evidence
	return in, true
}

// LocalResult reads back the local test result an inbox item carries, if any.
func LocalResult(it recassist.Item) (float64, bool) {
	if !it.Verified {
		return 0, false
	}
	i := strings.LastIndex(it.Evidence, NoteTestedHere+": ")
	if i < 0 {
		return 0, false
	}
	s := it.Evidence[i+len(NoteTestedHere)+2:]
	s = strings.TrimSuffix(s, ")")
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
