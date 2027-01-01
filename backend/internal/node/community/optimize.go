package community

import "errors"

// Regular Optimization option kinds. The daily list is available to everyone,
// level 1 included.
const (
	OptKindTweak   = "tweak"
	OptKindModel   = "model"
	OptKindInsight = "insight"
	OptKindBuy     = "buy"
)

// Widening scopes: an option that would widen permissions, caps or cloud use
// is dropped with a reason and never offered.
const (
	WidensPermission = "permission"
	WidensCap        = "cap"
	WidensCloud      = "cloud"
)

var (
	// ErrNotPicked refuses any apply that did not come from the user's pick.
	ErrNotPicked = errors.New("community: an option applies only after the user picks it")
	// ErrModelNeedsApproval refuses to apply a model option directly: a model
	// option produces a passkey approval request only.
	ErrModelNeedsApproval = errors.New("community: a model option needs a passkey-signed approval request")
	// ErrWidens refuses options that widen permissions, caps or cloud use.
	ErrWidens = errors.New("community: an option may not widen permissions, caps or cloud use")
	// ErrUnknownKind refuses options whose kind is not on the known list.
	ErrUnknownKind = errors.New("community: an option kind is not known")
)

// OptItem is one offer in the daily file.
type OptItem struct {
	ID    string
	Kind  string
	Label string
	// Widens names what the option would widen: permission, cap or cloud.
	// Any non-empty value that is not one of those is also refused.
	Widens string
}

// OptFile is the daily recommendation file the node reads.
type OptFile struct {
	Items []OptItem
}

// Drop records an option that was not offered and why.
type Drop struct {
	ID     string
	Reason string
}

// Option is one offer shown to the user. Options are offers only: Apply
// requires the user's pick, and a model option produces a passkey approval
// request only. No option widens permissions, caps or cloud use.
type Option struct {
	ID    string
	Kind  string
	Label string
}

// ModelApprovalRequest is the passkey approval request a model option
// produces. It stands in for the model download request: nothing is applied
// until an admin signs the approval with a passkey.
type ModelApprovalRequest struct {
	OptionID string
	Label    string
}

// DailyOptions returns the offers for the day. Options that would widen
// permissions, caps or cloud use, and options with an unknown kind, are
// dropped; see DailyDrops for the reasons. Regular optimization is available
// to everyone, level 1 included, so the local settings never gate the list.
func DailyOptions(file OptFile, local Settings) []Option {
	out := []Option{}
	for _, it := range file.Items {
		if DropReason(it) != "" {
			continue
		}
		out = append(out, Option{ID: it.ID, Kind: it.Kind, Label: it.Label})
	}
	return out
}

// DailyDrops returns the options that were not offered, with a reason each.
func DailyDrops(file OptFile) []Drop {
	out := []Drop{}
	for _, it := range file.Items {
		if r := DropReason(it); r != "" {
			out = append(out, Drop{ID: it.ID, Reason: r})
		}
	}
	return out
}

// DropReason returns why an item is not offered, or "" when it is.
func DropReason(it OptItem) string {
	switch it.Widens {
	case "":
	case WidensPermission, WidensCap, WidensCloud:
		return "the option would widen " + it.Widens + " use"
	default:
		return "the option widens an unknown scope"
	}
	if !knownOptKind(it.Kind) {
		return "the option kind is not known"
	}
	return ""
}

func knownOptKind(kind string) bool {
	switch kind {
	case OptKindTweak, OptKindModel, OptKindInsight, OptKindBuy:
		return true
	}
	return false
}

// Apply applies the option only when the user picked it. A model option is
// never applied here: it produces a passkey approval request only.
func (o Option) Apply(userPicked bool) error {
	if !userPicked {
		return ErrNotPicked
	}
	if o.Kind == OptKindModel {
		return ErrModelNeedsApproval
	}
	if !knownOptKind(o.Kind) {
		return ErrUnknownKind
	}
	return nil
}

// ApprovalRequest returns the passkey approval request a model option
// produces. Non-model options produce no request.
func (o Option) ApprovalRequest() (ModelApprovalRequest, bool) {
	if o.Kind != OptKindModel {
		return ModelApprovalRequest{}, false
	}
	return ModelApprovalRequest{OptionID: o.ID, Label: o.Label}, true
}
