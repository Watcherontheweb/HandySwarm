package appstore

import "errors"

// Price kinds the node recognises. The node processes no payments: there is
// no payment field, no card, no checkout URL and no revenue share here.
// Payment happens outside the node; the revenue percentage is set later,
// outside this package (proposed default Q4).
var (
	// ErrFreeStaysFree refuses a change from free to paid for the same app.
	ErrFreeStaysFree = errors.New("appstore: a free app stays free")
	// ErrUnknownPriceKind refuses any price kind outside free and paid.
	ErrUnknownPriceKind = errors.New("appstore: price kind is unknown")
)

// PriceRecord is the node's record of one app's price kind. It carries no
// payment data of any kind.
type PriceRecord struct {
	AppID         string
	Kind          string
	FirstSeenKind string
}

// KnownPriceKind reports whether kind is one of the two known kinds.
func KnownPriceKind(kind string) bool {
	return kind == PriceFree || kind == PricePaid
}

// CheckPriceChange compares the previous and next price record for the same
// app id. free to paid is refused (ErrFreeStaysFree); paid to free is
// allowed; an unknown kind on either side is refused.
//
// The next slice mounts this check on the index store accept path; nothing
// in this slice calls it from the node yet.
func CheckPriceChange(prev, next PriceRecord) error {
	if !KnownPriceKind(prev.Kind) {
		return ErrUnknownPriceKind
	}
	if !KnownPriceKind(next.Kind) {
		return ErrUnknownPriceKind
	}
	if prev.Kind == PriceFree && next.Kind == PricePaid {
		return ErrFreeStaysFree
	}
	return nil
}
