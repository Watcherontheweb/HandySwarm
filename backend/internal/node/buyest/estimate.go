// Package buyest turns the numbers a person types in into an estimate of what
// running a model at home costs and what it saves. It is advice only: it never
// buys anything, never links to a seller and never fetches a price.
package buyest

import (
	"errors"
	"fmt"
	"math"
)

// wattsPerKiloWatt converts the load a person reports into kilowatts.
const wattsPerKiloWatt = 1000.0

// Refusals. Each one has its own negative test.
var (
	ErrNegativeInput = errors.New("buyest: an input is negative")
	ErrLocalShare    = errors.New("buyest: local share is outside 0..1")
	ErrNonFinite     = errors.New("buyest: an input is not a finite number")
)

// Input is what the person types in, plus the local power rate they set.
// PriceCents comes from the person or from an optional signed community price
// file; nothing is ever scraped and no address is involved.
type Input struct {
	PriceCents                     int64
	WattsUnderLoad                 float64
	HoursPerMonth                  float64
	RateCentsPerKWh                float64
	CloudSpendAvoidedCentsPerMonth int64
	LocalShare                     float64
	Months                         int
}

// Output is the estimate. It carries no link, no shop and no order: only
// numbers and the assumptions behind them.
type Output struct {
	ElectricityCents  int64
	CloudAvoidedCents int64
	NetCents          int64
	Assumptions       []string
}

// Estimate is pure arithmetic over the input. It reads nothing, calls nothing
// and stores nothing, so the same input always gives the same output.
//
// Electricity is watts under load over hours per month, priced at the local
// rate. Cloud avoided is the monthly cloud spend the household expects to
// stop paying, scaled by the local share. Net is cloud avoided minus the price
// minus the electricity over the window.
func Estimate(in Input) (Output, error) {
	if err := validate(in); err != nil {
		return Output{}, err
	}
	kwhPerMonth := in.WattsUnderLoad / wattsPerKiloWatt * in.HoursPerMonth
	electricity := int64(math.Round(kwhPerMonth * in.RateCentsPerKWh * float64(in.Months)))
	cloud := int64(math.Round(float64(in.CloudSpendAvoidedCentsPerMonth) * in.LocalShare * float64(in.Months)))
	return Output{
		ElectricityCents:  electricity,
		CloudAvoidedCents: cloud,
		NetCents:          cloud - in.PriceCents - electricity,
		Assumptions:       assumptions(in),
	}, nil
}

func validate(in Input) error {
	if in.PriceCents < 0 || in.CloudSpendAvoidedCentsPerMonth < 0 || in.Months < 0 {
		return fmt.Errorf("%w: price, cloud spend and months", ErrNegativeInput)
	}
	if !finite(in.WattsUnderLoad) || !finite(in.HoursPerMonth) || !finite(in.RateCentsPerKWh) || !finite(in.LocalShare) {
		return ErrNonFinite
	}
	if in.WattsUnderLoad < 0 || in.HoursPerMonth < 0 || in.RateCentsPerKWh < 0 {
		return fmt.Errorf("%w: watts, hours and rate", ErrNegativeInput)
	}
	if in.LocalShare < 0 || in.LocalShare > 1 {
		return fmt.Errorf("%w: got %.3f", ErrLocalShare, in.LocalShare)
	}
	return nil
}

func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

func assumptions(in Input) []string {
	return []string{
		fmt.Sprintf("price: %d cents, typed in by you or read from a signed community price file; nothing is fetched and no seller is contacted", in.PriceCents),
		fmt.Sprintf("electricity: %.0f watts under load for %.1f hours a month at %.2f cents per kWh", in.WattsUnderLoad, in.HoursPerMonth, in.RateCentsPerKWh),
		"the load is assumed steady for every hour it runs; idle draw and startup are not counted",
		fmt.Sprintf("cloud spend avoided: %d cents a month, counted at a local share of %.2f", in.CloudSpendAvoidedCentsPerMonth, in.LocalShare),
		fmt.Sprintf("the window is %d month(s); nothing is assumed beyond it", in.Months),
		"net = cloud spend avoided minus price minus electricity; a negative net means the machine does not pay for itself in that window",
		"no tax, shipping, resale value, hardware wear or model quality is considered",
		"this is advice, not an order: it buys nothing, links to no seller and takes no commission",
	}
}
