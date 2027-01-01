package buyest_test

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/buyest"
)

func example() buyest.Input {
	return buyest.Input{
		PriceCents:                     45000,
		WattsUnderLoad:                 120,
		HoursPerMonth:                  8,
		RateCentsPerKWh:                30,
		CloudSpendAvoidedCentsPerMonth: 20000,
		LocalShare:                     0.5,
		Months:                         24,
	}
}

func positiveInf() float64 { return math.Inf(1) }

func notANumber() float64 { return math.NaN() }

func TestG3BuyEstimate_WorkedExample(t *testing.T) {
	out, err := buyest.Estimate(example())
	if err != nil {
		t.Fatalf("estimate refused a valid input: %v", err)
	}
	// 120 W for 8 h a month is 0.96 kWh; at 30 cents per kWh that is 28.8 cents
	// a month, 691.2 over 24 months, which rounds to 691.
	if out.ElectricityCents != 691 {
		t.Errorf("electricity = %d, want 691", out.ElectricityCents)
	}
	// 20000 cents a month at a local share of 0.5 over 24 months.
	if out.CloudAvoidedCents != 240000 {
		t.Errorf("cloud avoided = %d, want 240000", out.CloudAvoidedCents)
	}
	// 240000 - 45000 - 691.
	if out.NetCents != 194309 {
		t.Errorf("net = %d, want 194309", out.NetCents)
	}
}

func TestG3BuyEstimate_RoundsHalfCentsAwayFromZero(t *testing.T) {
	in := example()
	in.WattsUnderLoad = 100
	in.HoursPerMonth = 1
	in.RateCentsPerKWh = 25
	in.Months = 1
	out, err := buyest.Estimate(in)
	if err != nil {
		t.Fatalf("estimate refused a valid input: %v", err)
	}
	// 0.1 kWh at 25 cents is 2.5 cents, which rounds to 3.
	if out.ElectricityCents != 3 {
		t.Errorf("electricity = %d, want 3", out.ElectricityCents)
	}
}

func TestG3BuyEstimate_ZeroMonths(t *testing.T) {
	in := example()
	in.Months = 0
	out, err := buyest.Estimate(in)
	if err != nil {
		t.Fatalf("zero months was refused: %v", err)
	}
	if out.ElectricityCents != 0 {
		t.Errorf("electricity = %d, want 0", out.ElectricityCents)
	}
	if out.CloudAvoidedCents != 0 {
		t.Errorf("cloud avoided = %d, want 0", out.CloudAvoidedCents)
	}
	// The price is still paid; nothing has been saved yet.
	if out.NetCents != -45000 {
		t.Errorf("net = %d, want -45000", out.NetCents)
	}
	if len(out.Assumptions) == 0 {
		t.Error("no assumptions were listed for a zero-month window")
	}
}

func TestG3BuyEstimate_LocalShareBounds(t *testing.T) {
	tests := []struct {
		share float64
		cloud int64
		net   int64
	}{
		{0, 0, -45691},
		{1, 480000, 434309},
	}
	for _, tc := range tests {
		in := example()
		in.LocalShare = tc.share
		out, err := buyest.Estimate(in)
		if err != nil {
			t.Fatalf("local share %v was refused: %v", tc.share, err)
		}
		if out.CloudAvoidedCents != tc.cloud {
			t.Errorf("local share %v: cloud avoided = %d, want %d", tc.share, out.CloudAvoidedCents, tc.cloud)
		}
		if out.NetCents != tc.net {
			t.Errorf("local share %v: net = %d, want %d", tc.share, out.NetCents, tc.net)
		}
	}
}

func TestG3BuyEstimate_AssumptionsListed(t *testing.T) {
	out, err := buyest.Estimate(example())
	if err != nil {
		t.Fatalf("estimate refused a valid input: %v", err)
	}
	if len(out.Assumptions) == 0 {
		t.Fatal("no assumptions were listed")
	}
	joined := strings.Join(out.Assumptions, "\n")
	for _, want := range []string{
		"signed community price file",
		"advice, not an order",
		"120 watts under load",
		"local share of 0.50",
		"24 month(s)",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("assumptions do not mention %q", want)
		}
	}
	for i, a := range out.Assumptions {
		if strings.TrimSpace(a) == "" {
			t.Errorf("assumption %d is empty", i)
		}
	}
}

func TestG3BuyEstimate_AssumptionsCarryNoLinks(t *testing.T) {
	out, err := buyest.Estimate(example())
	if err != nil {
		t.Fatalf("estimate refused a valid input: %v", err)
	}
	for i, a := range out.Assumptions {
		lower := strings.ToLower(a)
		for _, bad := range []string{"http", "://", "www.", "buy now", "affiliate", "sponsored"} {
			if strings.Contains(lower, bad) {
				t.Errorf("assumption %d carries %q: %q", i, bad, a)
			}
		}
	}
}

func TestG3BuyEstimate_OutputHasNoLinkOrShopField(t *testing.T) {
	out, err := buyest.Estimate(example())
	if err != nil {
		t.Fatalf("estimate refused a valid input: %v", err)
	}
	typ := reflect.TypeOf(out)
	bad := []string{"url", "link", "shop", "store", "buy", "order", "cart", "affiliate", "sponsor", "commission", "price"}
	for i := 0; i < typ.NumField(); i++ {
		name := strings.ToLower(typ.Field(i).Name)
		for _, word := range bad {
			if strings.Contains(name, word) {
				t.Errorf("output field %q looks like a %q field; advice only, no purchasing and no links", typ.Field(i).Name, word)
			}
		}
	}
}

func TestG3BuyEstimate_RefusesNegativePrice(t *testing.T) {
	in := example()
	in.PriceCents = -1
	assertRefusal(t, in, buyest.ErrNegativeInput)
}

func TestG3BuyEstimate_RefusesNegativeWatts(t *testing.T) {
	in := example()
	in.WattsUnderLoad = -0.5
	assertRefusal(t, in, buyest.ErrNegativeInput)
}

func TestG3BuyEstimate_RefusesNegativeHours(t *testing.T) {
	in := example()
	in.HoursPerMonth = -8
	assertRefusal(t, in, buyest.ErrNegativeInput)
}

func TestG3BuyEstimate_RefusesNegativeRate(t *testing.T) {
	in := example()
	in.RateCentsPerKWh = -30
	assertRefusal(t, in, buyest.ErrNegativeInput)
}

func TestG3BuyEstimate_RefusesNegativeCloudSpend(t *testing.T) {
	in := example()
	in.CloudSpendAvoidedCentsPerMonth = -20000
	assertRefusal(t, in, buyest.ErrNegativeInput)
}

func TestG3BuyEstimate_RefusesNegativeMonths(t *testing.T) {
	in := example()
	in.Months = -1
	assertRefusal(t, in, buyest.ErrNegativeInput)
}

func TestG3BuyEstimate_RefusesLocalShareBelowZero(t *testing.T) {
	in := example()
	in.LocalShare = -0.01
	assertRefusal(t, in, buyest.ErrLocalShare)
}

func TestG3BuyEstimate_RefusesLocalShareAboveOne(t *testing.T) {
	in := example()
	in.LocalShare = 1.01
	assertRefusal(t, in, buyest.ErrLocalShare)
}

func TestG3BuyEstimate_RefusesNonFiniteInputs(t *testing.T) {
	tests := []struct {
		name string
		set  func(in *buyest.Input)
	}{
		{"watts", func(in *buyest.Input) { in.WattsUnderLoad = positiveInf() }},
		{"hours", func(in *buyest.Input) { in.HoursPerMonth = notANumber() }},
		{"rate", func(in *buyest.Input) { in.RateCentsPerKWh = positiveInf() }},
		{"local share", func(in *buyest.Input) { in.LocalShare = notANumber() }},
	}
	for _, tc := range tests {
		in := example()
		tc.set(&in)
		out, err := buyest.Estimate(in)
		if !errors.Is(err, buyest.ErrNonFinite) {
			t.Errorf("%s: error = %v, want ErrNonFinite", tc.name, err)
		}
		if !reflect.DeepEqual(out, buyest.Output{}) {
			t.Errorf("%s: got output %+v, want the zero output", tc.name, out)
		}
	}
}

func TestG3BuyEstimate_IsPure(t *testing.T) {
	in := example()
	before := in
	first, err := buyest.Estimate(in)
	if err != nil {
		t.Fatalf("estimate refused a valid input: %v", err)
	}
	second, err := buyest.Estimate(in)
	if err != nil {
		t.Fatalf("estimate refused a valid input: %v", err)
	}
	if in != before {
		t.Errorf("input was changed: %+v, want %+v", in, before)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("same input gave two answers: %+v then %+v", first, second)
	}
}

func assertRefusal(t *testing.T, in buyest.Input, want error) {
	t.Helper()
	out, err := buyest.Estimate(in)
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	if !reflect.DeepEqual(out, buyest.Output{}) {
		t.Fatalf("got output %+v, want the zero output", out)
	}
}
