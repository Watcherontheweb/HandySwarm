package community

import (
	"errors"
	"testing"
)

func optTestFile() OptFile {
	return OptFile{Items: []OptItem{
		{ID: "opt-1", Kind: OptKindTweak, Label: "tweak one"},
		{ID: "opt-2", Kind: OptKindModel, Label: "model two"},
		{ID: "opt-3", Kind: OptKindInsight, Label: "insight three"},
		{ID: "opt-4", Kind: OptKindBuy, Label: "buy four"},
	}}
}

func optTestModel(opts []Option) Option {
	for _, o := range opts {
		if o.Kind == OptKindModel {
			return o
		}
	}
	return Option{}
}

func TestG10Optimize_AvailableAtLevel1(t *testing.T) {
	got := DailyOptions(optTestFile(), Settings{Level: 1})
	if len(got) != 4 {
		t.Fatalf("level 1 must see every regular option, got %d", len(got))
	}
}

func TestG10Optimize_NoApplyWithoutPick(t *testing.T) {
	opts := DailyOptions(optTestFile(), Settings{Level: 1})
	for _, o := range opts {
		if err := o.Apply(false); !errors.Is(err, ErrNotPicked) {
			t.Fatalf("option %s applied without a pick: %v", o.ID, err)
		}
	}
}

func TestG10Optimize_PickedApplies(t *testing.T) {
	opts := DailyOptions(optTestFile(), Settings{Level: 1})
	for _, o := range opts {
		if o.Kind == OptKindModel {
			continue
		}
		if err := o.Apply(true); err != nil {
			t.Fatalf("picked option %s refused: %v", o.ID, err)
		}
	}
}

func TestG10Optimize_WideningDropped(t *testing.T) {
	file := OptFile{Items: []OptItem{
		{ID: "ok-1", Kind: OptKindTweak, Label: "fine"},
		{ID: "bad-1", Kind: OptKindTweak, Label: "widens permission", Widens: WidensPermission},
		{ID: "bad-2", Kind: OptKindModel, Label: "widens cap", Widens: WidensCap},
		{ID: "bad-3", Kind: OptKindInsight, Label: "widens cloud", Widens: WidensCloud},
	}}
	got := DailyOptions(file, Settings{Level: 1})
	if len(got) != 1 || got[0].ID != "ok-1" {
		t.Fatalf("widening options must be dropped, got %+v", got)
	}
	drops := DailyDrops(file)
	if len(drops) != 3 {
		t.Fatalf("every dropped option needs a reason, got %d", len(drops))
	}
	for _, d := range drops {
		if d.Reason == "" {
			t.Fatalf("drop %s has no reason", d.ID)
		}
	}
}

func TestG10Optimize_UnknownWidenScopeDropped(t *testing.T) {
	file := OptFile{Items: []OptItem{
		{ID: "bad-1", Kind: OptKindBuy, Label: "widens mystery", Widens: "mystery"},
	}}
	got := DailyOptions(file, Settings{Level: 1})
	if len(got) != 0 {
		t.Fatalf("an unknown widen scope must be dropped, got %+v", got)
	}
	drops := DailyDrops(file)
	if len(drops) != 1 || drops[0].Reason == "" {
		t.Fatalf("an unknown widen scope needs a reason, got %+v", drops)
	}
}

func TestG10Optimize_UnknownKindDropped(t *testing.T) {
	file := OptFile{Items: []OptItem{
		{ID: "bad-1", Kind: "nonsense", Label: "unknown kind"},
	}}
	got := DailyOptions(file, Settings{Level: 1})
	if len(got) != 0 {
		t.Fatalf("an unknown kind must be dropped, got %+v", got)
	}
	drops := DailyDrops(file)
	if len(drops) != 1 || drops[0].Reason == "" {
		t.Fatalf("an unknown kind needs a reason, got %+v", drops)
	}
}

func TestG10Optimize_ModelOptionRequestOnly(t *testing.T) {
	opts := DailyOptions(optTestFile(), Settings{Level: 1})
	model := optTestModel(opts)
	if model.ID == "" {
		t.Fatal("the daily file must carry a model option")
	}
	if err := model.Apply(true); !errors.Is(err, ErrModelNeedsApproval) {
		t.Fatalf("a model option must not apply directly: %v", err)
	}
	req, ok := model.ApprovalRequest()
	if !ok {
		t.Fatal("a model option must produce a passkey approval request")
	}
	if req.OptionID != model.ID {
		t.Fatalf("request names the wrong option: %s", req.OptionID)
	}
	for _, o := range opts {
		if o.Kind == OptKindModel {
			continue
		}
		if _, ok := o.ApprovalRequest(); ok {
			t.Fatalf("option %s must not produce a model request", o.ID)
		}
	}
}
