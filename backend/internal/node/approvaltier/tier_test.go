package approvaltier

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func tierSeed(b byte) [32]byte {
	var s [32]byte
	s[0] = b
	return s
}

func tierKey(b byte) ed25519.PrivateKey {
	seed := tierSeed(b)
	return ed25519.NewKeyFromSeed(seed[:])
}

func tierKeys() map[string]ed25519.PrivateKey {
	return map[string]ed25519.PrivateKey{
		"owner-1":   tierKey(1),
		"coowner-1": tierKey(2),
	}
}

func tierAdminKey(principal string) (ed25519.PublicKey, bool) {
	priv, ok := tierKeys()[principal]
	if !ok {
		return nil, false
	}
	return priv.Public().(ed25519.PublicKey), true
}

func tierTable(t *testing.T) *Table {
	t.Helper()
	return New(tierAdminKey)
}

// tierResetDefaultTable clears the package-level default table so a test that
// goes through the package functions does not inherit the widened list, the
// journal or the sequence number left behind by an earlier test, or by an
// earlier repetition of the same test binary. It resets at the start and again
// in cleanup, and it clears the installed admin keys with the rest.
func tierResetDefaultTable(t *testing.T) {
	t.Helper()
	reset := func() {
		defaultTable.mu.Lock()
		defaultTable.widened = map[string]bool{}
		defaultTable.journal = nil
		defaultTable.seq = 0
		defaultTable.mu.Unlock()
	}
	reset()
	t.Cleanup(func() {
		SetAdminKeys(nil)
		reset()
	})
}

func tierSign(t *testing.T, priv ed25519.PrivateKey, op, principal string, e AutoAllowEntry) SignedAdmin {
	t.Helper()
	body := Preimage(op, principal, e)
	return SignedAdmin{
		Principal: principal,
		Origin:    OriginAdmin,
		Body:      body,
		Sig:       ed25519.Sign(priv, body),
	}
}

func tierWidenEntry() AutoAllowEntry {
	return AutoAllowEntry{Point: PointToolCall, Action: ActionToolLow}
}

// tierProbeActions are the actions tried against every hard gate point.
var tierProbeActions = []string{
	"",
	"any",
	ActionToolLowReversible,
	ActionToolLow,
	ActionEgressAllow,
	ActionEgressOutbound,
	ActionDockSend,
	ActionDockSpend,
}

func TestG3ApprovalTier_ToolRiskClassMapping(t *testing.T) {
	tbl := tierTable(t)
	cases := []struct {
		action string
		want   Level
	}{
		{ActionToolLowReversible, LevelAutoAllow},
		{ActionToolLowIrrevers, LevelAsk},
		{ActionToolLowOutScope, LevelAsk},
		{ActionToolLow, LevelAsk},
		{ActionToolMedium, LevelAsk},
		{ActionToolHigh, LevelAsk},
		{ActionToolRefuse, LevelRefuse},
	}
	for _, c := range cases {
		if got := tbl.Tier(PointToolCall, c.action); got != c.want {
			t.Errorf("tool class %q: got %v want %v", c.action, got, c.want)
		}
	}
}

func TestG3ApprovalTier_ToolRefuseIsNeverLifted(t *testing.T) {
	tbl := tierTable(t)
	e := AutoAllowEntry{Point: PointToolCall, Action: ActionToolRefuse}
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); !errors.Is(err, ErrRefuse) {
		t.Fatalf("refused tool action was widened: %v", err)
	}
	if got := tbl.Tier(PointToolCall, ActionToolRefuse); got != LevelRefuse {
		t.Fatalf("refuse became %v", got)
	}
}

func TestG3ApprovalTier_AlreadyAutoAllowNotWidenable(t *testing.T) {
	tbl := tierTable(t)
	e := AutoAllowEntry{Point: PointToolCall, Action: ActionToolLowReversible}
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); !errors.Is(err, ErrNotWidenable) {
		t.Fatalf("got %v want the not-widenable refusal", err)
	}
	if tbl.Widened(e.Point, e.Action) {
		t.Fatal("an already auto-allowed entry landed on the widened list")
	}
	if got := tbl.Tier(e.Point, e.Action); got != LevelAutoAllow {
		t.Fatalf("tier became %v", got)
	}
}

func TestG3ApprovalTier_EgressNewDomainAsks(t *testing.T) {
	tbl := tierTable(t)
	for _, a := range []string{ActionEgressNewDomain, ActionEgressAllow} {
		if got := tbl.Tier(PointEgressDomain, a); got != LevelAsk {
			t.Errorf("egress %q: got %v want ask", a, got)
		}
	}
}

func TestG3ApprovalTier_EgressOutboundIsHardGate(t *testing.T) {
	tbl := tierTable(t)
	if got := tbl.Tier(PointEgressDomain, ActionEgressOutbound); got != LevelHardGate {
		t.Fatalf("egress outbound: got %v want hard_gate", got)
	}
}

func TestG3ApprovalTier_DockActions(t *testing.T) {
	tbl := tierTable(t)
	for _, a := range []string{ActionDockTool, ActionDockSend, ActionDockNativeUI} {
		if got := tbl.Tier(PointDockAction, a); got != LevelAsk {
			t.Errorf("dock %q: got %v want ask", a, got)
		}
	}
	for _, a := range []string{ActionDockInstall, ActionDockModelChange, ActionDockSpend, ActionDockDelete} {
		if got := tbl.Tier(PointDockAction, a); got != LevelHardGate {
			t.Errorf("dock %q: got %v want hard_gate", a, got)
		}
	}
}

func TestG3ApprovalTier_UnknownPointIsAsk(t *testing.T) {
	tierResetDefaultTable(t)
	tbl := tierTable(t)
	if got := tbl.Tier("no-such-point", "no-such-action"); got != LevelAsk {
		t.Fatalf("unknown point: got %v want ask", got)
	}
	if got := Tier("no-such-point", ActionToolLowReversible); got != LevelAsk {
		t.Fatalf("package Tier unknown point: got %v want ask", got)
	}
}

func TestG3ApprovalTier_UnknownActionIsAsk(t *testing.T) {
	tbl := tierTable(t)
	if got := tbl.Tier(PointToolCall, "tool.unknown"); got != LevelAsk {
		t.Fatalf("unknown action: got %v want ask", got)
	}
	if got := tbl.Tier(PointEgressDomain, "egress.unknown"); got != LevelAsk {
		t.Fatalf("unknown egress action: got %v want ask", got)
	}
}

func TestG3ApprovalTier_HardGateModelDownload(t *testing.T) {
	tierHardGatePoint(t, PointModelDownload)
}

func TestG3ApprovalTier_HardGateLocalImport(t *testing.T) {
	tierHardGatePoint(t, PointLocalImport)
}

func TestG3ApprovalTier_HardGateCatalogAdd(t *testing.T) {
	tierHardGatePoint(t, PointCatalogAdd)
}

func TestG3ApprovalTier_HardGateCatalogSettings(t *testing.T) {
	tierHardGatePoint(t, PointCatalogSet)
}

func TestG3ApprovalTier_HardGateCatalogRetire(t *testing.T) {
	tierHardGatePoint(t, PointCatalogRetire)
}

func TestG3ApprovalTier_HardGateCheatFlagClear(t *testing.T) {
	tierHardGatePoint(t, PointCheatClear)
}

func TestG3ApprovalTier_HardGateCheatFlagConfirm(t *testing.T) {
	tierHardGatePoint(t, PointCheatConfirm)
}

func TestG3ApprovalTier_HardGateAgentModelChange(t *testing.T) {
	tierHardGatePoint(t, PointAgentModel)
}

func TestG3ApprovalTier_HardGateGuardRelease(t *testing.T) {
	tierHardGatePoint(t, PointGuardRelease)
}

func TestG3ApprovalTier_HardGateGuardTaskOverride(t *testing.T) {
	tierHardGatePoint(t, PointGuardOverride)
}

func TestG3ApprovalTier_HardGateAppInstall(t *testing.T) {
	tierHardGatePoint(t, PointAppInstall)
}

func TestG3ApprovalTier_HardGateAppEnable(t *testing.T) {
	tierHardGatePoint(t, PointAppEnable)
}

func TestG3ApprovalTier_HardGateAppGrantWiden(t *testing.T) {
	tierHardGatePoint(t, PointAppGrantWiden)
}

func TestG3ApprovalTier_HardGateSharingOptIn(t *testing.T) {
	tierHardGatePoint(t, PointSharingOptIn)
}

func TestG3ApprovalTier_HardGatePolicySettings(t *testing.T) {
	tierHardGatePoint(t, PointPolicySet)
}

func TestG3ApprovalTier_HardGateCloudSettings(t *testing.T) {
	tierHardGatePoint(t, PointCloudSet)
}

func TestG3ApprovalTier_HardGateProductUpdate(t *testing.T) {
	tierHardGatePoint(t, PointProductUpdate)
}

func TestG3ApprovalTier_HardGateProductRollback(t *testing.T) {
	tierHardGatePoint(t, PointProductRoll)
}

func TestG3ApprovalTier_HardGateSpending(t *testing.T) {
	tierHardGatePoint(t, PointSpending)
}

func TestG3ApprovalTier_HardGateDeleting(t *testing.T) {
	tierHardGatePoint(t, PointDeleting)
}

func TestG3ApprovalTier_HardGateGoingPublic(t *testing.T) {
	tierHardGatePoint(t, PointGoingPublic)
}

func TestG3ApprovalTier_HardGateOutbound(t *testing.T) {
	tierHardGatePoint(t, PointOutbound)
}

func tierHardGatePoint(t *testing.T, point string) {
	t.Helper()
	tbl := tierTable(t)
	if !HardGate(point) {
		t.Fatalf("%s is not named as a hard gate", point)
	}
	for _, action := range tierProbeActions {
		if got := tbl.Tier(point, action); got != LevelHardGate {
			t.Errorf("%s with action %q: got %v want hard_gate", point, action, got)
		}
	}
}

func TestG3ApprovalTier_NoInputLowersHardGate(t *testing.T) {
	tbl := tierTable(t)
	priv := tierKeys()["owner-1"]
	for _, point := range HardGatePoints() {
		e := AutoAllowEntry{Point: point, Action: ActionToolLowReversible}
		err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e))
		if !errors.Is(err, ErrHardGate) {
			t.Errorf("%s: widening a hard gate point returned %v", point, err)
		}
		if tbl.Widened(point, ActionToolLowReversible) {
			t.Errorf("%s: a hard gate point landed on the widened list", point)
		}
		if got := tbl.Tier(point, ActionToolLowReversible); got != LevelHardGate {
			t.Errorf("%s: tier became %v after a refused widening", point, got)
		}
	}
}

func TestG3ApprovalTier_WideningNamesHardGateRefused(t *testing.T) {
	tbl := tierTable(t)
	priv := tierKeys()["owner-1"]
	for _, point := range HardGatePoints() {
		for _, action := range tierProbeActions {
			e := AutoAllowEntry{Point: point, Action: action}
			err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e))
			if !errors.Is(err, ErrHardGate) {
				t.Errorf("%s %q: got %v want the hard gate refusal", point, action, err)
			}
		}
	}
	if len(tbl.AutoAllowList()) != 0 {
		t.Fatalf("the widened list is not empty: %v", tbl.AutoAllowList())
	}
}

func TestG3ApprovalTier_AdminSignedWideningAcceptedAndLogged(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if got := tbl.Tier(e.Point, e.Action); got != LevelAsk {
		t.Fatalf("before widening: got %v want ask", got)
	}
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); err != nil {
		t.Fatalf("signed widening refused: %v", err)
	}
	if got := tbl.Tier(e.Point, e.Action); got != LevelAutoAllow {
		t.Fatalf("after widening: got %v want auto_allow", got)
	}
	list := tbl.AutoAllowList()
	if len(list) != 1 || list[0] != e {
		t.Fatalf("widened list is %v", list)
	}
	j := tbl.Journal()
	if len(j) != 1 {
		t.Fatalf("journal is %v", j)
	}
	if j[0].Op != OpAdd || j[0].Entry != e || j[0].Principal != "owner-1" || j[0].Seq != 1 {
		t.Fatalf("journal line is %+v", j[0])
	}
}

func TestG3ApprovalTier_WideningNeverLowersHardGateTier(t *testing.T) {
	tbl := tierTable(t)
	priv := tierKeys()["owner-1"]
	e := AutoAllowEntry{Point: PointEgressDomain, Action: ActionEgressOutbound}
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); !errors.Is(err, ErrHardGate) {
		t.Fatalf("got %v want the hard gate refusal", err)
	}
	e2 := AutoAllowEntry{Point: PointDockAction, Action: ActionDockSpend}
	if err := tbl.AddAutoAllow(e2, tierSign(t, priv, OpAdd, "owner-1", e2)); !errors.Is(err, ErrHardGate) {
		t.Fatalf("got %v want the hard gate refusal", err)
	}
	if got := tbl.Tier(PointEgressDomain, ActionEgressOutbound); got != LevelHardGate {
		t.Fatalf("egress outbound became %v", got)
	}
	if got := tbl.Tier(PointDockAction, ActionDockSpend); got != LevelHardGate {
		t.Fatalf("dock spend became %v", got)
	}
}

func TestG3ApprovalTier_UnsignedWideningRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	signed := tierSign(t, priv, OpAdd, "owner-1", e)
	signed.Sig = nil
	if err := tbl.AddAutoAllow(e, signed); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned widening: got %v want the unsigned refusal", err)
	}
	if tbl.Widened(e.Point, e.Action) {
		t.Fatal("an unsigned widening landed on the list")
	}
	if len(tbl.Journal()) != 0 {
		t.Fatal("an unsigned widening was journaled")
	}
}

func TestG3ApprovalTier_NonAdminWideningRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	body := Preimage(OpAdd, "adult-1", e)
	signed := SignedAdmin{
		Principal: "adult-1",
		Origin:    OriginAdmin,
		Body:      body,
		Sig:       ed25519.Sign(tierKey(9), body),
	}
	if err := tbl.AddAutoAllow(e, signed); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("non-admin widening: got %v want the not-admin refusal", err)
	}
	if tbl.Widened(e.Point, e.Action) {
		t.Fatal("a non-admin widening landed on the list")
	}
}

func TestG3ApprovalTier_AgentMadeWideningRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	signed := tierSign(t, priv, OpAdd, "owner-1", e)
	signed.Origin = OriginAgent
	if err := tbl.AddAutoAllow(e, signed); !errors.Is(err, ErrAgentMade) {
		t.Fatalf("agent-made widening: got %v want the agent refusal", err)
	}
	if tbl.Widened(e.Point, e.Action) {
		t.Fatal("an agent-made widening landed on the list")
	}
}

func TestG3ApprovalTier_ModelMadeWideningRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	signed := tierSign(t, priv, OpAdd, "owner-1", e)
	signed.Origin = OriginModel
	if err := tbl.AddAutoAllow(e, signed); !errors.Is(err, ErrAgentMade) {
		t.Fatalf("model-made widening: got %v want the agent refusal", err)
	}
}

func TestG3ApprovalTier_ServerMadeWideningRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	signed := tierSign(t, priv, OpAdd, "owner-1", e)
	signed.Origin = OriginServer
	if err := tbl.AddAutoAllow(e, signed); !errors.Is(err, ErrAgentMade) {
		t.Fatalf("server-made widening: got %v want the agent refusal", err)
	}
}

func TestG3ApprovalTier_BodyNotThePreimageRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	other := AutoAllowEntry{Point: PointDockAction, Action: ActionDockSend}
	priv := tierKeys()["owner-1"]
	signed := tierSign(t, priv, OpAdd, "owner-1", other)
	if err := tbl.AddAutoAllow(e, signed); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("replayed body: got %v want the signature refusal", err)
	}
	if tbl.Widened(e.Point, e.Action) {
		t.Fatal("a replayed body landed on the list")
	}
}

func TestG3ApprovalTier_OtherAdminsSignatureRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	body := Preimage(OpAdd, "owner-1", e)
	signed := SignedAdmin{
		Principal: "owner-1",
		Origin:    OriginAdmin,
		Body:      body,
		Sig:       ed25519.Sign(tierKey(2), body),
	}
	if err := tbl.AddAutoAllow(e, signed); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong key: got %v want the signature refusal", err)
	}
}

func TestG3ApprovalTier_NoAdminKeyHeldRefused(t *testing.T) {
	tbl := New(nil)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); !errors.Is(err, ErrNoAdminKey) {
		t.Fatalf("no key held: got %v want the no-key refusal", err)
	}
	if got := tbl.Tier(e.Point, e.Action); got != LevelAsk {
		t.Fatalf("tier became %v with no key held", got)
	}
}

func TestG3ApprovalTier_UnknownPointWideningRefused(t *testing.T) {
	tbl := tierTable(t)
	e := AutoAllowEntry{Point: "no-such-point", Action: ActionToolLow}
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); !errors.Is(err, ErrUnknownPoint) {
		t.Fatalf("unknown point: got %v want the unknown point refusal", err)
	}
}

func TestG3ApprovalTier_UnknownActionWideningRefused(t *testing.T) {
	tbl := tierTable(t)
	e := AutoAllowEntry{Point: PointToolCall, Action: "tool.unknown"}
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); !errors.Is(err, ErrUnknownAction) {
		t.Fatalf("unknown action: got %v want the unknown action refusal", err)
	}
}

func TestG3ApprovalTier_EmptyEntryRefused(t *testing.T) {
	tbl := tierTable(t)
	priv := tierKeys()["owner-1"]
	for _, e := range []AutoAllowEntry{{}, {Point: PointToolCall}, {Action: ActionToolLow}} {
		if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); !errors.Is(err, ErrBadEntry) {
			t.Errorf("empty entry %+v: got %v want the incomplete refusal", e, err)
		}
	}
}

func TestG3ApprovalTier_DuplicateWideningRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); err != nil {
		t.Fatalf("first widening refused: %v", err)
	}
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); !errors.Is(err, ErrAlreadyWidened) {
		t.Fatalf("duplicate widening: got %v want the already-widened refusal", err)
	}
	if len(tbl.Journal()) != 1 {
		t.Fatalf("journal is %v", tbl.Journal())
	}
}

func TestG3ApprovalTier_SignedRemovalLogged(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); err != nil {
		t.Fatalf("widening refused: %v", err)
	}
	if err := tbl.RemoveAutoAllow(e, tierSign(t, priv, OpRemove, "owner-1", e)); err != nil {
		t.Fatalf("removal refused: %v", err)
	}
	if tbl.Widened(e.Point, e.Action) {
		t.Fatal("the entry is still on the widened list")
	}
	if got := tbl.Tier(e.Point, e.Action); got != LevelAsk {
		t.Fatalf("after removal: got %v want ask", got)
	}
	j := tbl.Journal()
	if len(j) != 2 {
		t.Fatalf("journal is %v", j)
	}
	last := j[1]
	if last.Op != OpRemove || last.Entry != e || last.Principal != "owner-1" || last.Seq != 2 {
		t.Fatalf("removal line is %+v", last)
	}
}

func TestG3ApprovalTier_UnsignedRemovalRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); err != nil {
		t.Fatalf("widening refused: %v", err)
	}
	signed := tierSign(t, priv, OpRemove, "owner-1", e)
	signed.Sig = nil
	if err := tbl.RemoveAutoAllow(e, signed); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned removal: got %v want the unsigned refusal", err)
	}
	if !tbl.Widened(e.Point, e.Action) {
		t.Fatal("an unsigned removal took the entry off the list")
	}
}

func TestG3ApprovalTier_AgentMadeRemovalRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); err != nil {
		t.Fatalf("widening refused: %v", err)
	}
	signed := tierSign(t, priv, OpRemove, "owner-1", e)
	signed.Origin = OriginAgent
	if err := tbl.RemoveAutoAllow(e, signed); !errors.Is(err, ErrAgentMade) {
		t.Fatalf("agent-made removal: got %v want the agent refusal", err)
	}
	if !tbl.Widened(e.Point, e.Action) {
		t.Fatal("an agent-made removal took the entry off the list")
	}
}

func TestG3ApprovalTier_RemovalOfAbsentEntryRefused(t *testing.T) {
	tbl := tierTable(t)
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if err := tbl.RemoveAutoAllow(e, tierSign(t, priv, OpRemove, "owner-1", e)); !errors.Is(err, ErrNotWidened) {
		t.Fatalf("absent entry: got %v want the not-widened refusal", err)
	}
	if len(tbl.Journal()) != 0 {
		t.Fatal("a refused removal was journaled")
	}
}

func TestG3ApprovalTier_FixedTableIsNeverEdited(t *testing.T) {
	tierResetDefaultTable(t)
	tbl := tierTable(t)
	before := len(Points())
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if err := tbl.AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); err != nil {
		t.Fatalf("widening refused: %v", err)
	}
	if len(Points()) != before {
		t.Fatalf("the fixed table grew from %d to %d points", before, len(Points()))
	}
	if got := len(Actions(PointToolCall)); got != 7 {
		t.Fatalf("the tool call row has %d actions", got)
	}
	if got := Tier(PointToolCall, ActionToolLowReversible); got != LevelAutoAllow {
		t.Fatalf("the fixed row changed: %v", got)
	}
}

func TestG3ApprovalTier_DefaultTableWidening(t *testing.T) {
	tierResetDefaultTable(t)
	SetAdminKeys(tierAdminKey)
	e := tierWidenEntry()
	priv := tierKeys()["coowner-1"]
	if err := AddAutoAllow(e, tierSign(t, priv, OpAdd, "coowner-1", e)); err != nil {
		t.Fatalf("default table widening refused: %v", err)
	}
	if got := Tier(e.Point, e.Action); got != LevelAutoAllow {
		t.Fatalf("default table tier: got %v want auto_allow", got)
	}
	if err := RemoveAutoAllow(e, tierSign(t, priv, OpRemove, "coowner-1", e)); err != nil {
		t.Fatalf("default table removal refused: %v", err)
	}
	if got := Tier(e.Point, e.Action); got != LevelAsk {
		t.Fatalf("default table tier after removal: got %v want ask", got)
	}
	lines := Journal()
	if len(lines) != 2 {
		t.Fatalf("default journal is %v", lines)
	}
	for _, l := range lines {
		if strings.TrimSpace(l.Principal) == "" {
			t.Fatal("a journal line carries no signer")
		}
	}
}

// TestG3ApprovalTier_DefaultTableJournalStartsEmpty checks that the package
// level default table starts with an empty widened list, an empty journal and a
// sequence number that restarts at one, whatever an earlier test or an earlier
// repetition of this test binary left behind.
func TestG3ApprovalTier_DefaultTableJournalStartsEmpty(t *testing.T) {
	tierResetDefaultTable(t)
	SetAdminKeys(tierAdminKey)
	if got := Journal(); len(got) != 0 {
		t.Fatalf("the default journal starts with %d lines: %v", len(got), got)
	}
	if got := AutoAllowList(); len(got) != 0 {
		t.Fatalf("the default widened list starts with %d entries: %v", len(got), got)
	}
	e := tierWidenEntry()
	priv := tierKeys()["owner-1"]
	if err := AddAutoAllow(e, tierSign(t, priv, OpAdd, "owner-1", e)); err != nil {
		t.Fatalf("default table widening refused: %v", err)
	}
	if err := RemoveAutoAllow(e, tierSign(t, priv, OpRemove, "owner-1", e)); err != nil {
		t.Fatalf("default table removal refused: %v", err)
	}
	lines := Journal()
	if len(lines) != 2 {
		t.Fatalf("default journal is %v", lines)
	}
	if lines[0].Seq != 1 || lines[0].Op != OpAdd || lines[0].Entry != e || lines[0].Principal != "owner-1" {
		t.Fatalf("first journal line is %+v", lines[0])
	}
	if lines[1].Seq != 2 || lines[1].Op != OpRemove || lines[1].Entry != e || lines[1].Principal != "owner-1" {
		t.Fatalf("second journal line is %+v", lines[1])
	}
	if got := AutoAllowList(); len(got) != 0 {
		t.Fatalf("the widened list is not empty after removal: %v", got)
	}
	if got := Tier(e.Point, e.Action); got != LevelAsk {
		t.Fatalf("tier after removal: got %v want ask", got)
	}
}

func TestG3ApprovalTier_LevelString(t *testing.T) {
	cases := map[Level]string{
		LevelAutoAllow: "auto_allow",
		LevelAsk:       "ask",
		LevelHardGate:  "hard_gate",
		LevelRefuse:    "refuse",
	}
	for level, want := range cases {
		if got := level.String(); got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
	if got := Level(0).String(); got != "unset" {
		t.Errorf("zero level: got %q want unset", got)
	}
}
