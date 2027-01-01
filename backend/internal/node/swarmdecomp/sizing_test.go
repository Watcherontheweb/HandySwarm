package swarmdecomp

import (
	"net"
	"strings"
	"testing"
)

func TestValidateWorkers_LargeContextAccepted(t *testing.T) {
	ws := []Worker{
		{ID: "w-1m", Role: RoleCoder, NCtx: 1_048_576, OutputReservation: 16384, CapabilityScore: 0.90, Endpoint: "http://192.0.2.10:8080", Awake: true},
		{ID: "w-2m", Role: RolePlanner, NCtx: 2_097_152, OutputReservation: 32768, CapabilityScore: 0.98, Endpoint: "https://198.51.100.20:8443", Awake: true},
		{ID: "w-4m", Role: RoleGeneral, NCtx: 4_194_304, OutputReservation: 65536, CapabilityScore: 0.95, Endpoint: "http://203.0.113.30:9000", Awake: true},
	}
	if err := ValidateWorkers(ws, PoolConfig{}); err != nil {
		t.Fatalf("expected 1M/2M/4M workers valid, got error: %v", err)
	}
}

func TestValidateWorkers_RejectsInvalidConfigs(t *testing.T) {
	unspec4 := "http://" + net.IPv4zero.String() + ":8080"
	unspec6 := "http://[" + net.IPv6unspecified.String() + "]:8080"

	cases := []struct {
		name string
		ws   []Worker
		cfg  PoolConfig
		want string
	}{
		{
			name: "below min n_ctx",
			ws:   []Worker{{ID: "tiny", Role: RoleCoder, NCtx: 1024, OutputReservation: 256, Awake: true}},
			want: "out of range",
		},
		{
			name: "above default 16M ceiling",
			ws:   []Worker{{ID: "huge", Role: RoleCoder, NCtx: DefaultMaxNCtx + 1, OutputReservation: 1024, Awake: true}},
			want: "out of range",
		},
		{
			name: "output_reservation >= n_ctx",
			ws:   []Worker{{ID: "bad-out", Role: RoleCoder, NCtx: 32768, OutputReservation: 32768, Awake: true}},
			want: "output_reservation",
		},
		{
			name: "duplicate id",
			ws: []Worker{
				{ID: "dup", Role: RoleCoder, NCtx: 65536, OutputReservation: 4096, Awake: true},
				{ID: "dup", Role: RoleChecker, NCtx: 65536, OutputReservation: 4096, Awake: true},
			},
			want: "duplicate id",
		},
		{
			name: "hostname rejected",
			ws:   []Worker{{ID: "host", Role: RoleCoder, NCtx: 65536, OutputReservation: 4096, Endpoint: "http://worker.example:8080", Awake: true}},
			want: "bad_host",
		},
		{
			name: "unspecified ipv4 rejected",
			ws:   []Worker{{ID: "u4", Role: RoleCoder, NCtx: 65536, OutputReservation: 4096, Endpoint: unspec4, Awake: true}},
			want: "unspecified",
		},
		{
			name: "unspecified ipv6 rejected",
			ws:   []Worker{{ID: "u6", Role: RoleCoder, NCtx: 65536, OutputReservation: 4096, Endpoint: unspec6, Awake: true}},
			want: "unspecified",
		},
		{
			name: "custom max_n_ctx respected",
			ws:   []Worker{{ID: "w-32m", Role: RoleCoder, NCtx: 33_554_432, OutputReservation: 65536, Awake: true}},
			cfg:  PoolConfig{MaxNCtx: 16_777_216},
			want: "out of range",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateWorkers(tc.ws, tc.cfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %q", tc.want, err.Error())
			}
		})
	}
}

func TestSwarmRelativeTiers_No32KHardCutoff(t *testing.T) {
	bigSwarm := []Worker{
		{ID: "coder-1m", Role: RoleCoder, NCtx: 1_000_000, OutputReservation: 16_000, CapabilityScore: 0.85, Awake: true},
		{ID: "coder-2m", Role: RoleCoder, NCtx: 2_000_000, OutputReservation: 32_000, CapabilityScore: 0.95, Awake: true},
	}
	oh := BudgetOverhead{SystemTokens: 2000, ContractTokens: 2000}

	// 120K tokens would have been forced to split under legacy 32768 cutoff;
	// on a 1M/2M swarm it is TierSmall and fits whole on the smaller 1M worker.
	dec, err := PickWorker(bigSwarm, RoleCoder, 120_000, oh, DefaultWholeJobUtilization)
	if err != nil {
		t.Fatalf("PickWorker failed on 1M/2M swarm: %v", err)
	}
	if !dec.FitsWhole {
		t.Fatalf("expected 120K job to fit whole on 1M/2M swarm")
	}
	if dec.Tier != TierSmall {
		t.Fatalf("expected TierSmall on 1M/2M swarm, got %s", dec.Tier)
	}
	if dec.WorkerID != "coder-1m" {
		t.Fatalf("expected smallest fitting worker coder-1m to preserve coder-2m, got %s", dec.WorkerID)
	}

	// On a 32K/64K swarm, the exact same 120K job is TierOverflow.
	smallSwarm := []Worker{
		{ID: "coder-32k", Role: RoleCoder, NCtx: 32768, OutputReservation: 4096, CapabilityScore: 0.70, Awake: true},
		{ID: "coder-64k", Role: RoleCoder, NCtx: 65536, OutputReservation: 4096, CapabilityScore: 0.80, Awake: true},
	}
	decSmall, err := PickWorker(smallSwarm, RoleCoder, 120_000, oh, DefaultWholeJobUtilization)
	if err == nil || decSmall.Tier != TierOverflow || decSmall.FitsWhole {
		t.Fatalf("expected TierOverflow on 32K/64K swarm, got dec=%+v err=%v", decSmall, err)
	}
}

func TestCheckUnitFit_EnforcesContextCeiling(t *testing.T) {
	w := Worker{ID: "w1", Role: RoleCoder, NCtx: 65536, OutputReservation: 8192, Awake: true}
	if err := CheckUnitFit(w, 2000, 3000, 52344); err != nil {
		t.Fatalf("exact fit should pass, got: %v", err)
	}
	if err := CheckUnitFit(w, 2000, 3000, 52345); err == nil {
		t.Fatalf("1 token over NCtx must fail closed")
	}
}

func TestPickStrongestPlanner_SkipsAsleep(t *testing.T) {
	ws := []Worker{
		{ID: "asleep-best", Role: RolePlanner, NCtx: 2_000_000, OutputReservation: 16384, CapabilityScore: 0.99, Awake: false},
		{ID: "awake-mid", Role: RoleCoder, NCtx: 1_000_000, OutputReservation: 16384, CapabilityScore: 0.88, Awake: true},
		{ID: "awake-best", Role: RoleGeneral, NCtx: 2_000_000, OutputReservation: 16384, CapabilityScore: 0.95, Awake: true},
	}
	p, err := PickStrongestPlanner(ws)
	if err != nil {
		t.Fatalf("PickStrongestPlanner error: %v", err)
	}
	if p.ID != "awake-best" {
		t.Fatalf("expected awake-best, got %s", p.ID)
	}
}
