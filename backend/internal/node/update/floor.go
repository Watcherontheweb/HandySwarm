package update

// Probe event kinds the floor rule recognises.
const (
	ProbeKindCheckpoint       = "checkpoint"
	ProbeKindSignIn           = "sign_in"
	ProbeKindTurn             = "turn"
	ProbeKindPeerSync         = "peer_sync"
	ProbeKindGatewayRoundTrip = "gateway_round_trip"
)

// Fixed reason codes returned by FloorReady. They are stable strings; no
// free text, no secrets, no paths.
const (
	ReasonTooFewProbes         = "too_few_probes"
	ReasonTooFewKinds          = "too_few_kinds"
	ReasonNoSignIn             = "no_sign_in"
	ReasonNoMajorityCheckpoint = "no_majority_checkpoint"
	ReasonNoReachablePeers     = "no_reachable_peers"
)

const (
	// MinDistinctProbes is the number of successful probes, each following a
	// distinct event, that must have completed before the floor may be
	// persisted.
	MinDistinctProbes = 5
	// MinKinds is the number of distinct event kinds required among those
	// probes when the node's roles can produce three or more kinds.
	MinKinds = 3
	// MinKindsReduced is the number of distinct event kinds required when
	// the node's roles can produce fewer than three kinds.
	MinKindsReduced = 2
)

// ProbeEvent is one probe result. Kind is the event kind, OK reports whether
// the probe succeeded, and Distinct is the event's own id: repeated Distinct
// ids count once.
type ProbeEvent struct {
	Kind     string
	OK       bool
	Distinct string
}

// Roles describes what the node's roles can produce and the quorum shape the
// floor rule must satisfy.
type Roles struct {
	// Kinds are the event kinds the node's roles can produce.
	Kinds []string
	// Solo reports a single-user node.
	Solo bool
	// QuorumSize is the number of members in the node's quorum.
	QuorumSize int
	// QuorumMajorityRound reports that a checkpoint round with a majority
	// completed. A one-member quorum counts its own checkpoint.
	QuorumMajorityRound bool
	// ReachablePeers is the number of peers the node can currently reach.
	ReachablePeers int
}

// FloorReady reports whether the version floor may be persisted for the given
// probe evidence and roles. It is pure: no clock, no I/O, no timers. A clock
// never makes the floor ready; only completed, distinct, successful probes
// lift the restriction.
//
// The floor may be persisted only after MinDistinctProbes successful probes,
// each following a distinct event (repeated Distinct ids count once), with at
// least MinKinds distinct kinds among them, or MinKindsReduced where the
// roles produce fewer than MinKinds kinds. A solo node needs at least one
// completed sign-in among them. A node whose quorum has more than one member
// needs a checkpoint round with a majority; a one-member quorum counts its
// own. Zero reachable peers never passes in a multi-member quorum.
//
// It returns true with no reasons when every rule holds. Otherwise it returns
// false with the fixed reason codes that failed, in a stable order.
func FloorReady(ev []ProbeEvent, roles Roles) (bool, []string) {
	seen := make(map[string]bool)
	kinds := make(map[string]bool)
	signIn := false
	checkpoint := false
	for _, e := range ev {
		if !e.OK || e.Kind == "" || e.Distinct == "" {
			continue
		}
		if seen[e.Distinct] {
			continue
		}
		seen[e.Distinct] = true
		kinds[e.Kind] = true
		switch e.Kind {
		case ProbeKindSignIn:
			signIn = true
		case ProbeKindCheckpoint:
			checkpoint = true
		}
	}

	var reasons []string
	if len(seen) < MinDistinctProbes {
		reasons = append(reasons, ReasonTooFewProbes)
	}
	needKinds := MinKinds
	if len(roles.Kinds) < MinKinds {
		needKinds = MinKindsReduced
	}
	if len(kinds) < needKinds {
		reasons = append(reasons, ReasonTooFewKinds)
	}
	if roles.Solo && !signIn {
		reasons = append(reasons, ReasonNoSignIn)
	}
	if roles.QuorumSize > 1 {
		if roles.ReachablePeers == 0 {
			reasons = append(reasons, ReasonNoReachablePeers)
		}
		if !roles.QuorumMajorityRound || !checkpoint {
			reasons = append(reasons, ReasonNoMajorityCheckpoint)
		}
	}
	if len(reasons) > 0 {
		return false, reasons
	}
	return true, nil
}
