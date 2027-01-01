package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Built-in protocol ids.
const (
	PresetSingle            = "builtin.single-model"
	PresetAdversarialReview = "builtin.adversarial-review"
	PresetDraftVerify       = "builtin.draft-and-verify"
	PresetCouncilVote       = "builtin.council-vote"
	PresetMajorityVote      = "builtin.majority-vote"
	PresetDebate            = "builtin.debate"
	PresetMixtureOfAgents   = "builtin.mixture-of-agents"
	PresetSideBySide        = "builtin.side-by-side"
)

// UserTask is the round input that names the user's task.
const UserTask = "user_task"

// Preset edit refusals.
var (
	ErrNotPreset   = errors.New("protocol: not a built-in preset")
	ErrEditID      = errors.New("protocol: an edited copy needs a new, non-builtin id")
	ErrPresetGuard = errors.New("protocol: a preset carries a forbidden guard field")
)

// Presets returns the built-in protocols in a fixed order. Every record has
// builtin set and is structurally valid under the G8-16 rules; the author
// key and release signature are left empty because the release tooling signs
// them and the caller checks that signature with Verify. The records carry no
// guard field of any kind: the format refuses one, so the injection guard is
// always on for every preset and only a separate signed, logged per-task
// admin override (owner ruling Dec 16) can lift it, never the protocol file.
// Each call returns fresh copies, so a caller cannot change the built-ins.
func Presets() []File {
	out := make([]File, 0, 8)
	for _, mk := range presetBuilders {
		out = append(out, mk())
	}
	return out
}

// Preset returns one built-in protocol by id.
func Preset(id string) (File, bool) {
	for _, f := range Presets() {
		if f.ID == id {
			return f, true
		}
	}
	return File{}, false
}

// EditPreset returns an editable copy of the built-in preset id under newID.
// The copy is not builtin, starts at version 1 and carries no author or
// signature; the household signs it like any user protocol. The preset
// itself never changes.
func EditPreset(id, newID string) (File, error) {
	f, ok := Preset(id)
	if !ok {
		return File{}, fmt.Errorf("%w: %s", ErrNotPreset, id)
	}
	if newID == "" || newID == id {
		return File{}, ErrEditID
	}
	if _, clash := Preset(newID); clash {
		return File{}, ErrEditID
	}
	f.ID = newID
	f.Version = 1
	f.Builtin = false
	f.AuthorKey = ""
	f.Signature = ""
	return f, nil
}

// CheckPresetGuard reports ErrPresetGuard when f's canonical bytes carry any
// field the format forbids (guard, override, disable, skip or a duration).
func CheckPresetGuard(f File) error {
	if err := scanForbidden(toAny(f)); err != nil {
		return fmt.Errorf("%w: %v", ErrPresetGuard, err)
	}
	return nil
}

var presetBuilders = []func() File{
	presetSingle, presetAdversarialReview, presetDraftVerify, presetCouncilVote,
	presetMajorityVote, presetDebate, presetMixtureOfAgents, presetSideBySide,
}

func builtin(id, name, desc string, roles []Role, rounds []Round, winner string, stop Stop) File {
	return File{
		ID: id, Version: 1, Name: name, Description: desc, Builtin: true,
		Roles: roles, Rounds: rounds, Winner: winner, Stop: stop,
	}
}

func role(id, kind string, count int) Role {
	return Role{ID: id, Kind: kind, Count: count, Category: "general"}
}

func taskRound(id, vis string, who ...string) Round {
	return Round{ID: id, Participants: who, Task: UserTask, Visibility: vis}
}

func fromRound(id string, from []string, vis string, who ...string) Round {
	return Round{ID: id, Participants: who, FromRounds: from, Visibility: vis}
}

func presetSingle() File {
	return builtin(PresetSingle, "Single model",
		"One model answers the task.",
		[]Role{role("worker", "worker", 1)},
		[]Round{taskRound("answer", "open", "worker")},
		"single", Stop{MaxRounds: 1, MaxRevisions: 1, Condition: "rounds_done"})
}

func presetAdversarialReview() File {
	checker := role("checker", "checker", 1)
	checker.DifferentFamilyFrom = "worker"
	return builtin(PresetAdversarialReview, "Adversarial Review Mode",
		"A worker answers and a checker from a different model family reviews it; the worker revises until the checker accepts or the revision limit is reached.",
		[]Role{role("worker", "worker", 1), checker},
		[]Round{
			taskRound("work", "open", "worker"),
			fromRound("check", []string{"work"}, "open", "checker"),
			fromRound("revise", []string{"work", "check"}, "open", "worker"),
		},
		"checker_accept", Stop{MaxRounds: 3, MaxRevisions: 3, Condition: "accepted"})
}

func presetDraftVerify() File {
	return builtin(PresetDraftVerify, "Draft and verify",
		"A drafter writes an answer and a verifier checks it.",
		[]Role{role("drafter", "drafter", 1), role("verifier", "verifier", 1)},
		[]Round{
			taskRound("draft", "open", "drafter"),
			fromRound("verify", []string{"draft"}, "open", "verifier"),
		},
		"verifier_pass", Stop{MaxRounds: 2, MaxRevisions: 1, Condition: "accepted"})
}

func presetCouncilVote() File {
	return builtin(PresetCouncilVote, "Council vote",
		"Members answer on their own, then rank the anonymized answers; the best ranked answer wins and a tie falls back to majority. No member is eliminated.",
		[]Role{role("members", "member", 3)},
		[]Round{
			taskRound("answer", "blind", "members"),
			fromRound("rank", []string{"answer"}, "blind", "members"),
		},
		"peer_rank", Stop{MaxRounds: 2, MaxRevisions: 1, Condition: "rounds_done"})
}

func presetMajorityVote() File {
	return builtin(PresetMajorityVote, "Majority vote",
		"Members answer on their own; the answer most members give wins.",
		[]Role{role("members", "member", 3)},
		[]Round{taskRound("answer", "blind", "members")},
		"majority", Stop{MaxRounds: 1, MaxRevisions: 1, Condition: "rounds_done"})
}

func presetDebate() File {
	return builtin(PresetDebate, "Debate",
		"Two debaters argue over a fixed number of rounds and a judge picks the winner.",
		[]Role{role("debaters", "member", 2), role("judge", "judge", 1)},
		[]Round{
			taskRound("opening", "open", "debaters"),
			fromRound("rebuttal", []string{"opening"}, "open", "debaters"),
			fromRound("closing", []string{"rebuttal"}, "open", "debaters"),
			fromRound("decide", []string{"opening", "rebuttal", "closing"}, "open", "judge"),
		},
		"judge_pick", Stop{MaxRounds: 4, MaxRevisions: 1, Condition: "rounds_done"})
}

func presetMixtureOfAgents() File {
	return builtin(PresetMixtureOfAgents, "Mixture of agents",
		"Several models propose answers and an aggregator compiles one answer from them.",
		[]Role{role("proposers", "member", 3), role("aggregator", "aggregator", 1)},
		[]Round{
			taskRound("propose", "blind", "proposers"),
			fromRound("aggregate", []string{"propose"}, "open", "aggregator"),
		},
		"chair_compile", Stop{MaxRounds: 2, MaxRevisions: 1, Condition: "rounds_done"})
}

func presetSideBySide() File {
	return builtin(PresetSideBySide, "Side-by-side compare",
		"Two models answer the same task and the user picks the answer to keep.",
		[]Role{role("contenders", "member", 2)},
		[]Round{taskRound("answer", "blind", "contenders")},
		"user_pick", Stop{MaxRounds: 1, MaxRevisions: 1, Condition: "rounds_done"})
}

// toAny turns f into its generic JSON form for the forbidden-field scan.
func toAny(f File) any {
	b, err := json.Marshal(f)
	if err != nil {
		return nil
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	return v
}
