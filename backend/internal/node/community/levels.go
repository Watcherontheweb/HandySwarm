// Package community holds the sharing levels and the signed opt-in rules for
// community contributions. Nothing is shared by default (single-user is the
// default). Raising a sharing level always needs a signed opt-in by an adult
// admin; lowering one never does, because a clock may only take power away.
// Nothing here is approved by a timer, an agent or the server. Default deny.
package community

import "errors"

// Sharing levels, lowest to highest. Level 1 shares nothing.
const (
	LevelNothing        = 1
	LevelRoundedNumbers = 2
	LevelSuiteScores    = 3
	LevelRealUse        = 4
	LevelSettingsFiles  = 5
)

// Optimization levels.
const (
	OptBasic        = "basic"
	OptOptimization = "optimization"
	OptMaximum      = "maximum"
)

var (
	ErrBadLevel             = errors.New("community: sharing level is out of range")
	ErrBadOptLevel          = errors.New("community: optimization level is unknown")
	ErrNeedsSignedOptIn     = errors.New("community: raising the sharing level needs a signed opt-in by an adult admin")
	ErrMaxNeedsContributing = errors.New("community: maximum optimization needs a contributing level of at least 2")
	ErrUnknownField         = errors.New("community: unknown shareable field")
	ErrNeverShared          = errors.New("community: field is never shared")
)

// Settings is the sharing state of one household.
type Settings struct {
	Level    int
	OptLevel string
	Signed   bool
}

// Default is level 1 (nothing shared) with basic optimization.
func Default() Settings {
	return Settings{Level: LevelNothing, OptLevel: OptBasic}
}

// Contributing reports whether the household contributes at all: maximum
// optimization is only available to contributors (level >= 2).
func Contributing(s Settings) bool { return s.Level >= LevelRoundedNumbers }

// fieldLevels maps each shareable field name to the minimum level that shares it.
var fieldLevels = map[string]int{
	// The coarse bucket every contributed row is filed under (G10-12,
	// proposed default): without it no rounded number can be aggregated.
	"category":          LevelRoundedNumbers,
	"subtype":           LevelRoundedNumbers,
	"day":               LevelRoundedNumbers,
	"speed_rounded":     LevelRoundedNumbers,
	"memory_rounded":    LevelRoundedNumbers,
	"suite_score":       LevelSuiteScores,
	"real_use_category": LevelRealUse,
	"real_use_outcome":  LevelRealUse,
	"settings_files":    LevelSettingsFiles,
}

// neverShared lists fields that no level ever shares (proposed default O19).
var neverShared = map[string]bool{
	"prompts":      true,
	"outputs":      true,
	"files":        true,
	"identity":     true,
	"ip":           true,
	"cheat_flags":  true,
	"style_scores": true,
}

// SetLevel moves the sharing level. Raising it needs a signed opt-in by an
// adult admin; lowering it never needs a signature. When the level drops below
// the contributing level, maximum optimization falls back to optimization at
// once (O24).
func SetLevel(cur Settings, nextLevel int, signedOptIn bool) (Settings, error) {
	if nextLevel < LevelNothing || nextLevel > LevelSettingsFiles {
		return cur, ErrBadLevel
	}
	if nextLevel > cur.Level && !signedOptIn {
		return cur, ErrNeedsSignedOptIn
	}
	out := cur
	out.Level = nextLevel
	if out.Level < LevelRoundedNumbers && out.OptLevel == OptMaximum {
		out.OptLevel = OptOptimization
	}
	return out, nil
}

// SetOptLevel changes the optimization level. Maximum requires a contributing
// level (level >= 2) and is refused otherwise.
func SetOptLevel(cur Settings, next string) (Settings, error) {
	switch next {
	case OptBasic, OptOptimization, OptMaximum:
	default:
		return cur, ErrBadOptLevel
	}
	if next == OptMaximum && !Contributing(cur) {
		return cur, ErrMaxNeedsContributing
	}
	out := cur
	out.OptLevel = next
	return out, nil
}

// Allowed reports whether the field may be shared at the current level.
// Unknown fields and never-shared fields are refused with an error; a known
// field below its minimum level is simply not allowed.
func Allowed(s Settings, field string) (bool, error) {
	if neverShared[field] {
		return false, ErrNeverShared
	}
	min, ok := fieldLevels[field]
	if !ok {
		return false, ErrUnknownField
	}
	return s.Level >= min, nil
}
