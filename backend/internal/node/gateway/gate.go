package gateway

import (
	"errors"
	"fmt"
)

// Gate is the start-and-restart gate around the doctor check. Ready is true
// only after a clean check; a restart that changed the layout makes Ready
// false until the next clean check. Complete callers must test Ready first.
type Gate struct {
	Spec  Spec
	FS    FS
	ready bool
}

// Start runs the doctor check. It returns an error and leaves Ready false
// when any finding fires.
func (g *Gate) Start() error { return g.check() }

// OnRestart runs the doctor check again. Call it after every model-server
// restart. A restart that changed the layout makes Ready false until a clean
// check.
func (g *Gate) OnRestart() error { return g.check() }

// Ready reports whether the last check was clean.
func (g *Gate) Ready() bool { return g.ready }

func (g *Gate) check() error {
	if g.FS == nil {
		g.ready = false
		return errors.New("gateway: model socket check has no file-system view")
	}
	findings := Check(g.FS, g.Spec)
	if len(findings) > 0 {
		g.ready = false
		return fmt.Errorf("gateway: model socket check failed with %d finding(s): %s",
			len(findings), RulesString(findings))
	}
	g.ready = true
	return nil
}
