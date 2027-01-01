package server

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// G2-39aR3: a connect check that fails refuses the request before it reaches the node, as a plain error (the GUI
// answers 503 and keeps the session); a check that passes changes nothing.

func TestG239aR3_ConnectCheckRefusesBeforeTheNodeIsReached(t *testing.T) {
	refuse := errors.New("socket directory refused")
	fail := true
	c, hits := reloadClient(t, nodeSays(http.StatusOK, map[string]any{"ended": false}))
	c.SetConnectCheck(func() error {
		if fail {
			return refuse
		}
		return nil
	})
	st, err := c.Touch(context.Background(), "s")
	if !errors.Is(err, refuse) || st.Ended {
		t.Fatalf("refused: %+v %v", st, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the node was reached %d times", hits.Load())
	}
	fail = false
	if _, err := c.Touch(context.Background(), "s"); err != nil || hits.Load() != 1 {
		t.Fatalf("passing check: %v, hits %d", err, hits.Load())
	}
	// and again refused after passing: every request is checked, not only the first connection
	fail = true
	if _, err := c.Touch(context.Background(), "s"); !errors.Is(err, refuse) || hits.Load() != 1 {
		t.Fatalf("second refusal: %v, hits %d", err, hits.Load())
	}
}
