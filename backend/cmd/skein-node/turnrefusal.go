// G4-31: the node's own turn refusals carry the status and fixed code the browser needs, so the page can show the
// right sentence. They used to fall through to 500 "refused", which the GUI server relayed as 503 for all of them.
//
// No timer, no sleep and no clock read lives in this file (CONTRACT R5). The error text is never sent: only the
// fixed code is.
package main

import (
	"net/http"

	"skeinworks/shim/internal/node/api"
)

// nodeRefusal wraps one of the node's turn refusals with the status and code its route answers. errors.Is still
// sees the wrapped error.
type nodeRefusal struct {
	err    error
	status int
	code   string
}

var _ api.TurnRefusal = nodeRefusal{}

func (r nodeRefusal) Error() string    { return r.err.Error() }
func (r nodeRefusal) Unwrap() error    { return r.err }
func (r nodeRefusal) TurnStatus() int  { return r.status }
func (r nodeRefusal) TurnCode() string { return r.code }

func refuseTurnsOff() error {
	return nodeRefusal{ErrTurnsOff, http.StatusServiceUnavailable, "turns_off"}
}
func refuseGatewayNotReady() error {
	return nodeRefusal{ErrGatewayNotReady, http.StatusServiceUnavailable, "gateway_not_ready"}
}
func refusePoolFull() error { return nodeRefusal{ErrPoolFull, http.StatusTooManyRequests, "pool_full"} }
