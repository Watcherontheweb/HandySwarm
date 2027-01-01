package initcmd

import (
	"errors"
	"net"
	"net/http"
)

// startServer serves the setup page on ln until the server is closed. It is the one goroutine init starts: the page
// must answer while the terminal flow waits on it. It grants nothing by itself; Close ends it.
func startServer(srv *http.Server, ln net.Listener) error {
	if srv == nil || ln == nil {
		return errors.New("skein-node init: no setup page listener")
	}
	go func() { _ = srv.Serve(ln) }()
	return nil
}
