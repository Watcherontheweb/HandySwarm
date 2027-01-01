package server

import "net/http"

func walkRoutes(m *Mux, fn func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error) error {
	return m.Walk(func(method, route string) error {
		return fn(method, route, nil)
	})
}
