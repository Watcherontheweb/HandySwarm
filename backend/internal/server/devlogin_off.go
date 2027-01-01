//go:build !devlogin

package server

// Production builds: the development persona sign-in is not compiled in at all. New panics if DevLogin is set,
// /api/auth/dev-login and /api/auth/dev-personas fall through to the API 404, and skein-shim has no -dev-login flag.
const devLoginCompiled = false

func (s *Server) registerDevRoutes() {}
