package session

// SessionPrincipal answers the principal of a live session. A session the table does not hold, one that has
// ended and one past its own limit are all not ok. It reads the table only: it never extends a session, ends one
// or reads a clock beyond the same limit check Touch makes, so it can only refuse (CONTRACT R1).
func (s *SignIns) SessionPrincipal(sessionID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil || sess.ended || s.sessionExpired(sess) {
		return "", false
	}
	return sess.cert.Principal, true
}
