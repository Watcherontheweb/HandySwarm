package session

// SessionTier returns the device tier of a live session ("personal" or "shared"), or
// false for an unknown or ended session. The pending family uses it to tell the GUI
// whether the caller sits on a shared device; it reads no clock and holds no secret.
func (s *SignIns) SessionTier(sessionID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sessionID]
	if sess == nil || sess.ended {
		return "", false
	}
	return sess.cert.DeviceTier, true
}
