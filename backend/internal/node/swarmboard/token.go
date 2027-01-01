package swarmboard

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
)

// Scoped agent board permissions. Agent tokens can ONLY access their assigned
// board session and can never manage node configuration or admin endpoints.
const (
	ScopeBoardRead   = "board:read"
	ScopeBoardPost   = "board:post"
	ScopeBoardVerify = "board:verify"
)

// IssuedAgentToken is returned once when a session is approved. Raw tokens are
// never persisted to disk.
type IssuedAgentToken struct {
	SessionID string     `json:"session_id"`
	AgentID   string     `json:"agent_id"`
	Role      MemberRole `json:"role"`
	Scopes    []string   `json:"scopes"`
	Token     string     `json:"token"`
}

type storedAgentToken struct {
	sessionID string
	agentID   string
	role      MemberRole
	scopes    map[string]bool
	hash      [32]byte
}

func scopesForRole(role MemberRole) []string {
	if role == RoleVerifier {
		return []string{ScopeBoardRead, ScopeBoardPost, ScopeBoardVerify}
	}
	return []string{ScopeBoardRead, ScopeBoardPost}
}

func mintAgentToken(sessionID, agentID string, role MemberRole) (IssuedAgentToken, storedAgentToken, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return IssuedAgentToken{}, storedAgentToken{}, err
	}
	raw := "sboard_" + hex.EncodeToString(buf[:])
	sum := sha256.Sum256([]byte(raw))
	scopes := scopesForRole(role)
	scopeSet := make(map[string]bool, len(scopes))
	for _, sc := range scopes {
		scopeSet[sc] = true
	}
	return IssuedAgentToken{
		SessionID: sessionID,
		AgentID:   agentID,
		Role:      role,
		Scopes:    scopes,
		Token:     raw,
	}, storedAgentToken{
		sessionID: sessionID,
		agentID:   agentID,
		role:      role,
		scopes:    scopeSet,
		hash:      sum,
	}, nil
}

// VerifyAgentToken validates a raw bearer token against a session and required
// board scope. It returns the authenticated agentID and role on success.
func (s *Store) VerifyAgentToken(rawToken, sessionID, requiredScope string) (string, MemberRole, error) {
	if rawToken == "" || sessionID == "" || requiredScope == "" {
		return "", "", errors.New("invalid_board_token")
	}
	sum := sha256.Sum256([]byte(rawToken))

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[sessionID]
	if !ok {
		return "", "", errors.New("session_not_found")
	}
	if sess.Status != StatusActive {
		return "", "", errors.New("session_not_active")
	}

	tokens := s.tokens[sessionID]
	for _, tok := range tokens {
		if subtle.ConstantTimeCompare(tok.hash[:], sum[:]) == 1 {
			if !tok.scopes[requiredScope] {
				return "", "", errors.New("insufficient_board_scope")
			}
			return tok.agentID, tok.role, nil
		}
	}
	return "", "", errors.New("invalid_board_token")
}
