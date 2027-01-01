package server

import (
	"sync/atomic"

	"skeinworks/shim/internal/node/chatloop"
)

type signedPermissionFunc func(in chatloop.TurnInput, tool string, obj map[string]any, consume bool, id string) string

type signedPermissionHolder struct{ fn signedPermissionFunc }

var signedPermissionSource atomic.Pointer[signedPermissionHolder]

// SetSignedPermissions connects chat tools to the node's signed permissions.
func SetSignedPermissions(fn signedPermissionFunc) {
	if fn == nil {
		signedPermissionSource.Store(nil)
		return
	}
	signedPermissionSource.Store(&signedPermissionHolder{fn: fn})
}

func (s *Server) chatSignedPermission(in chatloop.TurnInput, tool string, obj map[string]any, consume bool, id string) string {
	h := signedPermissionSource.Load()
	if h == nil {
		return ""
	}
	return h.fn(in, tool, obj, consume, id)
}

// AuditStandingPermission records a created or revoked permission.
func (s *Server) AuditStandingPermission(user, grantID string, revoked bool) {
	if s == nil || user == "" {
		return
	}
	action, detail := "permission.created", "Created a permission"
	if revoked {
		action, detail = "permission.revoked", "Revoked a permission"
	}
	_ = s.update(user, func(t *tx) error {
		for _, g := range t.db.GuildsOf(user) {
			t.audit(g.ID, action, grantID, detail, "allowed")
		}
		return nil
	})
}
