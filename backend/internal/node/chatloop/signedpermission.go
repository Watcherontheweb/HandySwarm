package chatloop

// signedPermission lets a permission the requester signed ahead of time
// replace an approval card. It never overrides a refusal.
func (l *Loop) signedPermission(in TurnInput, tool, digest string, obj map[string]any) decision {
	if l.SignedPermission != nil && !isMinorRequester(in.Worlds, in.RequesterID) {
		if id := l.SignedPermission(in, tool, obj, false, ""); id != "" {
			return decision{verdict: "allow", seal: &decisionSeal{digest: digest, allowed: true}, permission: id}
		}
	}
	return decision{verdict: "card"}
}

// PathOfPermission is the workspace path of a file call.
func PermissionPath(tool string, obj map[string]any) string {
	a := policyArgv(tool, obj)
	if len(a) < 2 {
		return ""
	}
	return a[1]
}

// PermissionArgs returns the arguments of a command call.
func PermissionArgs(obj map[string]any) []string { return policyArgv(ToolRunCommand, obj) }
