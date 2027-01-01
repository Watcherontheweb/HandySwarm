package main

import (
	"net/http"
)

func (m *lanPeerManager) handlePeerModelSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	peer, ok, removed := m.peerAuth(r)
	if !ok {
		if removed {
			writeUnpaired(w)
			return
		}
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_peer"})
		return
	}
	if m.proc != nil && m.proc.remoteJobs != nil {
		if !m.proc.remoteJobs.PermissionFor(peer.NodeID).SeeModels {
			writeGate89(w, http.StatusForbidden, map[string]string{"error": "peer_not_permitted_to_see_models"})
			return
		}
	}
	list := []peerModelSetting{}
	if m.proc != nil && m.proc.models != nil {
		list = m.proc.models.flow().servers().peerSettingsPayload()
	}
	writeGate89(w, http.StatusOK, map[string]any{"settings": list, "shared": true})
}
