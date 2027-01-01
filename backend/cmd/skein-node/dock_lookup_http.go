package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"skeinworks/shim/internal/node/dock"
	"skeinworks/shim/internal/node/egressproxy"
)

// Phase 2 sandbox lookups. A lookup grant is the egress proxy's own per-task
// grant (egressproxy.Manager.Grant); the dock instance id is the task id. No
// second grant system exists. The lookup socket is bound into a sandboxed
// agent only when its task holds such a grant at launch.

const (
	lookupDefaultMaxBytes    = 1 << 20
	lookupDefaultMaxRequests = 50
)

var lookupDomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ensureLookupEgress makes sure the node has its loopback egress proxy for
// sandbox lookups. When -egress-listen already started one, that one is used.
func ensureLookupEgress(p *nodeProc) error {
	if p == nil || p.egress != nil {
		return nil
	}
	return registerEgressProxy(p, serveOpts{egressListen: "127.0.0.1:0"})
}

func (d *dockWiring) egressManager() *egressproxy.Manager {
	if d.proc == nil || d.proc.egress == nil {
		return nil
	}
	return d.proc.egress.Manager()
}

func (d *dockWiring) lookupAddr() string {
	if d.proc == nil || d.proc.egress == nil {
		return ""
	}
	return d.proc.egress.Addr()
}

// lookupGranted reports whether the instance's task holds a lookup grant.
func (d *dockWiring) lookupGranted(id string) bool {
	m := d.egressManager()
	if m == nil {
		return false
	}
	_, ok := m.GrantFor(id)
	return ok
}

func (d *dockWiring) lookupsBound(id string) bool {
	if d.supervisor == nil {
		return false
	}
	return d.supervisor.LookupsBound(id)
}

func normalizeLookupDomains(in []string) ([]string, bool) {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		for _, part := range strings.Split(raw, ",") {
			dm := strings.ToLower(strings.TrimSpace(part))
			if dm == "" {
				continue
			}
			if len(dm) > 253 || !lookupDomainRe.MatchString(dm) {
				return nil, false
			}
			if !seen[dm] {
				seen[dm] = true
				out = append(out, dm)
			}
		}
	}
	return out, len(out) > 0 && len(out) <= 20
}

func (d *dockWiring) lookupStatus(id string) map[string]any {
	out := map[string]any{
		"instance_id":     id,
		"task_id":         id,
		"granted":         false,
		"domains":         []string{},
		"socket_bound":    d.lookupsBound(id),
		"proxy_available": d.lookupAddr() != "",
	}
	if m := d.egressManager(); m != nil {
		if g, ok := m.GrantFor(id); ok {
			out["granted"] = true
			out["domains"] = g.Domains
			out["max_requests"] = g.MaxRequests
			out["search"] = g.Search
		}
		logs := []map[string]any{}
		for _, e := range m.Entries() {
			if e.TaskID != id {
				continue
			}
			logs = append(logs, map[string]any{"seq": e.Seq, "domain": e.Domain, "method": e.Method, "size": e.Size, "decision": string(e.Decision), "reason": e.Reason})
		}
		if len(logs) > 20 {
			logs = logs[len(logs)-20:]
		}
		out["recent_lookups"] = logs
	}
	return out
}

// lookupRoutes handles GET/POST/DELETE /v1/dock/instances/{id}/lookups.
// DELETE revokes the allowance (adult administrators only).
func (d *dockWiring) lookupRoutes(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if !strings.HasPrefix(path, dockAPIPrefix+"/instances/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, dockAPIPrefix+"/instances/"), "/")
	if len(parts) != 2 || parts[1] != "lookups" || parts[0] == "" {
		return false
	}
	id := parts[0]
	c := d.caller(r)
	if !c.AdultAdmin {
		why := "caller is not an adult administrator"
		if c.Minor {
			why = "caller is a minor account"
		}
		if r.Method == http.MethodPost {
			d.audit(c.ID, "dock.agent.lookup_grant_refused", id, why, "blocked")
		}
		if r.Method == http.MethodDelete {
			d.audit(c.ID, "dock.agent.lookup_revoke_refused", id, why, "blocked")
		}
		writeDockMsg(w, http.StatusForbidden, "lookup_admin_only", "Only an adult administrator can see or allow web lookups for an agent.", nil)
		return true
	}
	if d.instances == nil {
		writeBenchErr(w, refuse(http.StatusServiceUnavailable, "dock_not_ready"))
		return true
	}
	inst, ok := d.instances.Get(id)
	if !ok {
		writeBenchErr(w, refuse(http.StatusNotFound, "instance_not_found"))
		return true
	}
	switch r.Method {
	case http.MethodGet:
		st := d.lookupStatus(id)
		st["can_grant"] = true
		writeBenchJSON(w, http.StatusOK, st)
		return true
	case http.MethodPost:
		var req struct {
			Domains     []string `json:"domains"`
			Search      bool     `json:"search"`
			MaxRequests int      `json:"max_requests"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return true
		}
		domains, ok := normalizeLookupDomains(req.Domains)
		if !ok {
			d.audit(c.ID, "dock.agent.lookup_grant_refused", id, "no valid website names given", "blocked")
			writeDockMsg(w, http.StatusBadRequest, "lookup_domains_invalid", "Enter one or more website names, like example.com.", nil)
			return true
		}
		m := d.egressManager()
		if m == nil || d.lookupAddr() == "" {
			writeDockMsg(w, http.StatusServiceUnavailable, "lookup_proxy_unavailable", "The lookup proxy is not running on this computer, so lookups cannot be allowed.", nil)
			return true
		}
		maxReq := req.MaxRequests
		if maxReq <= 0 || maxReq > 500 {
			maxReq = lookupDefaultMaxRequests
		}
		g := egressproxy.Grant{TaskID: id, Domains: domains, Search: req.Search, MaxBytes: lookupDefaultMaxBytes, MaxRequests: maxReq}
		// The egress proxy accepts a grant from the user or a signed admin.
		// The signed-in adult administrator acting in the GUI is the user here.
		err := m.Grant(g, egressproxy.Principal{ID: c.ID, Kind: egressproxy.KindUser, Signed: true})
		if err != nil {
			d.audit(c.ID, "dock.agent.lookup_grant_refused", id, "websites "+strings.Join(domains, ", ")+": "+err.Error(), "blocked")
			code, status, msg := "lookup_grant_refused", http.StatusConflict, "Lookups could not be allowed for this agent."
			if errors.Is(err, egressproxy.ErrGrantExists) {
				code, msg = "lookup_grant_exists", "This agent already has a lookup allowance. It cannot be widened."
			}
			writeDockMsg(w, status, code, msg, nil)
			return true
		}
		detail := "adult admin allowed lookups for websites " + strings.Join(domains, ", ")
		if inst.State == dock.InstanceRunning {
			detail += "; takes effect when the agent is restarted"
		}
		if d.lookupStore != nil {
			if err := d.lookupStore.Save(g, c.ID); err != nil {
				// Do not keep an allowance that would silently vanish on restart.
				m.RevokeGrant(id)
				d.audit(c.ID, "dock.agent.lookup_grant_refused", id, "websites "+strings.Join(domains, ", ")+": the allowance could not be saved", "blocked")
				writeDockMsg(w, http.StatusInternalServerError, "lookup_grant_not_saved", "The lookup allowance could not be saved, so it was not applied.", nil)
				return true
			}
		}
		d.audit(c.ID, "dock.agent.lookup_grant", id, detail, "allowed")
		st := d.lookupStatus(id)
		st["restart_needed"] = inst.State == dock.InstanceRunning && !d.lookupsBound(id)
		writeBenchJSON(w, http.StatusOK, st)
		return true
	case http.MethodDelete:
		m := d.egressManager()
		held := false
		if m != nil {
			held = m.RevokeGrant(id)
		}
		if d.lookupStore != nil {
			if err := d.lookupStore.Delete(id); err != nil {
				d.audit(c.ID, "dock.agent.lookup_revoke_failed", id, "the saved allowance could not be removed", "blocked")
				writeDockMsg(w, http.StatusInternalServerError, "lookup_revoke_not_saved", "The lookup allowance could not be removed from saved settings. Please try again.", nil)
				return true
			}
		}
		if held {
			detail := "adult admin revoked web lookups"
			if d.lookupsBound(id) {
				detail += "; new lookups are refused now, and the lookup connection is removed when the agent is restarted"
			}
			d.audit(c.ID, "dock.agent.lookup_revoke", id, detail, "allowed")
		}
		st := d.lookupStatus(id)
		st["revoked"] = held
		st["restart_needed"] = held && d.lookupsBound(id)
		writeBenchJSON(w, http.StatusOK, st)
		return true
	}
	writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
	return true
}
