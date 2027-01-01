package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/dock"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/store"
)

// dockCaller is who is asking the Agent Dock to launch something.
type dockCaller struct {
	ID         string
	ViaGUI     bool
	AdultAdmin bool
	Minor      bool
}

func (d *dockWiring) caller(r *http.Request) dockCaller {
	uid, ok := guiBridgeUser(r)
	if !ok {
		// Direct node API over the local Unix socket: the person at this
		// computer who owns the node process.
		return dockCaller{ID: "local-operator", AdultAdmin: true}
	}
	c := dockCaller{ID: uid, ViaGUI: true}
	if d.proc != nil && d.proc.gui != nil && d.proc.gui.srv != nil {
		info := d.proc.gui.srv.DockActorInfo(uid)
		c.AdultAdmin = info.AdultAdmin
		c.Minor = info.Minor
	}
	return c
}

func (d *dockWiring) audit(actor, action, target, detail, outcome string) {
	if d.proc == nil || d.proc.gui == nil || d.proc.gui.store == nil {
		return
	}
	_ = d.proc.gui.store.Update(func(db *store.DB) error {
		gid := ""
		if gs := db.GuildsOf(actor); len(gs) > 0 {
			gid = gs[0].ID
		}
		db.AddAudit(&model.AuditEntry{ID: db.ID("au"), GuildID: gid, ActorID: actor, Action: action, Target: target, Detail: detail, Outcome: outcome, CreatedAt: db.NowISO()})
		return nil
	})
}

func writeDockMsg(w http.ResponseWriter, status int, code, msg string, extra map[string]any) {
	out := map[string]any{"error": code, "message": msg}
	for k, v := range extra {
		out[k] = v
	}
	writeBenchJSON(w, status, out)
}

// sandboxError maps launch errors to plain HTTP answers.
func sandboxError(w http.ResponseWriter, err error) bool {
	var su *dock.SandboxUnavailableError
	switch {
	case errors.As(err, &su):
		writeDockMsg(w, http.StatusPreconditionFailed, "sandbox_unavailable", su.Error(), map[string]any{"blockers": su.Blockers})
	case errors.Is(err, dock.ErrBadSandboxMode):
		writeDockMsg(w, http.StatusBadRequest, "invalid_sandbox_mode", "Mode must be sandboxed or unsandboxed. The agent was not started.", nil)
	case errors.Is(err, dock.ErrConfirmRequired):
		writeDockMsg(w, http.StatusBadRequest, "unsandboxed_confirmation_required", "Launching an agent unsandboxed needs confirmation. The agent was not started.", nil)
	case errors.Is(err, dock.ErrModeChangeWhileRunning):
		writeDockMsg(w, http.StatusConflict, "mode_change_requires_restart", "A running agent cannot change mode in place. Restart it in the new mode.", nil)
	case errors.Is(err, dock.ErrNoAgentCommand):
		writeDockMsg(w, http.StatusUnprocessableEntity, "no_agent_program", "No agent program was found on this computer for this adapter. The agent was not started.", nil)
	case errors.Is(err, dock.ErrAgentExited):
		writeDockMsg(w, http.StatusBadGateway, "agent_exited", "The agent program exited right after starting. The agent was not left running.", nil)
	default:
		return false
	}
	return true
}

type dockModeBody struct {
	Mode    string `json:"mode"`
	Confirm string `json:"confirm"`
}

func readBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	b, _ := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<16))
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b
}

// gateUnsandboxed checks the requested mode and refuses Unsandboxed unless the
// caller is an adult administrator. Returns the normalized mode and false if
// the request was answered.
func (d *dockWiring) gateMode(w http.ResponseWriter, r *http.Request, rawMode, confirm, action, target string) (string, dockCaller, bool) {
	c := d.caller(r)
	mode, err := dock.NormalizeMode(rawMode)
	if err != nil {
		d.audit(c.ID, "dock.agent.launch_refused", target, "requested mode "+rawMode+" is not valid", "blocked")
		sandboxError(w, err)
		return "", c, false
	}
	if mode == dock.ModeUnsandboxed {
		if !c.AdultAdmin {
			why := "caller is not an adult administrator"
			if c.Minor {
				why = "caller is a minor account"
			}
			d.audit(c.ID, "dock.agent.unsandboxed_refused", target, action+": "+why, "blocked")
			writeDockMsg(w, http.StatusForbidden, "unsandboxed_admin_only", "Only an adult administrator can launch an agent unsandboxed. The agent was not started.", nil)
			return "", c, false
		}
		if confirm != dock.UnsandboxedConfirmWord {
			d.audit(c.ID, "dock.agent.unsandboxed_refused", target, action+": confirmation missing", "blocked")
			sandboxError(w, dock.ErrConfirmRequired)
			return "", c, false
		}
	}
	return mode, c, true
}

func launchDetail(action, requested string, inst dock.Instance, confirm string) string {
	c := "none"
	if requested == dock.ModeUnsandboxed {
		c = "typed " + confirm
	}
	return fmt.Sprintf("%s: requested=%s verified=%s backend=%s confirmation=%s", action, requested, inst.VerifiedMode, inst.SandboxBackend, c)
}

// sandboxRoutes handles the sandbox-aware dock routes. It returns true when it
// handled the request.
func (d *dockWiring) sandboxRoutes(w http.ResponseWriter, r *http.Request) bool {
	if d.lookupRoutes(w, r) {
		return true
	}
	path := r.URL.Path
	if path == dockAPIPrefix+"/sandbox" {
		if r.Method != http.MethodGet {
			writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
			return true
		}
		var cap dock.SandboxCapability
		if d.supervisor != nil {
			cap = d.supervisor.Capability()
		}
		c := d.caller(r)
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"capability":            cap,
			"can_launch_unsandboxed": c.AdultAdmin,
			"default_mode":          dock.ModeSandboxed,
		})
		return true
	}
	if d.instances == nil {
		return false
	}
	if path == dockAPIPrefix+"/instances" && r.Method == http.MethodPost {
		body := readBody(r)
		var req dock.SpawnRequest
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
				return true
			}
		}
		target := req.InstanceID
		if target == "" {
			target = req.AdapterType
		}
		autoStart := req.AutoStart == nil || *req.AutoStart
		mode, c, ok := d.gateMode(w, r, req.Mode, req.Confirm, "spawn", target)
		if !ok {
			return true
		}
		req.Mode = mode
		req.Actor = c.ID
		inst, err := d.instances.Spawn(req)
		if err != nil {
			if autoStart {
				d.audit(c.ID, "dock.agent.launch_failed", target, "spawn requested="+mode+": "+err.Error(), "blocked")
			}
			if !sandboxError(w, err) {
				writeDockErr(w, err)
			}
			return true
		}
		if autoStart {
			d.audit(c.ID, "dock.agent.launch", inst.InstanceID, launchDetail("spawn", mode, inst, req.Confirm), "allowed")
		}
		writeBenchJSON(w, http.StatusCreated, map[string]any{"instance": inst, "status": d.statusPayload()})
		return true
	}
	if strings.HasPrefix(path, dockAPIPrefix+"/instances/") {
		rest := strings.TrimPrefix(path, dockAPIPrefix+"/instances/")
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && (parts[1] == "start" || parts[1] == "restart") && r.Method == http.MethodPost {
			id := parts[0]
			body := readBody(r)
			var mb dockModeBody
			if len(bytes.TrimSpace(body)) > 0 {
				if err := json.Unmarshal(body, &mb); err != nil {
					writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
					return true
				}
			}
			mode, c, ok := d.gateMode(w, r, mb.Mode, mb.Confirm, parts[1], id)
			if !ok {
				return true
			}
			var inst dock.Instance
			var err error
			if parts[1] == "restart" {
				inst, err = d.instances.Restart(id, mode, mb.Confirm, c.ID)
			} else {
				inst, err = d.instances.StartWithMode(id, mode, mb.Confirm, c.ID)
			}
			if err != nil {
				d.audit(c.ID, "dock.agent.launch_failed", id, parts[1]+" requested="+mode+": "+err.Error(), "blocked")
				if !sandboxError(w, err) {
					writeDockErr(w, err)
				}
				return true
			}
			d.audit(c.ID, "dock.agent.launch", id, launchDetail(parts[1], mode, inst, mb.Confirm), "allowed")
			writeBenchJSON(w, http.StatusOK, map[string]any{"instance": inst, "status": d.statusPayload()})
			return true
		}
	}
	return false
}

var _ = server.DockActor{}
