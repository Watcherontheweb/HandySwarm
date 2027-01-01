package server

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"testing"

	"skeinworks/shim/internal/workers"
)

func TestModelLinesAPI(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	e.srv.opt.BotProfilesPath = filepath.Join(t.TempDir(), "bot-profiles.json")
	managed := workers.ModelLinesServer{ID: "managed:test", Name: "Test", Managed: true, Status: "running", Lines: 3, ContextPerLine: 8192, TotalContext: 24576}
	splits := 0
	AttachModelLines(e.srv, ModelLinesNode{
		List: func(context.Context, bool) []workers.ModelLinesServer {
			return []workers.ModelLinesServer{managed, {ID: "external:test", Name: "External", Lines: 1, ContextPerLine: 4096, TotalContext: 4096}}
		},
		Split: func(string, ModelLinesChange) error { splits++; return nil },
	})
	post := func(c ModelLinesChange) resp { return e.do("POST", "/api/model-lines", c, reqOpt{cookie: owner}) }
	assign := ModelLinesChange{ID: managed.ID, Action: "assign", Line: 2, Assignment: "person:u-owner"}

	if r := post(assign); r.status != 403 {
		t.Fatalf("missing bridge: %d %s", r.status, r.body)
	}
	deny := true
	AttachModelLinesBridge(e.srv, func(w http.ResponseWriter, r *http.Request, me, sid, path string) {
		if deny {
			writeErr(w, http.StatusForbidden, "denied")
			return
		}
		var c ModelLinesChange
		_ = json.NewDecoder(r.Body).Decode(&c)
		res, err := e.srv.ApplyNodeModelLinesChange(r.Context(), me, c)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	if r := post(assign); r.status != 403 {
		t.Fatalf("denied: %d %s", r.status, r.body)
	}
	deny = false
	for _, bad := range []ModelLinesChange{
		{ID: managed.ID, Action: "assign", Line: 3},
		{ID: managed.ID, Action: "assign", Assignment: "person:nobody"},
		{ID: managed.ID, Action: "split", Lines: 2},
		{ID: managed.ID, Action: "split", Lines: 9, Confirm: true},
		{ID: "external:test", Action: "split", Lines: 2, Confirm: true},
		{ID: "peer:test", Action: "assign"},
	} {
		if r := post(bad); r.status < 400 {
			t.Fatalf("accepted invalid change %+v: %d %s", bad, r.status, r.body)
		}
	}
	if r := post(assign); r.status != 200 {
		t.Fatalf("assign: %d %s", r.status, r.body)
	}
	if r := post(ModelLinesChange{ID: managed.ID, Action: "split", Lines: 2, Confirm: true}); r.status != 200 || splits != 1 {
		t.Fatalf("split: %d %s", r.status, r.body)
	}
	r := e.do("GET", "/api/model-lines", nil, reqOpt{cookie: owner})
	var got struct {
		Servers []workers.ModelLinesServer `json:"servers"`
	}
	r.json(t, &got)
	if len(got.Servers) != 2 || got.Servers[0].Assignments[2].Assignment != "person:u-owner" {
		t.Fatalf("list: %d %s", r.status, r.body)
	}

	// Reload the saved file as a restarted app would.
	modelLinesStates.Delete(e.srv)
	if a, saved := e.srv.SavedModelLineAssignment(managed.ID); !saved || len(a) != 3 || a[2] != "person:u-owner" {
		t.Fatalf("not persisted: %v %v", a, saved)
	}
	if err := e.srv.TrimModelLines(managed.ID, 3, 2); err != nil {
		t.Fatal(err)
	}
	if a, _ := e.srv.SavedModelLineAssignment(managed.ID); !reflect.DeepEqual(a, []string{"", ""}) {
		t.Fatalf("trim: %#v", a)
	}
}
