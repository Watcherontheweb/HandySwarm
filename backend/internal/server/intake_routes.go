package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"skeinworks/shim/internal/node/intake"
	"skeinworks/shim/internal/store"
)

type intakeSettingsReply struct {
	IntakeSettings
	Models         []intake.Candidate    `json:"models"`
	Recommended    intake.Recommendation `json:"recommended"`
	RecommendedFor string                `json:"recommended_label"`
	BetterNote     string                `json:"better_note,omitempty"`
	TrainingCount  int                   `json:"training_count"`
	IsOwner        bool                  `json:"is_owner"`
}

func (s *Server) intakeSettingsReply(r *http.Request, me string) intakeSettingsReply {
	var out intakeSettingsReply
	_ = s.view(func(db *store.DB) error {
		out.IntakeSettings = s.intakeSettings(db, me)
		out.IsOwner = db.ServerOwner() == me
		return nil
	})
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	for _, m := range s.intakeModels(ctx) {
		out.Models = append(out.Models, m.Candidate)
	}
	if out.Models == nil {
		out.Models = []intake.Candidate{}
	}
	if rec, ok := intake.Recommend(out.Models); ok {
		out.Recommended = rec
		out.RecommendedFor = "Recommended for your setup"
		// A manual choice is never switched automatically; only point out a better option.
		if out.Model != "auto" && out.Model != rec.ID && out.SeenRecommend != rec.ID {
			out.BetterNote = "A better intake model for your setup is now available: " + rec.Reason
		}
	}
	if rt := s.intakeRT(); rt.store != nil {
		if all, err := rt.store.List(me); err == nil {
			out.TrainingCount = len(all)
		}
	}
	return out
}

func (s *Server) getIntakeSettings(r *http.Request, me string) (any, error) {
	return s.intakeSettingsReply(r, me), nil
}

func (s *Server) putIntakeSettings(r *http.Request, me string) (any, error) {
	var body struct {
		Mode          *string `json:"mode"`
		Model         *string `json:"model"`
		Adapter       *string `json:"adapter"`
		Training      *bool   `json:"training"`
		SeenRecommend *string `json:"seen_recommendation"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Mode != nil && *body.Mode != intake.ModeAuto && *body.Mode != intake.ModeAlways && *body.Mode != intake.ModeOff {
		return nil, fail(http.StatusBadRequest, "Intake mode must be auto, always or off")
	}
	if body.Model != nil && len(*body.Model) > 200 || body.Adapter != nil && len(*body.Adapter) > 200 {
		return nil, fail(http.StatusBadRequest, "That model name is too long")
	}
	err := s.update(me, func(t *tx) error {
		if body.Mode != nil {
			t.db.SetUserPref(me, "intake_mode", *body.Mode)
		}
		if body.Model != nil {
			v := strings.TrimSpace(*body.Model)
			if v == "" {
				v = "auto"
			}
			t.db.SetUserPref(me, "intake_model", v)
		}
		if body.Adapter != nil {
			t.db.SetUserPref(me, "intake_adapter", strings.TrimSpace(*body.Adapter))
		}
		if body.Training != nil {
			t.db.SetUserPref(me, "intake_training", map[bool]string{true: "1", false: "0"}[*body.Training])
		}
		if body.SeenRecommend != nil {
			t.db.SetUserPref(me, "intake_seen_rec", *body.SeenRecommend)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.intakeSettingsReply(r, me), nil
}

// postIntakeEdited records that the person edited the brief (the edited text is the gold label).
func (s *Server) postIntakeEdited(r *http.Request, me string) (any, error) {
	var body struct {
		Brief string `json:"brief"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(&body); err != nil {
		return nil, fail(http.StatusBadRequest, "Bad edit")
	}
	id := r.PathValue("id")
	rt := s.intakeRT()
	rt.mu.Lock()
	v := rt.views[id]
	if v != nil && v.RequesterID == me {
		v.Edited, v.EditedBrief = true, strings.TrimSpace(body.Brief)
	}
	ok := v != nil && v.RequesterID == me
	rt.mu.Unlock()
	if !ok {
		return nil, fail(http.StatusNotFound, "Unknown intake")
	}
	if rt.store != nil {
		_ = rt.store.Update(me, func(e *intake.Example) bool { return e.ID == id }, func(e *intake.Example) {
			e.Edited, e.EditedBrief = true, strings.TrimSpace(body.Brief)
		})
	}
	return map[string]any{"ok": true}, nil
}

func (s *Server) getIntakeData(r *http.Request, me string) (any, error) {
	rt := s.intakeRT()
	n := 0
	if rt.store != nil {
		if all, err := rt.store.List(me); err == nil {
			n = len(all)
		}
	}
	return map[string]any{"count": n, "local_only": true}, nil
}

// deleteIntakeData removes all of the signed-in person's stored intake examples.
func (s *Server) deleteIntakeData(r *http.Request, me string) (any, error) {
	rt := s.intakeRT()
	if rt.store != nil {
		if err := rt.store.Delete(me); err != nil {
			return nil, fail(http.StatusInternalServerError, "Could not delete the intake data")
		}
	}
	return map[string]any{"ok": true, "count": 0}, nil
}
