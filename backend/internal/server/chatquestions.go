package server

// Answer and dismiss routes for ask_user question cards. Answering a
// question is not an approval: it runs nothing, so any signed-in session,
// including a password sign-in, may answer. Only the person who asked the
// bot (the job's requester) may answer or dismiss it.

import (
	"encoding/json"
	"net/http"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/chatloop"
)

type askAnswerBody struct {
	Option *int   `json:"option"`
	Text   string `json:"text"`
}

// askQuestionCall finds the waiting ask_user call on a job and checks that me may answer it.
func (s *Server) askQuestionCall(t *tx, jobID, callID, me string) (*model.Job, error) {
	j := t.db.Job(jobID)
	if j == nil || !t.db.JobVisible(j, me) {
		return nil, fail(http.StatusNotFound, "Unknown question")
	}
	if j.RequestedBy != me {
		return nil, fail(http.StatusForbidden, "Only the person who asked the bot can answer this question")
	}
	for _, tc := range j.ToolCalls {
		if tc.ID == callID && tc.Name == chatloop.ToolAskUser {
			if tc.Status != "waiting" {
				return nil, fail(http.StatusConflict, "This question is no longer waiting for an answer")
			}
			return j, nil
		}
	}
	return nil, fail(http.StatusNotFound, "Unknown question")
}

func (s *Server) askBroker() *chatloop.AskBroker {
	if s.chatToolsRT == nil {
		return nil
	}
	return s.chatToolsRT.loop.Ask
}

// answerAskQuestion: POST /api/jobs/{id}/questions/{call}/answer
func (s *Server) answerAskQuestion(r *http.Request, me string) (any, error) {
	var body askAnswerBody
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<10)).Decode(&body); err != nil {
		return nil, fail(http.StatusBadRequest, "Bad answer")
	}
	jobID, callID := r.PathValue("id"), r.PathValue("call")
	err := s.update(me, func(t *tx) error {
		_, err := s.askQuestionCall(t, jobID, callID, me)
		return err
	})
	if err != nil {
		return nil, err
	}
	b := s.askBroker()
	if b == nil {
		return nil, fail(http.StatusConflict, "This question is no longer waiting for an answer")
	}
	ans := chatloop.AskAnswer{Option: -1, Text: body.Text, By: me}
	if body.Option != nil {
		ans.Option = *body.Option
	}
	if err := b.Answer(jobID, callID, ans); err != nil {
		return nil, fail(http.StatusConflict, err.Error())
	}
	return map[string]any{"ok": true}, nil
}

// dismissAskQuestion: POST /api/jobs/{id}/questions/{call}/dismiss
func (s *Server) dismissAskQuestion(r *http.Request, me string) (any, error) {
	jobID, callID := r.PathValue("id"), r.PathValue("call")
	err := s.update(me, func(t *tx) error {
		_, err := s.askQuestionCall(t, jobID, callID, me)
		return err
	})
	if err != nil {
		return nil, err
	}
	b := s.askBroker()
	if b == nil {
		return nil, fail(http.StatusConflict, "This question is no longer waiting for an answer")
	}
	if err := b.Answer(jobID, callID, chatloop.AskAnswer{Cancel: true, By: me}); err != nil {
		return nil, fail(http.StatusConflict, err.Error())
	}
	return map[string]any{"ok": true}, nil
}

