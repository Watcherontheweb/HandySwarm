package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/imagegen"
	"skeinworks/shim/internal/store"
)

type imageTurnKey struct{}
type imageMeta struct {
	Request imagegen.Request `json:"request"`
	Quality string           `json:"quality,omitempty"`
}
type imageChoice struct {
	server                          *Server
	id, channel, message, requester string
	answer                          chan string
	done                            bool
}

var (
	imageChoiceMu sync.Mutex
	imageChoices  = map[string]*imageChoice{}
)

var imageRequestRe = regexp.MustCompile("(?is)^\\s*(?:@\\S+\\s+)?(?:/image\\b|(?:please\\s+)?(?:(?:can|could|would|will)\\s+you\\s+(?:please\\s+)?)?(?:draw\\b|paint\\b|sketch\\b|(?:make|create|generate|render|produce)\\b.{0,60}\\b(?:image|images|picture|pictures|photo|photos|illustration|drawing|painting|artwork)\\b))")

func init() {
	prev := chatRoutes
	chatRoutes = func(s *Server) {
		if prev != nil {
			prev(s)
		}
		s.handle("POST /api/images/choices/{id}", s.api(s.chooseImageQuality))
		s.handle("POST /api/images/redo", s.api(s.redoImage))
	}
}

func (s *Server) imageQualityForTurn(ctx context.Context, req imagegen.Request) (string, error) {
	m, _ := images()
	q := m.Quality()
	if q != imagegen.QualityAsk {
		return q, nil
	}
	if !m.HasWorkers() {
		return "", errors.New(imagegen.NoModelMessage)
	}
	jobID, _ := ctx.Value(imageTurnKey{}).(string)
	if jobID == "" {
		return imagegen.QualityFast, nil
	}
	ch := &imageChoice{server: s, answer: make(chan string, 1)}
	err := s.update("", func(t *tx) error {
		j := t.db.Job(jobID)
		if j == nil || model.JobTerminal(j.Status) {
			return errors.New("This image request is no longer running")
		}
		c := t.db.Channel(j.ChannelID)
		msg := t.db.Message(j.ChannelID, j.MessageID)
		if c == nil || msg == nil {
			return errors.New("This image request has no chat message")
		}
		ch.id = t.db.ID("imgq")
		ch.channel = c.ID
		ch.message = msg.ID
		ch.requester = j.RequestedBy
		b, _ := json.Marshal(imageMeta{Request: imagegen.Request{Prompt: req.Prompt}})
		msg.ToolCalls = upsertToolCall(msg.ToolCalls, model.ToolCall{ID: ch.id, Name: "image_quality_choice", Args: string(b), Status: "waiting", RequesterID: j.RequestedBy, JobID: j.ID})
		imageChoiceMu.Lock()
		imageChoices[ch.id] = ch
		imageChoiceMu.Unlock()
		t.emit("MESSAGE_UPDATE", imageMessageRow(t, msg), audChannel(t.db, c))
		return nil
	})
	if err != nil {
		return "", err
	}
	var chosen string
	var waitErr error
	select {
	case chosen = <-ch.answer:
	case <-ctx.Done():
		imageChoiceMu.Lock()
		if ch.done {
			chosen = <-ch.answer
		} else {
			ch.done = true
			waitErr = ctx.Err()
		}
		imageChoiceMu.Unlock()
	}
	imageChoiceMu.Lock()
	delete(imageChoices, ch.id)
	imageChoiceMu.Unlock()
	_ = s.update("", func(t *tx) error {
		if msg := t.db.Message(ch.channel, ch.message); msg != nil {
			keep := make([]model.ToolCall, 0, len(msg.ToolCalls))
			for _, tc := range msg.ToolCalls {
				if tc.ID != ch.id {
					keep = append(keep, tc)
				}
			}
			msg.ToolCalls = keep
			if c := t.db.Channel(ch.channel); c != nil {
				t.emit("MESSAGE_UPDATE", imageMessageRow(t, msg), audChannel(t.db, c))
			}
		}
		return nil
	})
	return chosen, waitErr
}

func (s *Server) chooseImageQuality(r *http.Request, me string) (any, error) {
	var body struct {
		Quality string `json:"image_quality"`
		Always  bool   `json:"always"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Quality != "fast" && body.Quality != "best" {
		return nil, fail(http.StatusBadRequest, "Choose Fast or Best quality")
	}
	imageChoiceMu.Lock()
	defer imageChoiceMu.Unlock()
	ch := imageChoices[r.PathValue("id")]
	if ch == nil || ch.server != s || ch.done {
		return nil, fail(http.StatusConflict, "This image request is no longer waiting for a choice")
	}
	if ch.requester != me {
		return nil, fail(http.StatusForbidden, "Only the person who asked can choose")
	}
	if body.Always {
		m, _ := images()
		if err := m.SetQuality(body.Quality); err != nil {
			return nil, fail(http.StatusInternalServerError, err.Error())
		}
	}
	ch.done = true
	ch.answer <- body.Quality
	return map[string]any{"ok": true}, nil
}

var imageRedoMu sync.Mutex
var imageRedoing = map[string]bool{}

func (s *Server) redoImage(r *http.Request, me string) (any, error) {
	var body struct {
		ChannelID string `json:"channel_id"`
		MessageID string `json:"message_id"`
		CardID    string `json:"card_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if _, err := s.visibleChannel(body.ChannelID, me, true); err != nil {
		return nil, err
	}
	if _, err := s.roomFor(body.ChannelID, me, true); err != nil {
		return nil, err
	}
	if why := s.spendRefusal(me); why != "" {
		return nil, fail(http.StatusForbidden, why)
	}
	key := body.ChannelID + "/" + body.MessageID + "/" + body.CardID
	imageRedoMu.Lock()
	if imageRedoing[key] {
		imageRedoMu.Unlock()
		return nil, fail(http.StatusConflict, "This image is already being redone")
	}
	imageRedoing[key] = true
	imageRedoMu.Unlock()
	defer func() { imageRedoMu.Lock(); delete(imageRedoing, key); imageRedoMu.Unlock() }()
	var meta imageMeta
	var bot string
	err := s.view(func(db *store.DB) error {
		msg := db.Message(body.ChannelID, body.MessageID)
		if msg == nil {
			return fail(http.StatusNotFound, "Unknown image")
		}
		for _, tc := range msg.ToolCalls {
			if tc.ID == body.CardID && tc.Name == "image_quality_result" {
				if tc.RequesterID != me {
					return fail(http.StatusForbidden, "Only the person who asked can redo this image")
				}
				if tc.Status == "redone" {
					return fail(http.StatusConflict, "This image has already been redone")
				}
				if json.Unmarshal([]byte(tc.Args), &meta) != nil || meta.Quality != "fast" {
					return fail(http.StatusBadRequest, "Only fast images can be redone in best quality")
				}
				bot = msg.AuthorID
				return nil
			}
		}
		return fail(http.StatusNotFound, "Unknown image")
	})
	if err != nil {
		return nil, err
	}
	req := meta.Request
	req.Quality = imagegen.QualityBest
	req.Model = "" // Let best quality choose the highest-quality image model.
	ctx, cancel := context.WithTimeout(s.ctx, 15*time.Minute)
	defer cancel()
	mgr, _ := images()
	res, err := mgr.Generate(ctx, req, nil)
	if err != nil {
		return nil, fail(http.StatusBadGateway, err.Error())
	}
	res.Input = &req
	res.Requester = me
	var out string
	err = s.update("", func(t *tx) error {
		c := t.db.Channel(body.ChannelID)
		original := t.db.Message(body.ChannelID, body.MessageID)
		if c == nil || original == nil {
			return fail(http.StatusNotFound, "Unknown image")
		}
		msg := &model.Message{ID: t.db.ID("m"), ChannelID: c.ID, AuthorID: bot, Content: "Here is the image redone in best quality.", CreatedAt: t.db.NowISO()}
		t.db.AddMessage(msg)
		s.attachGeneratedImages(t, c.ID, msg.ID, bot, []imagegen.Result{res})
		for k := range original.ToolCalls {
			if original.ToolCalls[k].ID == body.CardID {
				original.ToolCalls[k].Status = "redone"
			}
		}
		t.emit("MESSAGE_CREATE", imageMessageRow(t, msg), audChannel(t.db, c))
		t.emit("MESSAGE_UPDATE", imageMessageRow(t, original), audChannel(t.db, c))
		out = msg.ID
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"message_id": out, "image_quality": res.Quality}, nil
}

func imageMessageRow(t *tx, m *model.Message) messageRow {
	row := messageRow{ID: m.ID, ChannelID: m.ChannelID, AuthorID: m.AuthorID, Content: m.Content, CreatedAt: m.CreatedAt, Model: m.Model, ToolCalls: m.ToolCalls, JobID: m.JobID, Kind: m.Kind}
	row.Attachments = t.db.AttachmentsOf(m.ChannelID)[m.ID]
	for k := range row.Attachments {
		row.Attachments[k].URL = "/api/attachments/" + row.Attachments[k].ID
	}
	return row
}
