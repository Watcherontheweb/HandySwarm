package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/imagegen"
	"skeinworks/shim/internal/store"
)

var (
	imageMu      sync.Mutex
	imageMgr     *imagegen.Manager
	imageManaged *imagegen.Managed
	imageDir     string
)

// SetImageGenDir sets the folder for image backends, models and saved images.
func SetImageGenDir(dir string) {
	imageMu.Lock()
	defer imageMu.Unlock()
	imageDir = dir
	imageMgr, imageManaged = nil, nil
}

func images() (*imagegen.Manager, *imagegen.Managed) {
	imageMu.Lock()
	defer imageMu.Unlock()
	if imageMgr == nil {
		imageMgr = imagegen.NewManager(imageDir)
		imageManaged = imagegen.NewManaged(imageDir)
	}
	return imageMgr, imageManaged
}

// StopManagedImageServer stops a stable-diffusion.cpp server HandySwarm started.
func StopManagedImageServer() {
	imageMu.Lock()
	g := imageManaged
	imageMu.Unlock()
	if g != nil {
		g.Stop()
	}
}

func init() {
	prev := chatRoutes
	chatRoutes = func(s *Server) {
		if prev != nil {
			prev(s)
		}
		s.handle("GET /api/images/settings", s.api(s.getImageSettings))
		s.handle("PUT /api/images/settings", s.api(s.putImageSettings))
		s.handle("GET /api/images/backends", s.api(s.listImageBackends))
		s.handle("POST /api/images/backends", s.api(s.putImageBackend))
		s.handle("DELETE /api/images/backends/{id}", s.api(s.deleteImageBackend))
		s.handle("GET /api/images/backends/{id}/models", s.api(s.imageBackendModels))
		s.handle("POST /api/images/detect", s.api(s.detectImageBackends))
		s.handle("GET /api/images/plugins", s.api(s.listImagePlugins))
		s.handle("POST /api/images/generate", s.api(s.generateImage))
		s.handle("GET /api/images/file/{name}", s.imageFile)
		s.handle("GET /api/images/managed", s.api(s.managedImageStatus))
		s.handle("POST /api/images/managed/download", s.api(s.managedImageDownload))
		s.handle("POST /api/images/managed/start", s.api(s.managedImageStart))
		s.handle("POST /api/images/managed/stop", s.api(s.managedImageStop))
	}
}

func (s *Server) getImageSettings(r *http.Request, me string) (any, error) {
	m, _ := images()
	return map[string]any{"image_quality": m.Quality()}, nil
}

func (s *Server) putImageSettings(r *http.Request, me string) (any, error) {
	var body struct {
		ImageQuality string `json:"image_quality"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	m, _ := images()
	if err := m.SetQuality(body.ImageQuality); err != nil {
		return nil, fail(http.StatusBadRequest, err.Error())
	}
	return s.getImageSettings(r, me)
}

func (s *Server) listImagePlugins(r *http.Request, me string) (any, error) {
	return map[string]any{"plugins": imagegen.Plugins(), "catalog": imagegen.Catalog(), "engines": imagegen.EngineDownloads()}, nil
}

func (s *Server) listImageBackends(r *http.Request, me string) (any, error) {
	m, _ := images()
	return map[string]any{"backends": m.List(r.Context()), "image_quality": m.Quality()}, nil
}

func (s *Server) putImageBackend(r *http.Request, me string) (any, error) {
	var w imagegen.Worker
	if err := decode(r, &w); err != nil {
		return nil, err
	}
	w.Enabled = true
	m, _ := images()
	saved, err := m.Put(w)
	if err != nil {
		return nil, fail(http.StatusBadRequest, err.Error())
	}
	saved.APIKey, saved.Password = "", ""
	return saved, nil
}

func (s *Server) deleteImageBackend(r *http.Request, me string) (any, error) {
	m, _ := images()
	if err := m.Remove(r.PathValue("id")); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

func (s *Server) imageBackendModels(r *http.Request, me string) (any, error) {
	m, _ := images()
	models, err := m.Models(r.Context(), r.PathValue("id"))
	if err != nil {
		return nil, fail(http.StatusBadGateway, err.Error())
	}
	if models == nil {
		models = []imagegen.Model{}
	}
	return map[string]any{"models": models}, nil
}

func (s *Server) detectImageBackends(r *http.Request, me string) (any, error) {
	m, _ := images()
	return map[string]any{"found": m.Detect(r.Context())}, nil
}

type generateBody struct {
	Quality        string `json:"image_quality"`
	Prompt         string `json:"prompt"`
	NegativePrompt string `json:"negative_prompt"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	Steps          int    `json:"steps"`
	Seed           *int64 `json:"seed"`
	Model          string `json:"model"`
	Size           string `json:"size"`
}

func (b generateBody) request() imagegen.Request {
	req := imagegen.Request{Quality: b.Quality, Prompt: b.Prompt, NegativePrompt: b.NegativePrompt, Width: b.Width, Height: b.Height, Steps: b.Steps, Seed: b.Seed, Model: b.Model}
	if b.Size != "" && req.Width == 0 && req.Height == 0 {
		var w, h int
		if _, err := parseSize(b.Size, &w, &h); err == nil {
			req.Width, req.Height = w, h
		}
	}
	return req
}

func parseSize(s string, w, h *int) (bool, error) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(s)), "x")
	if len(parts) != 2 {
		return false, errors.New("size must look like 512x512")
	}
	var a, b int
	if _, err := fmt.Sscan(parts[0], &a); err != nil {
		return false, err
	}
	if _, err := fmt.Sscan(parts[1], &b); err != nil {
		return false, err
	}
	*w, *h = a, b
	return true, nil
}

func (s *Server) generateImage(r *http.Request, me string) (any, error) {
	var body generateBody
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	m, _ := images()
	res, err := m.Generate(r.Context(), body.request(), nil)
	if err != nil {
		code := http.StatusBadGateway
		if strings.HasPrefix(err.Error(), "No image model") {
			code = http.StatusServiceUnavailable
		}
		return nil, fail(code, err.Error())
	}
	return map[string]any{
		"file": res.File, "url": "/api/images/file/" + res.File, "path": res.Path,
		"content_type": res.ContentType, "seed": res.Seed, "seconds": res.Seconds,
		"worker_id": res.WorkerID, "worker": res.WorkerName, "plugin": res.Plugin, "model": res.Model,
		"image_quality": res.Quality, "waited": res.Waited,
	}, nil
}

func (s *Server) imageFile(w http.ResponseWriter, r *http.Request) {
	if st, msg := s.checkRequest(r, false); st != 0 {
		writeErr(w, st, msg)
		return
	}
	_, sid, ok := s.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Sign in first")
		return
	}
	if st, msg := s.checkPoP(w, r, sid); st != 0 {
		writeErr(w, st, msg)
		return
	}
	m, _ := images()
	p, err := m.ImagePath(r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "Unknown image")
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		writeErr(w, http.StatusNotFound, "Unknown image")
		return
	}
	w.Header().Set("Content-Type", http.DetectContentType(data))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

func (s *Server) managedImageStatus(r *http.Request, me string) (any, error) {
	_, g := images()
	return g.Status(), nil
}

func (s *Server) managedImageDownload(r *http.Request, me string) (any, error) {
	var body struct {
		ID string `json:"id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	_, g := images()
	if err := g.Fetch(r.Context(), body.ID); err != nil {
		return nil, fail(http.StatusBadGateway, err.Error())
	}
	return g.Status(), nil
}

func (s *Server) managedImageStart(r *http.Request, me string) (any, error) {
	var body struct {
		Model  string `json:"model"`
		Device string `json:"device"`
		Tier   int    `json:"quality_tier"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	m, g := images()
	if err := g.Start(body.Model, body.Device); err != nil {
		return nil, fail(http.StatusBadRequest, err.Error())
	}
	url := "http://127.0.0.1:" + strconv.Itoa(g.Port())
	tier := body.Tier
	if tier == 0 {
		tier = 1
	}
	_, _ = m.Put(imagegen.Worker{ID: "sdcpp-managed", Name: "stable-diffusion.cpp (managed)", Plugin: imagegen.PluginSDCpp, URL: url, Model: body.Model, QualityTier: tier, Managed: true, Enabled: true, SecondsPerImage: 30})
	return g.Status(), nil
}

func (s *Server) managedImageStop(r *http.Request, me string) (any, error) {
	_, g := images()
	g.Stop()
	return g.Status(), nil
}

// ---------------------------------------------------------------- chat tool

// imageExec adds the generate_image tool to the chat executor.
type imageExec struct {
	inner chatloop.Executor
	s     *Server
}

func (e *imageExec) Capabilities() chatloop.Capabilities { return e.inner.Capabilities() }

func (e *imageExec) Run(ctx context.Context, call chatloop.Call, auth chatloop.Authorization) (chatloop.Result, error) {
	if call.Tool != chatloop.ToolGenerateImage {
		return e.inner.Run(ctx, call, auth)
	}
	if !auth.Matches(call.BotID, call.Tool, chatloop.CanonicalDigest(call.BotID, call.Tool, call.Arguments)) {
		return chatloop.Result{}, errors.New("chatwire: call is not authorized")
	}
	var body generateBody
	if err := json.Unmarshal([]byte(call.Arguments), &body); err != nil {
		return chatloop.Result{}, errors.New("invalid_arguments")
	}
	m, _ := images()
	turn := call.ID
	_ = turn
	req := body.request()
	req.Quality = ""
	q, err := e.s.imageQualityForTurn(ctx, req)
	if err != nil {
		return chatloop.Result{Content: "ERROR: " + err.Error()}, nil
	}
	req.Quality = q
	input := req
	res, err := m.Generate(ctx, req, func(st imagegen.Status) {
		if st.Phase == "queued" {
			e.s.setJobPhaseForBot(call.BotID, "image_busy")
		}
	})
	if err != nil {
		return chatloop.Result{Content: "ERROR: " + err.Error()}, nil
	}
	res.Input = &input
	if jobID, _ := ctx.Value(imageTurnKey{}).(string); jobID != "" {
		_ = e.s.view(func(db *store.DB) error {
			if j := db.Job(jobID); j != nil {
				res.Requester = j.RequestedBy
			}
			return nil
		})
	}
	e.s.noteGeneratedImage(call.BotID, res)
	msg := "Image created with " + res.WorkerName + " in " + fmt.Sprintf("%.1f", res.Seconds) + " seconds. It is shown below and saved as " + res.File + "."
	return chatloop.Result{Content: msg, Bytes: len(res.Data)}, nil
}

var (
	genMu     sync.Mutex
	genByBot  = map[string][]imagegen.Result{}
	phaseHook func(botID, phase string)
)

func (s *Server) noteGeneratedImage(botID string, res imagegen.Result) {
	genMu.Lock()
	genByBot[botID] = append(genByBot[botID], res)
	genMu.Unlock()
}

func (s *Server) takeGeneratedImages(botID string) []imagegen.Result {
	genMu.Lock()
	defer genMu.Unlock()
	out := genByBot[botID]
	delete(genByBot, botID)
	return out
}

func (s *Server) setJobPhaseForBot(botID, phase string) {
	_ = s.update("", func(t *tx) error {
		for _, j := range t.db.JobsWithStatus(model.JobRunning) {
			if j == nil || j.AgentID != botID {
				continue
			}
			j.Phase = phase
			t.emitJob(j)
		}
		return nil
	})
}

// attachGeneratedImages stores generated pictures as attachments on the bot reply.
// It runs inside the finishing update, so it uses that transaction's database.
func (s *Server) attachGeneratedImages(t *tx, channelID, messageID, botID string, imgs []imagegen.Result) {
	if len(imgs) == 0 || attachmentDir == "" {
		return
	}
	_ = os.MkdirAll(attachmentDir, 0o700)
	for _, img := range imgs {
		sum := sha256.Sum256(img.Data)
		a := store.Attachment{ChannelID: channelID, UploaderID: botID, Filename: img.File, ContentType: img.ContentType, Size: int64(len(img.Data)), SHA256: hex.EncodeToString(sum[:])}
		if cfg, _, err := imageConfig(img.Data, img.ContentType); err == nil {
			a.Width, a.Height = cfg[0], cfg[1]
		}
		a.ID = t.db.ID("att")
		a.CreatedAt = t.db.NowISO()
		if os.WriteFile(filepath.Join(attachmentDir, a.ID), img.Data, 0o600) != nil {
			continue
		}
		t.db.AddAttachment(a)
		t.db.BindAttachment(a.ID, channelID, botID, messageID)
		if img.Input != nil {
			b, _ := json.Marshal(imageMeta{Request: *img.Input, Quality: img.Quality})
			if msg := t.db.Message(channelID, messageID); msg != nil {
				msg.ToolCalls = append(msg.ToolCalls, model.ToolCall{ID: "quality-" + a.ID, Name: "image_quality_result", Args: string(b), Status: "finished", RequesterID: img.Requester, JobID: msg.JobID})
			}
		}
	}
}
