package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/swarmdecomp"
)

var swarmChatCancels sync.Map // turn id -> context.CancelFunc

type swarmModelReply struct {
	Answer   string
	Thinking string
}

func parseSwarmModelReply(raw []byte) swarmModelReply {
	var resp struct {
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
				Reasoning        string `json:"reasoning"`
			} `json:"message"`
		} `json:"choices"`
	}
	var out swarmModelReply
	if json.Unmarshal(bytes.TrimSpace(raw), &resp) == nil && len(resp.Choices) > 0 {
		m := resp.Choices[0].Message
		out.Answer = m.Content
		if m.ReasoningContent != "" {
			out.Thinking = strings.TrimSpace(m.ReasoningContent)
		} else if m.Reasoning != "" {
			out.Thinking = strings.TrimSpace(m.Reasoning)
		}
	} else {
		out.Answer = intakeReplyText(raw)
	}
	if matches := swarmThinkRE.FindAllStringSubmatch(out.Answer, -1); len(matches) > 0 {
		parts := []string{}
		if out.Thinking != "" {
			parts = append(parts, out.Thinking)
		}
		for _, m := range matches {
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(m[0], "<think>"), "</think>"))
			if inner != "" {
				parts = append(parts, inner)
			}
		}
		out.Thinking = strings.Join(parts, "\n\n")
		out.Answer = swarmThinkRE.ReplaceAllString(out.Answer, "")
	}
	out.Answer = strings.TrimSpace(out.Answer)
	return out
}

func (s *swarmWiring) doSwarmChatRequest(ctx context.Context, m swarmChatModel, payload map[string]any) ([]byte, int, error) {
	if m.ID == cloudSetupChatID {
		if s.proc == nil || s.proc.models == nil {
			return nil, 0, fmt.Errorf("The cloud connection is unavailable.")
		}
		cfg, err := s.proc.models.loadCloudConfig()
		if err != nil || cfg == nil {
			return nil, 0, fmt.Errorf("The cloud connection is unavailable.")
		}
		clean := make(map[string]any, len(payload))
		for k, v := range payload {
			if k != "chat_template_kwargs" {
				clean[k] = v
			}
		}
		if cfg.Provider == "openai" {
			if n, ok := clean["max_tokens"]; ok {
				delete(clean, "max_tokens")
				clean["max_completion_tokens"] = n
			}
		}
		var out map[string]any
		if err := cloudRequest(ctx, cfg, http.MethodPost, "/chat/completions", clean, &out); err != nil {
			return nil, 0, err
		}
		raw, err := json.Marshal(out)
		return raw, http.StatusOK, err
	}
	body, _ := json.Marshal(payload)
	if m.src.Endpoint == "" {
		if m.src.Peer == "" {
			return nil, 0, fmt.Errorf("the selected model is not reachable")
		}
		text, err := intakeCallPeer(s.proc)(ctx, m.src.Peer, m.Model, body)
		if err != nil {
			return nil, 0, err
		}
		wrapped, _ := json.Marshal(map[string]any{"choices": []map[string]any{{"message": map[string]any{"content": text}}}})
		return wrapped, http.StatusOK, nil
	}
	prefix := strings.TrimRight(m.src.Prefix, "/")
	if prefix == "" {
		prefix = "/v1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(m.src.Endpoint, "/")+prefix+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if m.src.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+m.src.APIKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return raw, resp.StatusCode, nil
}

func (s *swarmWiring) callSwarmChatModel(ctx context.Context, m swarmChatModel, msgs []map[string]any, effort string) (swarmModelReply, error) {
	maxTok := 2048
	if effort == "deep" {
		maxTok = 4096
	}
	payload := map[string]any{"model": m.Model, "messages": msgs, "stream": false, "max_tokens": maxTok}
	hasKwargs := false
	if effort == "fast" {
		payload["chat_template_kwargs"] = map[string]any{"enable_thinking": false}
		hasKwargs = true
	} else if effort == "deep" {
		payload["chat_template_kwargs"] = map[string]any{"enable_thinking": true}
		hasKwargs = true
	}
	raw, status, err := s.doSwarmChatRequest(ctx, m, payload)
	if err != nil {
		return swarmModelReply{}, err
	}
	if (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) && hasKwargs {
		delete(payload, "chat_template_kwargs")
		raw, status, err = s.doSwarmChatRequest(ctx, m, payload)
		if err != nil {
			return swarmModelReply{}, err
		}
	}
	if status < 200 || status >= 300 {
		return swarmModelReply{}, fmt.Errorf("model answered HTTP %d", status)
	}
	return parseSwarmModelReply(raw), nil
}

func buildSwarmPromptWithAttachments(prompt string, atts []swarmChatAttachment) (string, []swarmChatAttachment) {
	var textParts []string
	var images []swarmChatAttachment
	for _, a := range atts {
		if a.Kind == "image" && a.DataURL != "" {
			images = append(images, a)
		} else if a.Kind == "text" {
			textParts = append(textParts, fmt.Sprintf("--- Attached file: %s ---\n%s", a.Name, a.Text))
		}
	}
	full := prompt
	if len(textParts) > 0 {
		if full != "" {
			full += "\n\n"
		}
		full += strings.Join(textParts, "\n\n")
	}
	if full == "" && len(images) > 0 {
		full = "Describe or help with the attached image."
	}
	return full, images
}

func buildUserMessageContent(text string, images []swarmChatAttachment) any {
	if len(images) == 0 {
		return text
	}
	parts := []map[string]any{{"type": "text", "text": text}}
	for _, img := range images {
		parts = append(parts, map[string]any{
			"type":      "image_url",
			"image_url": map[string]any{"url": img.DataURL},
		})
	}
	return parts
}

var swarmThinkRE = regexp.MustCompile("(?s)<think>.*?</think>")

func (s *swarmWiring) runSwarmChat(user, convID string, isPrivate bool, turn swarmChatTurn, cfg frontman.Config, history []swarmChatTurn) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	swarmChatCancels.Store(turn.ID, cancel)
	defer swarmChatCancels.Delete(turn.ID)
	update := func(fn func(*swarmChatTurn)) {
		s.updateChatTurn(user, convID, isPrivate, turn.ID, fn)
	}
	fail := func(err error) {
		update(func(t *swarmChatTurn) {
			t.Status = "failed"
			t.Phase = ""
			t.Error = err.Error()
			if s.swarmChatCanceled(turn.ID) {
				t.Status = "canceled"
				t.Error = ""
			}
		})
	}
	if s.swarmChatCanceled(turn.ID) {
		fail(context.Canceled)
		return
	}
	discover, done := context.WithTimeout(ctx, 8*time.Second)
	models := s.chatModels(discover)
	done()

	fullPrompt, images := buildSwarmPromptWithAttachments(turn.Prompt, turn.Attachments)
	hasImage := len(images) > 0
	directModelMode := turn.Mode != "" && turn.Mode != "auto"

	var chosen swarmChatModel
	var ok bool
	if directModelMode {
		for _, m := range models {
			if m.ID == turn.Mode {
				chosen = m
				ok = true
				break
			}
		}
		if !ok {
			fail(fmt.Errorf("The selected model is not available now. Start it or choose another model."))
			return
		}
	} else {
		chosen, ok = pickSwarmChatModel(cfg, models, s)
		if !ok {
			fail(fmt.Errorf("Your selected lead model is not available now. Start it or choose another model."))
			return
		}
	}

	recent := []string{}
	start := len(history) - 4
	if start < 0 {
		start = 0
	}
	for _, h := range history[start:] {
		if h.Status == "done" {
			recent = append(recent, "User: "+swarmClip(h.Prompt, 1500)+"\nAssistant: "+swarmClip(h.Answer, 2000))
		}
	}

	directAnswer := func(target swarmChatModel, promptText string) {
		update(func(t *swarmChatTurn) {
			t.Phase = "answering"
			t.Models = []string{target.Model + " (" + target.Machine + ")"}
		})
		system := strings.TrimSpace(cfg.Frontman.SystemPrompt)
		if system == "" {
			system = "You are the coordinator of the user's local AI models. Answer directly and concisely."
		}
		msgs := []map[string]any{{"role": "system", "content": system}}
		for _, h := range history[start:] {
			if h.Status == "done" {
				hp, _ := buildSwarmPromptWithAttachments(h.Prompt, h.Attachments)
				msgs = append(msgs, map[string]any{"role": "user", "content": hp}, map[string]any{"role": "assistant", "content": h.Answer})
			}
		}
		msgs = append(msgs, map[string]any{"role": "user", "content": buildUserMessageContent(promptText, images)})
		reply, err := s.callSwarmChatModel(ctx, target, msgs, turn.Effort)
		if err != nil && len(images) > 0 {
			// Fallback to text-only if the model server rejected multimodal content.
			msgs[len(msgs)-1]["content"] = promptText + "\n\n[Note: an image was attached, but this model server did not accept image input.]"
			reply, err = s.callSwarmChatModel(ctx, target, msgs, turn.Effort)
		}
		if err != nil {
			fail(err)
			return
		}
		if reply.Answer == "" {
			fail(fmt.Errorf("The model returned an empty answer."))
			return
		}
		update(func(t *swarmChatTurn) {
			t.Answer = reply.Answer
			t.Thinking = reply.Thinking
			t.Status = "done"
			t.Phase = ""
		})
	}

	if directModelMode {
		update(func(t *swarmChatTurn) {
			t.Capability = "Direct model: " + chosen.Model
		})
		directAnswer(chosen, fullPrompt)
		return
	}

	decision := frontman.Route(fullPrompt, cfg, cfg.Frontman.EngineID, nil)
	prompt := strings.TrimSpace(decision.CleanPrompt)
	if prompt == "" {
		prompt = fullPrompt
	}
	if chosen.ID == cloudSetupChatID {
		update(func(t *swarmChatTurn) { t.Capability = "Cloud model" })
		directAnswer(chosen, prompt)
		return
	}
	needs := frontman.DetectNeeds(prompt, hasImage)
	target := chosen
	var report *frontman.CapabilityReport
	capable := map[string]bool{}
	if len(needs) > 0 {
		pctx, pcancel := context.WithTimeout(ctx, 6*time.Second)
		inv := make([]frontman.EngineCapability, len(models))
		var wg sync.WaitGroup
		for i, m := range models {
			if m.src.Endpoint == "" || m.ID == cloudSetupChatID {
				continue
			}
			wg.Add(1)
			go func(i int, m swarmChatModel) {
				defer wg.Done()
				inv[i] = frontman.ProbeEngine(pctx, frontman.ProbeTarget{ID: m.ID, Name: m.Model, Endpoint: m.src.Endpoint, Key: m.src.APIKey})
			}(i, m)
		}
		wg.Wait()
		pcancel()
		filtered := []frontman.EngineCapability{}
		for i := range inv {
			if inv[i].ID != "" {
				filtered = append(filtered, inv[i])
			}
		}
		ordered := filtered
		rep := frontman.CheckCapabilities(needs, chosen.ID, ordered)
		report = &rep
		for _, c := range filtered {
			has := c.Reachable
			for _, n := range needs {
				if n == frontman.CapVision || n == frontman.CapAudio || n == frontman.CapTools || n == frontman.CapLongCtx || n == frontman.CapCode {
					if !c.Capabilities[n] {
						has = false
					}
				}
			}
			capable[c.ID] = has
		}
		if rep.RoutedEngine != "" && rep.RoutedEngine != chosen.ID {
			for _, m := range models {
				if m.ID == rep.RoutedEngine {
					target = m
				}
			}
		}
	}
	if decision.Delegated && report == nil {
		for _, m := range models {
			if decision.Model != "" && strings.EqualFold(m.Model, decision.Model) {
				target = m
				break
			}
		}
	}
	update(func(t *swarmChatTurn) {
		t.Category = decision.Category
		t.Needs = needs
		if report != nil {
			t.Capability = report.PlainSummary
		} else if len(needs) == 0 {
			t.Capability = "Capability check: text task."
		} else {
			t.Capability = "Capability check completed."
		}
	})

	heavy := decision.Category == frontman.CategoryCoding || decision.Category == frontman.CategoryResearch || decision.Category == frontman.CategoryReasoning
	delegate := decision.Delegated || heavy || (report != nil && report.RoutedEngine != "" && report.RoutedEngine != report.ChosenEngine)
	if decision.Override == frontman.HandlerFrontman || hasImage {
		// Image turns go directly to the selected vision-capable model so multimodal payloads are preserved.
		delegate = false
	}
	if ctx.Err() != nil || s.swarmChatCanceled(turn.ID) {
		fail(context.Canceled)
		return
	}

	if !delegate {
		directAnswer(target, prompt)
		return
	}

	st := s.chatState()
	workers := []swarmdecomp.Worker{}
	orderedModels := []swarmChatModel{target}
	for _, m := range models {
		if m.ID != target.ID {
			orderedModels = append(orderedModels, m)
		}
	}
	task := swarmdecomp.TaskGeneral
	switch decision.Category {
	case frontman.CategoryCoding:
		task = swarmdecomp.TaskGeneral
	case frontman.CategoryResearch:
		task = swarmdecomp.TaskResearch
	case frontman.CategoryReasoning:
		task = swarmdecomp.TaskPlanning
	}
	for i, m := range orderedModels {
		if m.src.Endpoint == "" || m.ID == cloudSetupChatID {
			continue
		}
		if len(needs) > 0 && report != nil {
			any := false
			for _, v := range capable {
				if v {
					any = true
				}
			}
			if any && !capable[m.ID] {
				continue
			}
		}
		ep := strings.TrimRight(m.src.Endpoint, "/")
		if u, err := url.Parse(ep); err == nil && u.Hostname() == "localhost" {
			port := u.Port()
			u.Host = "127.0.0.1"
			if port != "" {
				u.Host += ":" + port
			}
			ep = u.String()
		}
		if m.src.Prefix != "" && m.src.Prefix != "/v1" {
			ep += strings.TrimSuffix(strings.TrimRight(m.src.Prefix, "/"), "/v1")
		}
		id := "chat-" + swarmChatHash(m.ID)
		nctx := m.src.ContextTokens
		if nctx <= 0 {
			nctx = 16384
		}
		score := 50 + float64(len(orderedModels)-i)
		if i == 0 {
			score = 100
		}
		st.mu.Lock()
		st.keys[id] = m.src.APIKey
		st.mu.Unlock()
		workers = append(workers, swarmdecomp.Worker{
			ID: id, Model: m.Model, ModelFamily: inferModelFamilyOrBase(m.Model),
			Role: swarmdecomp.RoleCoder, HostID: m.Machine, MaxConcurrency: 1,
			NCtx: nctx, OutputReservation: 2048, CapabilityScore: score,
			Endpoint: ep, Awake: true,
		})
	}
	if s.proc != nil && s.proc.remoteJobs != nil {
		rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
		for _, w := range candidatesToSwarmWorkers(s.proc.remoteJobs.liveCandidates(rctx)) {
			dup := false
			for _, x := range workers {
				if x.Model == w.Model && strings.EqualFold(x.HostID, w.HostID) {
					dup = true
				}
			}
			if !dup {
				workers = append(workers, w)
			}
		}
		rcancel()
	}
	if len(workers) == 0 && s.switchboard != nil {
		workers = append(workers, s.switchboard.Snapshot().AwakeWorkers...)
	}
	if len(workers) == 0 {
		fail(fmt.Errorf("No worker model is available for this task."))
		return
	}

	st.mu.Lock()
	runner, err := s.chatRunner(st)
	st.mu.Unlock()
	if err != nil {
		fail(err)
		return
	}
	items := swarmChatItems(prompt, task)
	objective := "Earlier conversation (context only):\n" + strings.Join(recent, "\n\n") + "\n\nCurrent request:\n" + swarmClip(prompt, 6000)
	if len(recent) == 0 {
		objective = swarmClip(prompt, 6000)
	}
	job, err := runner.StartJob(ctx, swarmdecomp.ChunkedJobRequest{
		JobID:          "job-" + turn.ID,
		Objective:      objective,
		PassCondition:  "The answer fulfills the user's request completely and accurately.",
		TaskClass:      task,
		Items:          items,
		Workers:        workers,
		ForceDecompose: len(items) > 1,
		MaxRetries:     1,
		LocalOnly:      true,
	})
	if err != nil {
		fail(err)
		return
	}
	update(func(t *swarmChatTurn) {
		t.JobID = job.JobID
		t.Phase = job.Phase
		t.Models = []string{}
		seen := map[string]bool{}
		if job.Plan != nil {
			for _, u := range job.Plan.Units {
				for _, w := range workers {
					if w.ID == u.TargetWorkerID && !seen[w.ID] {
						seen[w.ID] = true
						t.Models = append(t.Models, w.Model+" ("+w.HostID+")")
					}
				}
			}
		}
	})
	if s.swarmChatCanceled(turn.ID) {
		_, _ = runner.CancelJob(context.Background(), job.JobID)
	}
	job, err = runner.WaitJob(ctx, job.JobID)
	if err != nil {
		_, _ = runner.CancelJob(context.Background(), job.JobID)
		fail(err)
		return
	}
	answer := ""
	if job.ArtifactPath != "" {
		if b, e := os.ReadFile(job.ArtifactPath); e == nil {
			answer = strings.TrimSpace(string(b))
		}
	}
	if answer == "" {
		answer = strings.TrimSpace(job.Recombine.MergedText)
	}
	if answer == "" {
		answer = strings.TrimSpace(job.UserView)
	}
	answer = strings.TrimSpace(swarmThinkRE.ReplaceAllString(answer, ""))
	canceled := s.swarmChatCanceled(turn.ID)
	for _, w := range workers {
		if w.Model != "" && strings.HasPrefix(w.ID, "chat-") {
			answer = strings.ReplaceAll(answer, w.ID, w.Model)
		}
	}
	if strings.HasPrefix(answer, "NOTE: No independent cross-family check was run (") {
		if i := strings.Index(answer, ")."+string([]byte{10})); i >= 0 {
			answer = "Note: No separate model was available to independently check this answer." + answer[i+2:]
		}
	}
	finalModels := []string{}
	for _, u := range job.Units {
		name := u.ModelID
		for _, w := range workers {
			if w.ID == u.ModelID && w.Model != "" {
				name = w.Model
			}
		}
		if name == "" {
			continue
		}
		if u.MachineID != "" {
			name += " (" + u.MachineID + ")"
		}
		dup := false
		for _, n := range finalModels {
			dup = dup || n == name
		}
		if !dup {
			finalModels = append(finalModels, name)
		}
	}
	update(func(t *swarmChatTurn) {
		t.Phase = ""
		t.Models = finalModels
		switch {
		case job.Status == swarmdecomp.JobStatusCanceled || canceled:
			t.Status = "canceled"
		case job.Status != swarmdecomp.JobStatusCompleted:
			t.Status = "failed"
			t.Error = job.Error
			if t.Error == "" {
				t.Error = "The task did not complete (" + string(job.Status) + ")."
			}
		case answer == "":
			t.Status = "failed"
			t.Error = "The task finished without an answer."
		default:
			t.Status = "done"
			t.Answer = answer
		}
	})
}

func swarmClip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func swarmChatItems(prompt string, task swarmdecomp.TaskClass) []swarmdecomp.InputItem {
	parts := []string{}
	for _, line := range strings.Split(prompt, "\n") {
		l := strings.TrimSpace(line)
		if swarmListRE.MatchString(l) {
			parts = append(parts, swarmListRE.ReplaceAllString(l, ""))
		} else if len(parts) > 0 && l != "" {
			parts[len(parts)-1] += "\n" + l
		}
	}
	if len(parts) < 2 {
		parts = []string{prompt}
	}
	if len(prompt) > 12000 && len(parts) == 1 {
		parts = nil
		r := []rune(prompt)
		for len(r) > 0 {
			n := 6000
			if n > len(r) {
				n = len(r)
			}
			parts = append(parts, string(r[:n]))
			r = r[n:]
		}
	}
	if len(parts) > 12 {
		parts = []string{prompt}
	}
	items := make([]swarmdecomp.InputItem, 0, len(parts))
	for i, p := range parts {
		items = append(items, swarmdecomp.InputItem{Path: fmt.Sprintf("part-%d.txt", i+1), Content: p, TaskClass: task})
	}
	return items
}

var swarmListRE = regexp.MustCompile("^(?:[-*]|[0-9]+[.)])[[:space:]]+")
