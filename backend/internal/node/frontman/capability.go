package frontman

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Capability check: at the Frontman's handoff, work out what a task needs and
// compare it with what each engine in the swarm can actually do.

const (
	CapVision     = "vision"
	CapAudio      = "audio"
	CapSpeech     = "speech"
	CapImageGen   = "image_generation"
	CapTools      = "tool_calling"
	CapLongCtx    = "long_context"
	CapCode       = "code"
	CapWeb        = "web"
	CapEmbeddings = "embeddings"
)

var capWords = map[string]string{
	CapVision: "see images", CapAudio: "listen to audio", CapSpeech: "speak", CapImageGen: "draw or make images",
	CapTools: "use tools", CapLongCtx: "read very long text", CapCode: "write code", CapWeb: "search the web", CapEmbeddings: "compare documents by meaning",
}

var needRules = []struct {
	cap string
	re  *regexp.Regexp
}{
	{CapVision, regexp.MustCompile(`(?i)\b(image|images|picture|pictures|photo|photos|screenshot|screenshots|diagram|drawing|look at th(is|e) (image|picture|photo)|what('s| is) in th(is|e) (image|picture|photo)|ocr|read the text in)\b|\.(png|jpe?g|webp|gif|bmp)\b`)},
	{CapAudio, regexp.MustCompile(`(?i)\b(transcribe|transcription|audio file|voice recording|listen to)\b|\.(mp3|wav|flac|ogg|m4a)\b`)},
	{CapSpeech, regexp.MustCompile(`(?i)\b(read (this|it) aloud|text.to.speech|say (this|it) out loud|speak (this|it))\b`)},
	{CapImageGen, regexp.MustCompile(`(?i)\b(draw|generate|create|make|paint|render)\b[^.?!]{0,40}\b(image|picture|illustration|logo|artwork|character|mascot|icon)\b`)},
	{CapTools, regexp.MustCompile(`(?i)\b(use (a|the) tool|call (a|the) tool|run (a|the) command|open the file|edit the file)\b`)},
	{CapWeb, regexp.MustCompile(`(?i)\b(search the web|web search|look (it )?up online|latest news|current price)\b`)},
	{CapCode, regexp.MustCompile(`(?i)\b(write|fix|debug|refactor)\b[^.?!]{0,30}\b(code|function|script|program|bug)\b`)},
	{CapEmbeddings, regexp.MustCompile(`(?i)\b(embedding|embeddings|semantic search)\b`)},
}

// DetectNeeds returns the capabilities a prompt asks for.
func DetectNeeds(prompt string, hasImageAttachment bool) []string {
	needs := []string{}
	if hasImageAttachment {
		needs = append(needs, CapVision)
	}
	for _, r := range needRules {
		if r.re.MatchString(prompt) {
			dup := false
			for _, n := range needs {
				if n == r.cap {
					dup = true
				}
			}
			if !dup {
				needs = append(needs, r.cap)
			}
		}
	}
	if len(prompt) > 60000 {
		needs = append(needs, CapLongCtx)
	}
	return needs
}

// EngineCapability is one engine in the probed inventory.
type EngineCapability struct {
	ID           string          `json:"id"`
	Name         string          `json:"name,omitempty"`
	Endpoint     string          `json:"endpoint,omitempty"`
	Reachable    bool            `json:"reachable"`
	Capabilities map[string]bool `json:"capabilities"`
	ContextSize  int             `json:"context_size,omitempty"`
}

// ProbeTarget is an engine to probe.
type ProbeTarget struct {
	ID, Name, Endpoint, Key string
}

type probeCacheEntry struct {
	at  time.Time
	res EngineCapability
}

var (
	probeMu    sync.Mutex
	probeCache = map[string]probeCacheEntry{}
)

// ProbeEngine asks a llama.cpp-style server what it can do via GET /props.
// Vision shows up as modalities.vision; audio as modalities.audio.
func ProbeEngine(ctx context.Context, t ProbeTarget) EngineCapability {
	probeMu.Lock()
	if c, ok := probeCache[t.Endpoint]; ok && time.Since(c.at) < 60*time.Second {
		probeMu.Unlock()
		r := c.res
		r.ID, r.Name = t.ID, t.Name
		return r
	}
	probeMu.Unlock()

	res := EngineCapability{ID: t.ID, Name: t.Name, Endpoint: t.Endpoint, Capabilities: map[string]bool{}}
	base := strings.TrimRight(t.Endpoint, "/")
	base = strings.TrimSuffix(base, "/v1")
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, base+"/props", nil)
	if err == nil {
		if t.Key != "" {
			req.Header.Set("Authorization", "Bearer "+t.Key)
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if resp.StatusCode == http.StatusOK {
				res.Reachable = true
				var p struct {
					Modalities map[string]bool `json:"modalities"`
					Template   map[string]bool `json:"chat_template_caps"`
					Gen        struct {
						NCtx int `json:"n_ctx"`
					} `json:"default_generation_settings"`
				}
				if json.Unmarshal(raw, &p) == nil {
					res.Capabilities[CapVision] = p.Modalities["vision"]
					res.Capabilities[CapAudio] = p.Modalities["audio"]
					res.Capabilities[CapTools] = p.Template["supports_tools"]
					res.ContextSize = p.Gen.NCtx
					res.Capabilities[CapLongCtx] = p.Gen.NCtx >= 32768
				}
			} else if resp.StatusCode == http.StatusUnauthorized {
				res.Reachable = true
			}
		}
	}
	if !res.Reachable {
		// Servers without /props: check /v1/models.
		cctx2, cancel2 := context.WithTimeout(ctx, 3*time.Second)
		defer cancel2()
		if req2, err := http.NewRequestWithContext(cctx2, http.MethodGet, base+"/v1/models", nil); err == nil {
			if t.Key != "" {
				req2.Header.Set("Authorization", "Bearer "+t.Key)
			}
			if resp, err := http.DefaultClient.Do(req2); err == nil {
				res.Reachable = resp.StatusCode < 500
				resp.Body.Close()
			}
		}
	}
	// Every reachable text engine can do ordinary code/text work.
	res.Capabilities[CapCode] = res.Reachable
	probeMu.Lock()
	probeCache[t.Endpoint] = probeCacheEntry{at: time.Now(), res: res}
	probeMu.Unlock()
	return res
}

// CapabilityGap is a need no engine (or not the chosen one) can meet.
type CapabilityGap struct {
	Capability     string   `json:"capability"`
	Message        string   `json:"message"`
	Recommendation string   `json:"recommendation"`
	Alternatives   []string `json:"alternatives,omitempty"`
	SetupOffer     string   `json:"setup_offer,omitempty"`
}

// CapabilityReport is attached to the Frontman decision.
type CapabilityReport struct {
	Needs         []string           `json:"needs"`
	ChosenEngine  string             `json:"chosen_engine,omitempty"`
	RoutedEngine  string             `json:"routed_engine,omitempty"`
	Inventory     []EngineCapability `json:"inventory"`
	Gaps          []CapabilityGap    `json:"gaps,omitempty"`
	PlainSummary  string             `json:"plain_summary,omitempty"`
	SetupNeedsYou bool               `json:"setup_needs_you,omitempty"`
}

func hasAll(e EngineCapability, needs []string) bool {
	for _, n := range needs {
		if n == CapSpeech || n == CapImageGen || n == CapWeb || n == CapEmbeddings {
			// Not provided by chat engines; handled by separate services, so not a chat-engine gap.
			continue
		}
		if !e.Capabilities[n] {
			return false
		}
	}
	return true
}

func recommendation(cap string) (string, string) {
	switch cap {
	case CapVision:
		return "Add the vision add-on file (mmproj) that matches this model and restart it, or pick a model that can see images and fits your graphics memory.",
			"Guided setup can back up the current settings, add the matching mmproj, restart the model, and test it with a picture. Nothing changes unless you choose to run it."
	case CapAudio:
		return "Use a model with audio support, or set up a local speech-to-text server in Voice settings.", ""
	case CapTools:
		return "Pick a model whose chat template supports tool calling, or turn on HandySwarm's tool mode for this engine.", ""
	case CapLongCtx:
		return "Raise the context size of this model if your memory allows, or send the task to an engine with a longer memory.", ""
	}
	return "Pick or add an engine that can do this.", ""
}

// CheckCapabilities compares needs with the inventory and picks a capable engine.
func CheckCapabilities(needs []string, chosen string, inv []EngineCapability) CapabilityReport {
	rep := CapabilityReport{Needs: needs, ChosenEngine: chosen, Inventory: inv, RoutedEngine: chosen}
	if len(needs) == 0 {
		return rep
	}
	var chosenInv *EngineCapability
	for i := range inv {
		if inv[i].ID == chosen {
			chosenInv = &inv[i]
		}
	}
	if chosenInv != nil && hasAll(*chosenInv, needs) {
		return rep
	}
	for _, e := range inv {
		if e.Reachable && e.ID != chosen && hasAll(e, needs) {
			rep.RoutedEngine = e.ID
			break
		}
	}
	missing := []string{}
	for _, n := range needs {
		if n == CapSpeech || n == CapImageGen || n == CapWeb || n == CapEmbeddings {
			continue
		}
		if chosenInv != nil && chosenInv.Capabilities[n] {
			continue
		}
		missing = append(missing, n)
	}
	if rep.RoutedEngine != chosen {
		names := []string{}
		for _, n := range missing {
			names = append(names, capWords[n])
		}
		rep.PlainSummary = fmt.Sprintf("This task needs a model that can %s. The chosen engine can't, so it was sent to %s, which can.", strings.Join(names, " and "), rep.RoutedEngine)
		return rep
	}
	for _, n := range missing {
		alts := []string{}
		for _, e := range inv {
			if e.Capabilities[n] {
				alts = append(alts, e.ID)
			}
		}
		rec, offer := recommendation(n)
		word := capWords[n]
		if word == "" {
			word = n
		}
		rep.Gaps = append(rep.Gaps, CapabilityGap{
			Capability:     n,
			Message:        fmt.Sprintf("This task needs a model that can %s, but none of your engines can.", word),
			Recommendation: rec,
			Alternatives:   alts,
			SetupOffer:     offer,
		})
	}
	if len(rep.Gaps) > 0 {
		rep.SetupNeedsYou = true
		rep.PlainSummary = rep.Gaps[0].Message + " " + rep.Gaps[0].Recommendation
	}
	return rep
}
