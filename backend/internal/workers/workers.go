// Package workers is the seam between the SkeinWorks shim and whatever runs agent jobs.
//
// The server never calls a worker directly: every agent invocation (a mention, a DM, an explicit job) is first
// planned (Plan), then checked by internal/guardrails, and only an allowed or guardian-approved job is handed to an
// Adapter. Adapters stream Events back; the server persists each one and turns it into gateway events.
//
// Two adapters ship:
//   - Local: an in-process, deterministic runner (the default; no skeind needed).
//   - Skeind: an HTTP + NDJSON client for skeind's worker queue, over loopback TCP or a Unix socket.
package workers

import (
	"context"
	"regexp"
	"strings"

	"skeinworks/shim/internal/botpreset"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
)

// JobRequest is everything a worker is told about a job. It is also the JSON body skeind receives.
type JobRequest struct {
	JobID           string              `json:"job_id"`
	Kind            string              `json:"kind"` // mention | dm | job
	AgentID         string              `json:"agent_id"`
	AgentName       string              `json:"agent_name"`
	AgentTitle      string              `json:"agent_title,omitempty"`
	Directives      string              `json:"directives,omitempty"`
	SoulFile        string              `json:"soul_file,omitempty"`
	Temperature     *float64            `json:"temperature,omitempty"`
	Sampling        *botpreset.Sampling `json:"sampling,omitempty"`
	RequestedBy     string              `json:"requested_by"`
	RequesterName   string              `json:"requester_name"`
	ChannelID       string              `json:"channel_id"`
	GuildID         string              `json:"guild_id,omitempty"`
	Prompt          string              `json:"prompt"`
	Tools           []model.PlannedTool `json:"tools"`            // the only tools the job may use
	Grants          []string            `json:"grants,omitempty"` // permission labels a guardian approved for this job
	ApprovedBy      string              `json:"approved_by,omitempty"`
	PinnedModel     string              `json:"pinned_model,omitempty"`
	History         []ChatMessage       `json:"history,omitempty"`
	HistorySnippets []HistorySnippet    `json:"history_snippets,omitempty"`
	// AgentSoftware names the program that answers this bot ("" or "direct" = the local model itself).
	AgentSoftware string `json:"agent_software,omitempty"`
	// OwnLine asks for a reserved line on the model server. LineRank is this bot's place among all own-line bots
	// and LineBots is how many own-line bots there are.
	OwnLine  bool `json:"own_line,omitempty"`
	LineRank int  `json:"line_rank,omitempty"`
	LineBots int  `json:"line_bots,omitempty"`
	// ReactionSignals are short low-token lines about reactions people left on this bot's messages.
	ReactionSignals string `json:"reaction_signals,omitempty"`
	// RequesterIsKid asks for age-appropriate child-safety guidance in the system prompt.
	RequesterIsKid bool             `json:"requester_is_kid,omitempty"`
	Answer         *AnswerExecution `json:"-"`
	IntakeClass    string           `json:"-"`
	SupportPrompt  string           `json:"-"`
}

// ChatMessage is one prior turn in the active conversation thread.
type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// HistorySnippet is a matching excerpt from an earlier thread with the same bot.
type HistorySnippet struct {
	ChannelID string `json:"channel_id"`
	Author    string `json:"author"`
	Content   string `json:"content"`
	CreatedAt string `json:"created_at"`
}

// Event types, in the order a healthy job produces them.
const (
	EvStarted   = "started"    // the worker picked the job up (Worker names it)
	EvToolStart = "tool_start" // Tool.ID, Name, Args
	EvToolEnd   = "tool_end"   // Tool.ID, Status (ok|error), Result, DurationMS
	EvChunk     = "chunk"      // Text is appended to the reply
	EvProgress  = "progress"   // Progress 0..1, Phase, token counts
	EvDone      = "done"       // terminal
	EvFailed    = "failed"     // terminal, Error
	EvCanceled  = "canceled"   // terminal
)

// Event is one line of a job's stream.
type Event struct {
	Type      string   `json:"type"`
	Worker    string   `json:"worker,omitempty"`
	Model     string   `json:"model,omitempty"`
	Text      string   `json:"text,omitempty"`
	Tool      *ToolEvt `json:"tool,omitempty"`
	Progress  float64  `json:"progress,omitempty"`
	Phase     string   `json:"phase,omitempty"`
	TokensIn  int      `json:"tokens_in,omitempty"`
	TokensOut int      `json:"tokens_out,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// ToolEvt describes one tool call in a stream.
type ToolEvt struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Args       string `json:"args,omitempty"`
	Status     string `json:"status,omitempty"`
	Result     string `json:"result,omitempty"`
	DurationMS int    `json:"duration_ms,omitempty"`
}

// Terminal reports whether an event ends its stream.
func (e Event) Terminal() bool { return e.Type == EvDone || e.Type == EvFailed || e.Type == EvCanceled }

// Health is an adapter's view of its workers.
type Health struct {
	Adapter string `json:"adapter"`
	OK      bool   `json:"ok"`
	Workers int    `json:"workers"`
	Queue   int    `json:"queue"`
	Detail  string `json:"detail,omitempty"`
}

// Adapter runs jobs. Dispatch returns a stream that ends with exactly one terminal event and is then closed;
// cancelling ctx abandons the stream (shutdown) without cancelling the job on the worker. Cancel asks the worker to
// stop a job; its stream then ends with EvCanceled.
type Adapter interface {
	Name() string
	Dispatch(ctx context.Context, req JobRequest) (<-chan Event, error)
	Cancel(ctx context.Context, jobID string) error
	Health(ctx context.Context) Health
}

// ---------------------------------------------------------------- planning

var webIntent = regexp.MustCompile(`(?i)\b(search|look\s*up|google|web|online|internet|pictures?|photos?|images?|fetch|news|latest)\b`)

// toolNeeds is the permission each known tool requires. Unknown tools need Use Tools.
var toolNeeds = map[string]uint64{
	"search_web":    perms.WebAccess | perms.UseTools,
	"web_fetch":     perms.WebAccess | perms.UseTools,
	"read_file":     perms.UseTools,
	"write_file":    perms.UseTools,
	"run_tests":     perms.UseTools,
	"lint":          perms.UseTools,
	"review_diff":   perms.UseTools,
	"queue_job":     perms.QueueJobs,
	"assign_worker": perms.QueueJobs,
	"digest":        0,
	"explain":       0,
}

// ToolName strips annotations such as "search_web (gated)" from an agent's tool list.
func ToolName(s string) string {
	if i := strings.IndexByte(s, ' '); i > 0 {
		return s[:i]
	}
	return s
}

func hasTool(a *model.User, name string) bool {
	if a.Agent == nil {
		return false
	}
	for _, t := range a.Agent.Tools {
		if ToolName(t) == name {
			return true
		}
	}
	return false
}

// Plan decides, deterministically and before anything runs, which tools a job will use. The guardrails check the
// plan's permission bits; workers may only use planned tools.
func Plan(agent *model.User, prompt string) []model.PlannedTool {
	short := Shorten(prompt, 60)
	var out []model.PlannedTool
	add := func(name, args string) {
		out = append(out, model.PlannedTool{Name: name, Args: args, Need: toolNeeds[name]})
	}
	switch {
	case webIntent.MatchString(prompt) && hasTool(agent, "search_web"):
		add("search_web", `"`+short+`" safe=strict`)
	case webIntent.MatchString(prompt) && hasTool(agent, "web_fetch"):
		add("web_fetch", `"`+short+`"`)
	case hasTool(agent, "run_tests"):
		add("read_file", "frontend/src/lib/guardrails.ts")
		add("run_tests", "npm run typecheck && npm run build")
	case hasTool(agent, "lint"):
		add("lint", "spike/current-diff")
	case hasTool(agent, "queue_job"):
		add("queue_job", `"`+short+`"`)
	case hasTool(agent, "explain"):
		add("explain", `"`+short+`"`)
	}
	return out
}

// Need is the union of a plan's permission bits.
func Need(plan []model.PlannedTool) uint64 {
	var n uint64
	for _, t := range plan {
		n |= t.Need
	}
	return n
}

// Shorten trims s to n runes with an ellipsis.
func Shorten(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
