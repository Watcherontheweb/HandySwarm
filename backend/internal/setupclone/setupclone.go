// Package setupclone finds the AI apps, models, personas, agents, tools and
// saved keys a person already has on this computer ("Bring your AI setup with\n// you") and describes what importing each one into HandySwarm would do.
//
// Detection is local and read-only: it only reads files under the person's
// home and app-data folders, opens databases read-only and immutable, never
// writes, moves or deletes anything, and never contacts the network. Secret
// values (API keys) are kept in memory only, never put in a result sent to
// the screen, and never logged.
package setupclone

import (
	"os"
	"path/filepath"
	"runtime"
	"skeinworks/shim/internal/botpreset"
	"sort"
	"strings"
)

// Item kinds.
const (
	KindServer  = "server"  // a model server or runner, with its models
	KindModel   = "model"   // downloaded model files
	KindPersona = "persona" // a character, persona, assistant or system prompt
	KindPreset  = "preset"  // sampling settings such as temperature
	KindAgent   = "agent"   // an agent framework profile (Hermes, OpenClaw)
	KindCoding  = "coding"  // a coding assistant's model choice or custom instructions
	KindMCP     = "mcp"     // an MCP tool server
	KindHistory = "history" // saved chats
	KindKey     = "api_key" // a cloud provider API key (presence only)
	KindPrompt  = "prompt"  // custom instructions / rules
)

// Item is one thing found on this computer.
type Item struct {
	ID         string   `json:"id"`
	App        string   `json:"app"`
	Kind       string   `json:"kind"`
	Title      string   `json:"title"`
	Detail     string   `json:"detail,omitempty"`
	ImportDoes string   `json:"import_does"`
	Checked    bool     `json:"checked"`
	Files      []string `json:"files"`
	Models     []string `json:"models,omitempty"`
	Endpoint   string   `json:"endpoint,omitempty"`
	EngineID   string   `json:"engine_id,omitempty"`
	Running    bool     `json:"running,omitempty"`

	// Payload kept on the server for the import. Never sent to the browser.
	Text        string              `json:"-"` // persona / instructions / soul text
	Soul        string              `json:"-"`
	Temperature *float64            `json:"-"`
	Sampling    *botpreset.Sampling `json:"-"`
	Model       string              `json:"-"`
	AgentKind   string              `json:"-"`
	Command     string              `json:"-"`
	MCP         *MCPServer          `json:"-"`
	Chats       []Chat              `json:"-"`
	secret      string
	keyName     string
}

// Secret returns the API key value held for an api_key item (import only).
func (i *Item) Secret() string { return i.secret }

// KeyName returns the provider key name, e.g. OPENAI_API_KEY.
func (i *Item) KeyName() string { return i.keyName }

// MCPServer is one tool server from an mcp.json-style file.
type MCPServer struct {
	Name    string            `json:"name"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	URL     string            `json:"url,omitempty"`
	Env     map[string]string `json:"-"` // may hold keys; stored encrypted only if keys are imported
	From    string            `json:"from"`
	Enabled bool              `json:"enabled"`
}

// Chat is one saved conversation.
type Chat struct {
	App      string
	Title    string
	Messages []ChatMessage
}

// ChatMessage is one message of a saved conversation.
type ChatMessage struct {
	Role string
	Text string
}

// AppGroup groups found items by the app they came from.
type AppGroup struct {
	App   string  `json:"app"`
	Items []*Item `json:"items"`
}

// Result is everything a scan found.
type Result struct {
	Apps      []AppGroup `json:"apps"`
	FilesRead []string   `json:"files_read"`
	Home      string     `json:"home"`
	Notes     []string   `json:"notes,omitempty"`

	items []*Item
}

// Items returns every found item.
func (r *Result) Items() []*Item { return r.items }

// Find returns the item with id.
func (r *Result) Find(id string) *Item {
	for _, it := range r.items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

// Roots are the folders detection looks in. Tests point them at fixtures.
type Roots struct {
	GOOS         string
	Home         string
	AppData      string // Windows %APPDATA%
	LocalAppData string // Windows %LOCALAPPDATA%
	Getenv       func(string) string
}

// DefaultRoots returns the folders of the current user on this computer.
// HANDYSWARM_SETUP_HOME points detection at another home folder (used by
// isolated test instances).
func DefaultRoots() Roots {
	home, _ := os.UserHomeDir()
	if h := strings.TrimSpace(os.Getenv("HANDYSWARM_SETUP_HOME")); h != "" {
		home = h
	}
	r := Roots{GOOS: runtime.GOOS, Home: home, Getenv: os.Getenv}
	if r.GOOS == "windows" {
		r.AppData = os.Getenv("APPDATA")
		r.LocalAppData = os.Getenv("LOCALAPPDATA")
		if strings.TrimSpace(os.Getenv("HANDYSWARM_SETUP_HOME")) != "" {
			r.AppData = filepath.Join(home, "AppData", "Roaming")
			r.LocalAppData = filepath.Join(home, "AppData", "Local")
		}
		if r.AppData == "" {
			r.AppData = filepath.Join(home, "AppData", "Roaming")
		}
		if r.LocalAppData == "" {
			r.LocalAppData = filepath.Join(home, "AppData", "Local")
		}
	}
	return r
}

func (r Roots) getenv(k string) string {
	if r.Getenv == nil {
		return ""
	}
	return strings.TrimSpace(r.Getenv(k))
}

// configDir is the per-user configuration folder (XDG on Linux).
func (r Roots) configDir() string {
	switch r.GOOS {
	case "windows":
		return r.AppData
	case "darwin":
		return filepath.Join(r.Home, "Library", "Application Support")
	}
	if x := r.getenv("XDG_CONFIG_HOME"); x != "" && r.getenv("HANDYSWARM_SETUP_HOME") == "" {
		return x
	}
	return filepath.Join(r.Home, ".config")
}

// dataDir is the per-user data folder.
func (r Roots) dataDir() string {
	switch r.GOOS {
	case "windows":
		return r.LocalAppData
	case "darwin":
		return filepath.Join(r.Home, "Library", "Application Support")
	}
	if x := r.getenv("XDG_DATA_HOME"); x != "" && r.getenv("HANDYSWARM_SETUP_HOME") == "" {
		return x
	}
	return filepath.Join(r.Home, ".local", "share")
}

func (r Roots) vscodeUser() string {
	switch r.GOOS {
	case "windows":
		return filepath.Join(r.AppData, "Code", "User")
	case "darwin":
		return filepath.Join(r.Home, "Library", "Application Support", "Code", "User")
	}
	return filepath.Join(r.Home, ".config", "Code", "User")
}

type scanner struct {
	roots Roots
	res   *Result
	read  map[string]bool
	ids   map[string]int
}

// Scan looks through the folders in roots and returns what it found.
func Scan(roots Roots) *Result {
	s := &scanner{roots: roots, res: &Result{Home: roots.Home, FilesRead: []string{}, Apps: []AppGroup{}}, read: map[string]bool{}, ids: map[string]int{}}
	if roots.Home == "" {
		s.res.Notes = append(s.res.Notes, "The home folder could not be found.")
		return s.finish()
	}
	s.detectOllama()
	s.detectLMStudio()
	s.detectJan()
	s.detectGPT4All()
	s.detectKoboldCpp()
	s.detectTextGenWebUI()
	s.detectLlamaCpp()
	s.detectVLLM()
	s.detectLocalAI()
	s.detectLooseGGUF()
	s.detectOpenWebUI()
	s.detectSillyTavern()
	s.detectAnythingLLM()
	s.detectLibreChat()
	s.detectMsty()
	s.detectContinue()
	s.detectCline()
	s.detectAider()
	s.detectOpenCode()
	s.detectHermes()
	s.detectOpenClaw()
	s.detectMCPFiles()
	s.detectEnvKeys()
	return s.finish()
}

func (s *scanner) finish() *Result {
	groups := map[string][]*Item{}
	var order []string
	for _, it := range s.res.items {
		if _, ok := groups[it.App]; !ok {
			order = append(order, it.App)
		}
		groups[it.App] = append(groups[it.App], it)
	}
	for _, app := range order {
		s.res.Apps = append(s.res.Apps, AppGroup{App: app, Items: groups[app]})
	}
	for f := range s.read {
		s.res.FilesRead = append(s.res.FilesRead, f)
	}
	sort.Strings(s.res.FilesRead)
	return s.res
}

func defaultChecked(kind string) bool {
	switch kind {
	case KindHistory, KindKey, KindMCP:
		return false
	}
	return true
}

func (s *scanner) add(it *Item) *Item {
	base := slug(it.App) + ":" + it.Kind + ":" + slug(it.Title)
	s.ids[base]++
	it.ID = base
	if s.ids[base] > 1 {
		it.ID = base + ":" + itoa(s.ids[base])
	}
	it.Checked = defaultChecked(it.Kind)
	if it.Files == nil {
		it.Files = []string{}
	}
	if it.ImportDoes == "" {
		it.ImportDoes = importDoes(it)
	}
	s.res.items = append(s.res.items, it)
	return it
}

func importDoes(it *Item) string {
	switch it.Kind {
	case KindServer:
		if it.Endpoint != "" {
			return "Adds " + it.App + " to your model servers in HandySwarm so your bots can use its models."
		}
		return "Notes the models " + it.App + " has downloaded. Start " + it.App + " and scan again to connect it."
	case KindModel:
		return "Lists these model files so you can pick one when setting up a model server. The files stay where they are."
	case KindPersona:
		return "Creates a bot in Bot Control with this personality and instructions."
	case KindPreset:
		return "Saves these settings (such as temperature) with the matching bot."
	case KindAgent:
		return "Adds this agent through Bring your own agent, with its personality and instructions."
	case KindCoding:
		return "Uses this model for coding questions in Task Routing."
	case KindPrompt:
		return "Creates a bot in Bot Control that follows these instructions."
	case KindMCP:
		return "Adds this tool to your tools list, turned off until you turn it on."
	case KindHistory:
		return "Copies these chats into a private workspace called Imported."
	case KindKey:
		return "Saves this key in HandySwarm's encrypted key store. The key itself is never shown."
	}
	return "Copies this into HandySwarm."
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 48 {
		out = out[:48]
	}
	if out == "" {
		out = "item"
	}
	return out
}
