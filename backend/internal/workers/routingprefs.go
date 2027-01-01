package workers

import (
	"strings"
	"sync"
)

// RoutingPrefs are the household choices from Task Routing.
// Mode is the default for every task without its own choice.
type RoutingPrefs struct {
	Default        string
	Mode           string
	QuickChatModel string
	CodingModel    string
	WritingModel   string
	Version        int
	Tasks          map[string]string
}

var (
	routeMu    sync.RWMutex
	routePrefs RoutingPrefs
)

func copyRouting(p RoutingPrefs) RoutingPrefs {
	if p.Tasks != nil {
		m := make(map[string]string, len(p.Tasks))
		for k, v := range p.Tasks {
			m[k] = v
		}
		p.Tasks = m
	}
	return p
}

func SetRoutingPrefs(p RoutingPrefs) {
	p = MigrateRoutingPrefs(p)
	routeMu.Lock()
	routePrefs = copyRouting(p)
	routeMu.Unlock()
}

// MigrateRoutingPrefs keeps the old global mode as the default and moves
// the old per-task model choices into the unified list.
func MigrateRoutingPrefs(p RoutingPrefs) RoutingPrefs {
	p = copyRouting(p)
	switch p.Mode {
	case "fast", "quality", "quiet":
	default:
		p.Mode = "auto"
	}
	if p.Version < 2 {
		if p.Tasks == nil {
			p.Tasks = map[string]string{}
		}
		for k, v := range map[string]string{"chat": p.QuickChatModel, "code": p.CodingModel, "writing": p.WritingModel} {
			if strings.TrimSpace(v) != "" && p.Tasks[k] == "" {
				p.Tasks[k] = "model:" + strings.TrimSpace(v)
			}
		}
		p.Version = 2
		p.QuickChatModel = ""
		p.CodingModel = ""
		p.WritingModel = ""
	}
	return p
}

func RoutingPrefsNow() RoutingPrefs {
	routeMu.RLock()
	defer routeMu.RUnlock()
	return copyRouting(routePrefs)
}

func taskKind(prompt string) string {
	p := strings.ToLower(prompt)
	for _, w := range []string{"code", "coding", "function", "bug", "compile", "python", "javascript", "golang", "program"} {
		if strings.Contains(p, w) {
			return "coding"
		}
	}
	for _, w := range []string{"write", "essay", "story", "draft", "poem", "email"} {
		if strings.Contains(p, w) {
			return "writing"
		}
	}
	return "chat"
}

func preferredModel(prompt string, available []string) string {
	// Unified routing is applied by the server before dispatch.
	return ""
}
