package lifecycle

import "sync"

// Action is what the shell does in response to a close or quit request.
type Action int

const (
	// ActionHide hides the window and keeps the app running in the tray.
	ActionHide Action = iota
	// ActionQuit exits the app and stops the node child the shell started.
	ActionQuit
	// ActionAskApproval keeps running and asks a guardian to approve quitting.
	ActionAskApproval
)

func (a Action) String() string {
	switch a {
	case ActionHide:
		return "hide"
	case ActionQuit:
		return "quit"
	case ActionAskApproval:
		return "ask-approval"
	}
	return "unknown"
}

// Policy is the resolved background_mode / quit_policy pair.
type Policy struct {
	Background bool
	Quit       string
}

// TrayItem is one tray menu entry.
type TrayItem struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Enabled bool   `json:"enabled"`
}

// Controller is the close/quit state machine for one running shell.
type Controller struct {
	mu           sync.Mutex
	p            Policy
	pending      bool // a guardian approval to quit is outstanding
	approvalQuit bool // one approved quit may proceed
}

// NewController returns a controller for policy p.
func NewController(p Policy) *Controller {
	if p.Quit == "" {
		p.Quit = QuitAllowed
	}
	return &Controller{p: p}
}

// Policy returns the current policy.
func (c *Controller) Policy() Policy {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.p
}

// SetPolicy applies a policy change, for example after a sync of the device
// settings. Turning background mode OFF clears any pending quit approval.
func (c *Controller) SetPolicy(p Policy) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.Quit == "" {
		p.Quit = QuitAllowed
	}
	c.p = p
	if !p.Background {
		c.pending = false
		c.approvalQuit = false
	}
}

// TrayVisible reports whether the tray icon is shown (background mode ON).
func (c *Controller) TrayVisible() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.p.Background
}

// OnClose is the window close button, Alt+F4 or the system Close command.
func (c *Controller) OnClose() Action {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.p.Background {
		return ActionHide
	}
	return ActionQuit
}

// OnQuit is a Quit request from the tray menu, the window or the OS
// (Cmd+Q, taskbar "Close window"). OS shutdown and sign-out bypass it.
func (c *Controller) OnQuit() Action {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.p.Background {
		return ActionQuit
	}
	switch c.p.Quit {
	case QuitHidden:
		return ActionHide
	case QuitApproval:
		if c.approvalQuit {
			c.approvalQuit = false
			return ActionQuit
		}
		c.pending = true
		return ActionAskApproval
	default:
		return ActionQuit
	}
}

// ApproveQuit records one guardian approval. It reports whether a quit
// request was waiting; the next OnQuit then exits.
func (c *Controller) ApproveQuit() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pending {
		return false
	}
	c.pending = false
	c.approvalQuit = true
	return true
}

// DenyQuit clears a waiting quit request.
func (c *Controller) DenyQuit() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = false
	c.approvalQuit = false
}

// QuitPending reports whether a quit request waits for approval.
func (c *Controller) QuitPending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pending
}

// StatusLine is the greyed-out tray status text.
func (c *Controller) StatusLine(nodeReady bool) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.pending:
		return "Waiting for approval to quit"
	case !nodeReady:
		return "Running in background (node not reachable)"
	default:
		return "Running in background"
	}
}

// TrayMenu lists the tray menu entries in order: Open, Status, and Quit
// only when the policy allows Quit to be offered.
func (c *Controller) TrayMenu(nodeReady bool) []TrayItem {
	items := []TrayItem{
		{ID: "open", Label: "Open", Enabled: true},
		{ID: "status", Label: c.StatusLine(nodeReady), Enabled: false},
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.p.Background || c.p.Quit != QuitHidden {
		items = append(items, TrayItem{ID: "quit", Label: "Quit", Enabled: true})
	}
	return items
}
