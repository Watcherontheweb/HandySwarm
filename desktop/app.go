//go:build !linux || purego

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"skeinworks/desktop/internal/lifecycle"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.1.0-alpha"

type options struct {
	config      string
	nodeURL     string
	tray        bool
	headless    bool
	printAuto   bool
	installAuto bool
	removeAuto  bool
	statusAuto  bool
	showVersion bool
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("skeinworks-desktop", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.config, "config", "", "settings file (default: <user config dir>/SkeinWorks/desktop.json)")
	fs.StringVar(&o.nodeURL, "node-url", "", "attach to a node web UI already running on loopback, e.g. http://127.0.0.1:8787/")
	fs.BoolVar(&o.tray, "tray", false, "start hidden in the tray (used by start-at-login)")
	fs.BoolVar(&o.headless, "headless", false, "run the node in the background with no window (this launch only)")
	fs.BoolVar(&o.printAuto, "print-autostart", false, "print the start-at-login entry for this OS and exit (changes nothing)")
	fs.BoolVar(&o.installAuto, "install-autostart", false, "install the per-user start-at-login entry and exit")
	fs.BoolVar(&o.removeAuto, "remove-autostart", false, "remove the per-user start-at-login entry and exit")
	fs.BoolVar(&o.statusAuto, "autostart-status", false, "print whether start-at-login is installed and exit")
	fs.BoolVar(&o.showVersion, "version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() != 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return o, nil
}

func autostartManager() (*lifecycle.AutostartManager, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	home, _ := os.UserHomeDir()
	return lifecycle.NewAutostartManager(lifecycle.AutostartEnv{GOOS: runtime.GOOS, Home: home, Exe: exe})
}

func ensureDarwinSystemPath() {
	if runtime.GOOS != "darwin" {
		return
	}
	path := os.Getenv("PATH")
	parts := strings.Split(path, string(os.PathListSeparator))
	have := map[string]bool{}
	for _, p := range parts {
		have[p] = true
	}
	for _, dir := range []string{"/usr/sbin", "/sbin"} {
		if !have[dir] {
			if path == "" {
				path = dir
			} else {
				path += string(os.PathListSeparator) + dir
			}
		}
	}
	_ = os.Setenv("PATH", path)
}

func run(args []string, stdout, stderr io.Writer) int {
	ensureDarwinSystemPath()
	o, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if o.showVersion {
		fmt.Fprintln(stdout, "HandySwarm desktop", version)
		return 0
	}
	if o.printAuto {
		exe, _ := os.Executable()
		home, _ := os.UserHomeDir()
		e, err := lifecycle.Autostart(runtime.GOOS, home, exe)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if e.Kind == "registry" {
			fmt.Fprintf(stdout, "%s\\%s = %s\n", e.RegistryKey, e.RegistryName, e.RegistryValue)
		} else {
			fmt.Fprintf(stdout, "%s\n%s", e.Path, e.Content)
		}
		return 0
	}
	if o.installAuto || o.removeAuto || o.statusAuto {
		mgr, err := autostartManager()
		if err != nil {
			fmt.Fprintln(stderr, "start-at-login:", err)
			return 1
		}
		switch {
		case o.installAuto:
			err = mgr.Install()
		case o.removeAuto:
			err = mgr.Remove()
		}
		if err != nil {
			fmt.Fprintln(stderr, "start-at-login:", err)
			return 1
		}
		on, err := mgr.IsInstalled()
		if err != nil {
			fmt.Fprintln(stderr, "start-at-login:", err)
			return 1
		}
		fmt.Fprintln(stdout, "start-at-login installed:", on)
		return 0
	}

	cfgPath := o.config
	if cfgPath == "" {
		if exe, eErr := os.Executable(); eErr == nil {
			localCfg := filepath.Join(filepath.Dir(exe), "desktop.json")
			if st, sErr := os.Stat(localCfg); sErr == nil && !st.IsDir() {
				cfgPath = localCfg
			}
		}
	}
	if cfgPath == "" {
		if cfgPath, err = lifecycle.DefaultConfigPath(); err != nil {
			fmt.Fprintln(stderr, "config path:", err)
			return 1
		}
	}
	cfg, err := lifecycle.LoadConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if o.nodeURL != "" {
		cfg.Node.URL = o.nodeURL
		if err := cfg.Validate(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	logFile := openLog()
	logf := func(format string, a ...any) { fmt.Fprintf(logFile, format+"\n", a...) }
	resolveBundledPaths(&cfg.Node)
	nodeDefaultsFilled := false
	if cfg.Node.URL == "" {
		if base, bErr := filepath.Abs(filepath.Dir(cfgPath)); bErr == nil {
			nodeDefaultsFilled = lifecycle.FillNodeDefaults(&cfg.Node, base)
		}
	}
	if nodeDefaultsFilled {
		if err := lifecycle.SaveNodeDefaults(cfgPath, cfg.Node); err != nil {
			logf("settings: could not save first-run node defaults (%v)", err)
		} else {
			logf("settings: filled in first-run node defaults")
		}
	}
	sup := lifecycle.NewSupervisor(lifecycle.NodeOptions{Node: cfg.Node, Log: logFile})
	nodeURL, nodeErr := sup.Start(context.Background())
	if nodeErr != nil {
		fmt.Fprintln(stderr, "HandySwarm node:", nodeErr)
		logf("node start: %v", nodeErr)
	}
	var target *url.URL
	if nodeURL != "" && nodeErr == nil {
		target, _ = url.Parse(nodeURL)
	}
	nodePort := func() int {
		if target == nil {
			return 0
		}
		p, _ := strconv.Atoi(target.Port())
		return p
	}
	var node *lifecycle.NodeClient
	if target != nil {
		node, _ = lifecycle.NewNodeClient(target.String())
	}

	// Settings: the node's authority-log device settings and stored desktop
	// preferences win over the local config file; offline, the local file is
	// used.
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	eff, syncErr := lifecycle.SyncSettings(ctx, cfg, node)
	cancel()
	if syncErr != nil {
		logf("settings: using local config (%v)", syncErr)
	} else {
		logf("settings: source %s", eff.Source)
	}
	if node != nil && syncErr == nil {
		if mgr, err := autostartManager(); err == nil {
			if err := mgr.SetInstalled(eff.StartOnLogin && eff.Policy.Background); err != nil {
				logf("start-at-login sync: %v", err)
			}
		}
	}

	ctrl := lifecycle.NewController(eff.Policy)
	// -headless starts this launch in the background: the node runs and the
	// app stays in the background with no window. It needs a tray, because the
	// tray is the only way back to the window; when the background policy shows
	// no tray, the shell says so and opens the window instead of leaving the
	// user with no way in.
	hidden := o.tray || o.headless || cfg.StartHidden
	if hidden && !ctrl.TrayVisible() {
		if o.headless {
			fmt.Fprintln(stderr, "headless: the background policy shows no tray icon, so the window is opened instead")
			logf("headless: no tray, window shown")
		}
		hidden = false // without a tray there would be no way to open the window
	}
	if o.headless {
		logf("headless: starting with no window")
	}

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			_ = sup.Stop()
			if err := sup.VerifyStopped(); err != nil {
				logf("anti-orphan check: %v", err)
			}
		})
	}

	var win *application.WebviewWindow
	// The signing origin comes from the node's own configuration, reported by
	// GET /desktop/prefs, and is refreshed by the periodic settings sync.
	var originMu sync.Mutex
	var signingOrigin lifecycle.SigningOrigin
	refreshOrigin := func() {
		if node == nil {
			return
		}
		c, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ns, err := node.GetSettings(c)
		cancel()
		if err != nil {
			return
		}
		originMu.Lock()
		signingOrigin = lifecycle.SigningOrigin{Scheme: ns.SigningScheme, Host: ns.SigningHost}
		originMu.Unlock()
	}
	refreshOrigin()
	opener := &lifecycle.ExternalOpener{GOOS: runtime.GOOS, Port: nodePort, Origin: func() lifecycle.SigningOrigin {
		originMu.Lock()
		defer originMu.Unlock()
		return signingOrigin
	}}
	baseUI := lifecycle.SigningHandoff(lifecycle.NewUIHandler(target, fallback()), opener, nodePort)
	startupSettings := lifecycle.NewStartHiddenSettings(cfgPath, ctrl, node)
	ui := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.URL.Path == "/api/node/v1/desktop/headless" || r.URL.Path == "/api/node/v1/node/headless") && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
			bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			var payload struct {
				RunHeadless bool `json:"run_headless"`
			}
			if err := json.Unmarshal(bodyBytes, &payload); err == nil && win != nil {
				if payload.RunHeadless {
					go func() { time.Sleep(80 * time.Millisecond); win.Hide() }()
				} else {
					go func() { win.Show(); win.Focus() }()
				}
			}
		}
		baseUI.ServeHTTP(w, r)
	})
	app := application.New(application.Options{
		Name:        "HandySwarm",
		Description: "HandySwarm desktop app",
		Icon:        appIcon,
		Assets:      application.AssetOptions{Handler: startupSettings.Wrap(ui), DisableLogging: true},
		Windows:     windowsWebviewOptions(),
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		Linux: application.LinuxOptions{
			ProgramName: "HandySwarm",
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "org.skeinworks.desktop",
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				if win != nil {
					win.Show()
					win.Focus()
				}
			},
		},
		OnShutdown: stop,
	})

	win = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:      "main",
		Title:     "HandySwarm",
		Width:     1280,
		Height:    840,
		MinWidth:  960,
		MinHeight: 640,
		Hidden:    hidden,
		URL:       "/",
		// True black, matching the dark theme canvas, so there is no lighter or blue flash while the UI loads.
		BackgroundColour: application.NewRGB(0, 0, 0),
	})

	guard := &lifecycle.QuitGuard{Ctrl: ctrl, Child: sup}
	if node != nil {
		guard.Node = node
		guard.Approvals = node
	}
	pollApproval := make(chan struct{}, 1)
	guard.OnDeferred = func() {
		select {
		case pollApproval <- struct{}{}:
		default:
		}
	}
	var quitMu sync.Mutex
	quitting := false
	// requestQuit runs the guardian/shutdown check. It returns true when the
	// app is exiting.
	requestQuit := func(force bool) bool {
		quitMu.Lock()
		defer quitMu.Unlock()
		if quitting {
			return true
		}
		res := guard.Quit(context.Background(), force)
		logf("quit request (force=%v): %s %s", force, res.Outcome, res.Reason)
		switch res.Outcome {
		case lifecycle.QuitDone, lifecycle.QuitFailed:
			quitting = true
			stop()
			app.Quit()
			return true
		case lifecycle.QuitHide:
			win.Hide()
		case lifecycle.QuitDeferred:
			// Keep running; the tray status shows why.
		}
		return false
	}

	// Window close button, Alt+F4 and the system Close command.
	win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		quitMu.Lock()
		q := quitting
		quitMu.Unlock()
		if q {
			return
		}
		if ctrl.OnClose() == lifecycle.ActionHide {
			e.Cancel()
			win.Hide()
			return
		}
		e.Cancel()
		go requestQuit(false)
	})

	// While a quit waits for a guardian, poll the node every 5 seconds; once
	// the guardian approves, the quit goes through.
	go func() {
		for range pollApproval {
			for guard.WaitingForApproval() {
				time.Sleep(5 * time.Second)
				if !guard.WaitingForApproval() {
					break
				}
				if requestQuit(false) {
					return
				}
			}
		}
	}()

	// Periodic settings sync so a guardian's change reaches the shell.
	syncDone := make(chan struct{})
	if node != nil {
		go func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-syncDone:
					return
				case <-t.C:
					c, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					err := startupSettings.Sync(c, cfg, node)
					cancel()
					if err == nil {
						refreshOrigin()
					}
				}
			}
		}()
	}

	{
		tray := app.SystemTray.New()
		tray.SetIcon(appIcon)
		tray.SetTooltip("HandySwarm")
		menu := application.NewMenu()
		open := func() {
			win.Show()
			win.Focus()
		}
		var status *application.MenuItem
		for _, it := range ctrl.TrayMenu(target != nil) {
			switch it.ID {
			case "open":
				menu.Add(it.Label).OnClick(func(*application.Context) { open() })
				menu.Add("Hide to tray now").OnClick(func(*application.Context) { win.Hide() })
			case "status":
				status = menu.Add(it.Label).SetEnabled(false)
			case "quit":
				menu.Add(it.Label).OnClick(func(*application.Context) {
					go func() {
						requestQuit(false)
						if status != nil {
							if ctrl.QuitPending() {
								status.SetLabel(ctrl.StatusLine(target != nil))
							}
						}
					}()
				})
			}
		}
		tray.SetMenu(menu)
		tray.OnClick(open)
		tray.OnDoubleClick(open)
	}

	err = app.Run()
	close(syncDone)
	if err != nil {
		fmt.Fprintln(stderr, err)
		stop()
		return 1
	}
	stop()
	return 0
}

// openLog appends the node's output to <user cache dir>/SkeinWorks/desktop-node.log,
// or discards it when that is not possible.
func openLog() io.Writer {
	dir, err := os.UserCacheDir()
	if err != nil {
		return io.Discard
	}
	dir = filepath.Join(dir, "SkeinWorks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return io.Discard
	}
	f, err := os.OpenFile(filepath.Join(dir, "desktop-node.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return io.Discard
	}
	return f
}

// windowsWebviewOptions configures WebView2 on Windows. HandySwarm runs local
// AI models that routinely fill most of the GPU's VRAM; when VRAM is tight,
// WebView2's hardware-accelerated GPU process hits OOM (0xe0000008) and crashes
// repeatedly, leaving the window solid black. Disabling GPU acceleration keeps
// the UI in software compositing so it uses no VRAM and never fights local models.
func windowsWebviewOptions() application.WindowsOptions {
	return application.WindowsOptions{
		AdditionalBrowserArgs: []string{"--disable-gpu"},
	}
}
