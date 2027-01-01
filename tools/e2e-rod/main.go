// Command e2e-rod is the browser smoke, sign-in, and TLS check runner.
// It replaces the previous Node browser scripts.
//
//	e2e-rod -mode smoke -url http://127.0.0.1:PORT/
//	e2e-rod -mode auth  -url http://127.0.0.1:PORT/
//	e2e-rod -mode tls   -url https://127.0.0.1:PORT/
//	e2e-rod -mode shots -url http://127.0.0.1:PORT/ -out shot.png
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

func main() {
	mode := flag.String("mode", "smoke", "smoke, auth, tls, or shots")
	target := flag.String("url", "", "page URL to open")
	out := flag.String("out", "", "optional screenshot path")
	bin := flag.String("browser", "", "browser binary; defaults to a local Chromium or Brave")
	flag.Parse()
	if *target == "" {
		fmt.Fprintln(os.Stderr, "e2e-rod: -url is required")
		os.Exit(2)
	}
	if err := run(*mode, *target, *out, *bin); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL", err)
		os.Exit(1)
	}
}

func run(mode, target, out, bin string) error {
	if bin == "" {
		bin = findBrowser()
	}
	if bin == "" {
		return fmt.Errorf("no browser binary found")
	}
	l := launcher.New().Bin(bin).Headless(true).Set("no-sandbox")
	if mode == "tls" || strings.HasPrefix(target, "https://") {
		l = l.Set("ignore-certificate-errors")
	}
	control, err := l.Launch()
	if err != nil {
		return err
	}
	browser := rod.New().ControlURL(control)
	if err := browser.Connect(); err != nil {
		return err
	}
	defer browser.Close()

	page, err := browser.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return err
	}
	page = page.Timeout(20 * time.Second)
	if err := page.Navigate(target); err != nil {
		return err
	}
	if err := page.WaitLoad(); err != nil {
		return err
	}
	info, err := page.Info()
	if err != nil {
		return err
	}
	_ = page.WaitStable(300 * time.Millisecond)
	html, err := page.HTML()
	if err != nil {
		return err
	}
	fmt.Println("opened", info.URL, "title", info.Title)

	switch mode {
	case "smoke", "shots":
		if strings.TrimSpace(html) == "" {
			return fmt.Errorf("page body is empty")
		}
		fmt.Println("ok: page rendered")
	case "auth":
		hasLogin := strings.Contains(html, "data-login") || strings.Contains(html, "password") || strings.Contains(strings.ToLower(html), "sign in")
		if !hasLogin {
			return fmt.Errorf("sign-in page markers were not found")
		}
		fmt.Println("ok: sign-in page rendered")
	case "tls":
		if err := checkTLS(target); err != nil {
			return err
		}
		fmt.Println("ok: TLS page rendered")
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
	if out != "" {
		buf, err := page.Screenshot(true, nil)
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, buf, 0o644); err != nil {
			return err
		}
		fmt.Println("saved", out)
	}
	return nil
}

func checkTLS(target string) error {
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // loopback self-signed check
		},
	}
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.TLS == nil {
		return fmt.Errorf("response was not TLS")
	}
	if resp.TLS.Version != tls.VersionTLS13 {
		return fmt.Errorf("TLS version %x, want TLS 1.3", resp.TLS.Version)
	}
	fmt.Println("ok: TLS 1.3")
	return nil
}

func findBrowser() string {
	candidates := []string{
		"/usr/bin/brave-browser",
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/usr/bin/google-chrome",
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}
