package lifecycle

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// signingScript catches signing popups inside the app window. The web UI
// opens a blank popup on click and later points it at the signing page; the
// script returns a stand-in popup whose location hands the URL to the
// desktop bridge, which validates it and opens it in the system browser.
// SigningScriptPath serves the hand-off script as a same-origin file, so the
// node's Content-Security-Policy (script-src 'self') allows it.
const SigningScriptPath = "/__skein_desktop/signing.js"

const signingScript = `(function(){
  if (window.__skeinDesktopSigning) return; window.__skeinDesktopSigning = true;
  var post = function(path, body){
    fetch(path, {method:"POST", headers:{"Content-Type":"application/json","X-Skein-Desktop":"1"}, body: JSON.stringify(body)}).catch(function(){});
  };
  var handoff = function(u){
    try { u = new URL(String(u), window.location.href).href; } catch (e) { return; }
    post("/__skein_desktop/open-signing", {url:u});
  };
  window.open = function(u, name, features){
    if (!u || u === "about:blank") {
      var loc = { replace: handoff, assign: handoff, set href(v){ handoff(v); }, get href(){ return "about:blank"; } };
      return { closed:false, close:function(){ this.closed = true; post("/__skein_desktop/signing-done", {}); }, focus:function(){}, postMessage:function(){}, location: loc, document: null };
    }
    handoff(u);
    return null;
  };
})();
`

const signingScriptTag = `<script src="` + SigningScriptPath + `"></script>`

// SigningHandoff wraps the UI handler so signing ceremonies leave the app
// window for the system browser:
//
//   - a top-level document navigation to a signing path is not loaded in the
//     webview; a validated loopback signing URL on the active node port is
//     opened in the system browser and a short notice page is shown instead;
//   - POST /__skein_desktop/open-signing {"url": "..."} is the bridge used by
//     the script injected into HTML pages, which catches window.open popups
//     and sends the signing URL here instead.
//
// nodePort returns the active node GUI port, or 0 when no node is reachable.
func SigningHandoff(next http.Handler, opener *ExternalOpener, nodePort func() int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == SigningScriptPath && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, signingScript)
			return
		}
		if r.URL.Path == SigningDonePath {
			if r.Method != http.MethodPost || r.Header.Get(desktopHeader) != "1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			opener.ClearPendingSigning()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]any{"cleared": true})
			return
		}
		if r.URL.Path == "/__skein_desktop/open-project" {
			if r.Method != http.MethodPost || r.Header.Get(desktopHeader) != "1" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			name, args, err := BrowserCommand(opener.GOOS, "https://github.com/Watcherontheweb/HandySwarm")
			if err == nil {
				run := opener.Run
				if run == nil {
					run = ExecRunner
				}
				err = run(name, args...)
			}
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == SigningBridgePath {
			if r.Method != http.MethodPost || r.Header.Get(desktopHeader) != "1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			var in struct {
				URL string `json:"url"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&in); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			if err := opener.OpenExternalSigningURL(in.URL); err != nil {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{"opened": false, "reason": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"opened": true})
			return
		}
		if r.Method == http.MethodGet && IsSigningPath(r.URL.Path) && isDocumentNavigation(r) {
			port := 0
			if nodePort != nil {
				port = nodePort()
			}
			raw := "http://127.0.0.1:" + strconv.Itoa(port) + r.URL.EscapedPath()
			if r.URL.RawQuery != "" {
				raw += "?" + r.URL.RawQuery
			}
			opened := port > 0 && opener.OpenExternalSigningURL(raw) == nil
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			msg := "The signing page was opened in your system browser. Finish there, then return to this window."
			if !opened {
				msg = "This signing page cannot be opened from the desktop app window."
			}
			_, _ = io.WriteString(w, "<!doctype html><meta charset=utf-8><title>HandySwarm</title><p>"+msg+"</p>")
			return
		}
		if r.Method == http.MethodGet && isDocumentNavigation(r) && r.Header.Get("Upgrade") == "" {
			rec := &htmlCapture{ResponseWriter: w, code: http.StatusOK}
			next.ServeHTTP(rec, r)
			rec.finish()
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isDocumentNavigation(r *http.Request) bool {
	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" {
		return d == "document" || d == "iframe"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// htmlCapture buffers HTML document responses so the script can be injected.
type htmlCapture struct {
	http.ResponseWriter
	code        int
	buf         bytes.Buffer
	capture     bool
	wroteHeader bool
}

func (h *htmlCapture) WriteHeader(code int) {
	if h.wroteHeader {
		return
	}
	h.wroteHeader = true
	h.code = code
	if strings.HasPrefix(h.Header().Get("Content-Type"), "text/html") && h.Header().Get("Content-Encoding") == "" {
		h.capture = true
		return
	}
	h.ResponseWriter.WriteHeader(code)
}

func (h *htmlCapture) Write(b []byte) (int, error) {
	if !h.wroteHeader {
		h.WriteHeader(http.StatusOK)
	}
	if h.capture {
		return h.buf.Write(b)
	}
	return h.ResponseWriter.Write(b)
}

func (h *htmlCapture) Flush() {
	if f, ok := h.ResponseWriter.(http.Flusher); ok && !h.capture {
		f.Flush()
	}
}

func (h *htmlCapture) finish() {
	if !h.capture {
		return
	}
	body := h.buf.Bytes()
	if h.code == http.StatusOK {
		if i := bytes.Index(bytes.ToLower(body), []byte("</head>")); i >= 0 {
			body = append(append(append([]byte{}, body[:i]...), signingScriptTag...), body[i:]...)
		} else {
			body = append(append([]byte{}, body...), signingScriptTag...)
		}
	}
	h.Header().Del("Content-Length")
	h.Header().Set("Content-Length", strconv.Itoa(len(body)))
	h.ResponseWriter.WriteHeader(h.code)
	_, _ = h.ResponseWriter.Write(body)
}
