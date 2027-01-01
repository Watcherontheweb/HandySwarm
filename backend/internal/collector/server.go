package collector

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxBatchBytes bounds the JSON body size accepted by POST /v1/collect/batch.
const MaxBatchBytes = 256 << 10 // 256 KiB

// Server exposes the strict zero-IP-logging HTTP API for batch intake and
// Ed25519-verified feed distribution. It holds no signing key and never reads,
// stores, or logs client IP addresses or identifying headers.
type Server struct {
	store  *Store
	pubKey ed25519.PublicKey
	logger *log.Logger

	mu              sync.RWMutex
	signedFeed      *VerifiedFeed
	signedStandards *VerifiedStandards
}

// NewServer creates a collector HTTP server backed by store. pubKey is used to
// verify offline-signed feeds before activation. logger, if non-nil, receives
// strictly de-identified aggregate event lines only (never IPs or headers).
func NewServer(store *Store, pubKey ed25519.PublicKey, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	var pk ed25519.PublicKey
	if len(pubKey) == ed25519.PublicKeySize {
		pk = append(ed25519.PublicKey(nil), pubKey...)
	}
	return &Server{
		store:  store,
		pubKey: pk,
		logger: logger,
	}
}

// LoadSignedFeed verifies payload + sig against the server's Ed25519 public
// key and activates the daily recommendations feed on success.
func (s *Server) LoadSignedFeed(payload, sig []byte) error {
	vf, err := LoadSignedFeed(s.pubKey, payload, sig)
	if err != nil {
		s.logger.Printf("event=feed_load_rejected")
		return err
	}
	s.mu.Lock()
	s.signedFeed = vf
	s.mu.Unlock()
	s.logger.Printf("event=feed_loaded sha256=%s", vf.SHA256)
	return nil
}

// LoadSignedStandards verifies payload + sig against the server's Ed25519
// public key and activates the versioned benchmark standards manifest.
func (s *Server) LoadSignedStandards(payload, sig []byte) error {
	vs, err := LoadSignedStandards(s.pubKey, payload, sig)
	if err != nil {
		s.logger.Printf("event=standards_load_rejected")
		return err
	}
	s.mu.Lock()
	s.signedStandards = vs
	s.mu.Unlock()
	s.logger.Printf("event=standards_loaded suite=%s sha256=%s", vs.Manifest.SuiteVersion, vs.SHA256)
	return nil
}

// Handler returns the HTTP handler for the collector API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/collect/batch", s.handleCollectBatch)
	mux.HandleFunc("/v1/feed/recommendations", s.handleFeedRecommendations)
	mux.HandleFunc("/v1/feed/standards", s.handleFeedStandards)
	mux.HandleFunc("/v1/health", s.handleHealth)
	mux.HandleFunc("/v1/stats/model", s.handleStatsModel)
	mux.HandleFunc("/v1/stats/card", s.handleStatsCard)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Strict zero-IP-logging policy: never read or log RemoteAddr or any
		// client-identifying headers (X-Forwarded-For, X-Real-IP, Forwarded,
		// User-Agent, Cookie, etc.).
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

// NewHTTPServer builds a hardened net/http.Server with ErrorLog discarded so
// net/http never logs client remote addresses on transport errors.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

func (s *Server) handleCollectBatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBatchBytes+1))
	if err != nil {
		s.logger.Printf("event=batch_rejected reason=read_error")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unable to read request body"})
		return
	}
	if len(body) > MaxBatchBytes {
		s.logger.Printf("event=batch_rejected reason=too_large")
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "batch exceeds maximum allowed size"})
		return
	}
	receipt, err := s.store.IngestRaw(body)
	if err != nil {
		if errors.Is(err, ErrDuplicateBatch) {
			s.logger.Printf("event=batch_rejected reason=duplicate")
			writeJSON(w, http.StatusConflict, map[string]string{"error": "duplicate batch"})
			return
		}
		s.logger.Printf("event=batch_rejected reason=validation")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "batch rejected by validation policy"})
		return
	}
	s.logger.Printf("event=batch_accepted rows=%d buckets=%d", receipt.RowsAccepted, receipt.BucketsUpdated)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":          "accepted",
		"rows_accepted":   receipt.RowsAccepted,
		"buckets_updated": receipt.BucketsUpdated,
	})
}

func (s *Server) handleFeedRecommendations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	s.mu.RLock()
	vf := s.signedFeed
	s.mu.RUnlock()
	if vf == nil {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no signed recommendations feed loaded"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Skein-Signature", hex.EncodeToString(vf.Signature))
	w.Header().Set("X-Skein-SHA256", vf.SHA256)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(vf.Raw)
	}
}

func (s *Server) handleFeedStandards(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	s.mu.RLock()
	vs := s.signedStandards
	s.mu.RUnlock()
	if vs == nil {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no signed standards manifest loaded"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Skein-Signature", hex.EncodeToString(vs.Signature))
	w.Header().Set("X-Skein-SHA256", vs.SHA256)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(vs.Raw)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	s.mu.RLock()
	feedLoaded := s.signedFeed != nil
	stdLoaded := s.signedStandards != nil
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"feed_loaded":      feedLoaded,
		"standards_loaded": stdLoaded,
		"buckets":          s.store.BucketCount(),
	})
}

// handleStatsModel serves the Sybil-gated model summary. It never includes
// low-n buckets and never reads or logs client identity.
func (s *Server) handleStatsModel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	model := strings.TrimSpace(r.URL.Query().Get("model"))
	if model == "" || checkLabel("model", model) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "model query parameter required"})
		return
	}
	writeJSON(w, http.StatusOK, s.store.QueryModel(model, QueryOptions{}))
}

// handleStatsCard serves the Sybil-gated card summary.
func (s *Server) handleStatsCard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	card := strings.TrimSpace(r.URL.Query().Get("card"))
	if card == "" || checkLabel("card", card) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "card query parameter required"})
		return
	}
	opts := QueryOptions{}
	if c := strings.TrimSpace(r.URL.Query().Get("count")); c != "" {
		n, err := strconv.Atoi(c)
		if err != nil || n < 1 || n > MaxCardCount {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "count must be a small positive integer"})
			return
		}
		opts.CardCount = n
	}
	writeJSON(w, http.StatusOK, s.store.QueryCard(card, opts))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
