// Live chat, set B, conversation-log, and peer-recovery wiring for skein-node.
//
// Mounts the three Gate 3 node socket API families on skein-node:
//   - /v1/setb/*         (api.RegisterSetB)
//   - /v1/conv/*         (api.RegisterConv)
//   - /v1/peer-recover/* (api.RegisterPeerRecover)
//
// Persistent state lives under <stateDir>/conv/ and <stateDir>/peer-recover/
// with 0700 directories and 0600 files. The node never signs on behalf of a
// user or another node.
package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/convread"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/session"
)

const (
	chatMaxBody       = 64 << 10
	chatMaxContentLen = 4000
	chatMaxAuthorLen  = 128
)

type chatWiring struct {
	rings     *convread.RingSet
	sealedLog *fileSealedLog
	shimMsgs  *shimMessageStore
	peerBoard *filePeerRecoverBoard
}

// registerChat mounts /v1/setb/*, /v1/conv/*, and /v1/peer-recover/* on p.api.
func registerChat(p *nodeProc, stateDir string, clock func() int64, rnd io.Reader, rings *convread.RingSet) error {
	if rings == nil {
		rings = convread.NewRingSet()
	}
	convDir := filepath.Join(stateDir, "conv")
	if err := os.MkdirAll(convDir, 0o700); err != nil {
		return err
	}
	peerDir := filepath.Join(stateDir, "peer-recover")
	if err := os.MkdirAll(peerDir, 0o700); err != nil {
		return err
	}

	sealedLog, err := openFileSealedLog(filepath.Join(convDir, "sealed.jsonl"))
	if err != nil {
		return err
	}
	shimMsgs, err := openShimMessageStore(filepath.Join(convDir, "messages.json"), clock)
	if err != nil {
		return err
	}
	peerBoard, err := openFilePeerRecoverBoard(filepath.Join(peerDir, "board.json"))
	if err != nil {
		return err
	}

	pub := p.nodeKey.Public().(ed25519.PublicKey)
	sessions := nodeSetBSessions{
		signIns:     p.signIns,
		localNodeID: keystore.NodeID(pub),
		nodeHex:     hex.EncodeToString(pub),
	}
	projReader := api.ProjectionSetB(p.proj.Reader())

	if err := api.RegisterSetB(p.api, api.SetBConfig{
		Reader:         projReader,
		Sessions:       sessions,
		Envelopes:      p.log,
		Committer:      p.commits,
		Signing:        p.requests,
		SigningHost:    p.signingHost,
		NodeKey:        p.nodeKey,
		Credential:     api.FoldCredential(p.committer.State),
		ShimWorkspaces: shimWorkspacesHandler(projReader),
	}); err != nil {
		return err
	}

	reader, err := convread.New(convread.Config{
		Rings: rings,
		Store: sealedLog,
		Cut:   convread.NewCutTable(),
		Ent:   convread.NewEntitlementTable(),
	})
	if err != nil {
		return err
	}
	if err := api.RegisterConv(p.api, api.ConvConfig{
		PoP:          p.signIns,
		Svc:          &nodeConvService{rings: rings, reader: reader},
		Principals:   p.signIns,
		ShimMessages: shimMsgs,
	}); err != nil {
		return err
	}

	if err := api.RegisterPeerRecover(p.api, api.PeerRecoverConfig{
		Sessions:   sessions,
		Envelopes:  p.log,
		Board:      peerBoard,
		Credential: api.FoldCredential(p.committer.State),
		Rand:       rnd,
	}); err != nil {
		return err
	}

	p.chat = &chatWiring{
		rings:     rings,
		sealedLog: sealedLog,
		shimMsgs:  shimMsgs,
		peerBoard: peerBoard,
	}
	return nil
}

// ---------------------------------------------------------------------------
// Session adapter for SetB and PeerRecover
// ---------------------------------------------------------------------------

type nodeSetBSessions struct {
	signIns     *session.SignIns
	localNodeID string
	nodeHex     string
}

func (s nodeSetBSessions) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	return s.signIns.VerifyPoP(sessionID, nonce, method, target, sig)
}

func (s nodeSetBSessions) Live(sessionID string) (api.SetBSessionInfo, error) {
	info, err := s.signIns.LiveSession(sessionID)
	if err != nil {
		return api.SetBSessionInfo{}, err
	}
	node := info.Node
	if node == s.localNodeID || node == s.nodeHex {
		node = s.nodeHex
	}
	return api.SetBSessionInfo{
		Principal:  info.Principal,
		CertPos:    info.CertPos,
		Node:       node,
		SessionPub: info.SessionPub,
		ClientNode: info.ClientNode,
	}, nil
}

// ---------------------------------------------------------------------------
// ConvService adapter + durable sealed-record log (no plaintext on disk)
// ---------------------------------------------------------------------------

type nodeConvService struct {
	rings  *convread.RingSet
	reader *convread.Reader
}

func (s *nodeConvService) LoadKeys(sessionID string, wraps []convread.WrappedEpochKey) error {
	ring, ok := s.rings.Get(sessionID)
	if !ok || ring == nil {
		return convread.ErrNoSession
	}
	return ring.Load(sessionID, wraps)
}

func (s *nodeConvService) Read(sessionID, conversation string, since int64) ([]convread.Plain, error) {
	return s.reader.Read(sessionID, conversation, since)
}

func (s *nodeConvService) Post(sessionID string, in convread.Inner, sig convread.Signature, sealed convread.Sealed) (int64, error) {
	return s.reader.Post(sessionID, in, sig, sealed)
}

type fileSealedLog struct {
	mu   sync.Mutex
	path string
	by   map[string][]convread.Sealed
	seq  map[string]int64
}

func openFileSealedLog(path string) (*fileSealedLog, error) {
	l := &fileSealedLog{
		path: path,
		by:   map[string][]convread.Sealed{},
		seq:  map[string]int64{},
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return l, nil
		}
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var s convread.Sealed
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			return nil, fmt.Errorf("chatwire: corrupt sealed log: %w", err)
		}
		if s.Seq > l.seq[s.Conversation] {
			l.seq[s.Conversation] = s.Seq
		}
		l.by[s.Conversation] = append(l.by[s.Conversation], s)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *fileSealedLog) Append(s convread.Sealed) (int64, error) {
	if s.Conversation == "" {
		return 0, convread.ErrBadRecord
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if s.Seq == 0 {
		l.seq[s.Conversation]++
		s.Seq = l.seq[s.Conversation]
	}
	if s.Seq > l.seq[s.Conversation] {
		l.seq[s.Conversation] = s.Seq
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return 0, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	_, werr := f.Write(append(raw, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return 0, werr
	}
	if serr != nil {
		return 0, serr
	}
	if cerr != nil {
		return 0, cerr
	}
	l.by[s.Conversation] = append(l.by[s.Conversation], s)
	return s.Seq, nil
}

func (l *fileSealedLog) Since(conversation string, after int64) ([]convread.Sealed, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	all := l.by[conversation]
	out := make([]convread.Sealed, 0, len(all))
	for _, s := range all {
		if s.Seq > after {
			out = append(out, s)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// GUI shim workspace projection handler (GET /v1/setb/workspaces)
// ---------------------------------------------------------------------------

type shimWorkspace struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Archived bool   `json:"archived"`
}

func shimWorkspacesHandler(reader api.SetBReader) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rows, _, err := reader.SetBRows("workspaces")
		if err != nil {
			chatWriteErr(w, http.StatusInternalServerError, "internal")
			return
		}
		ids := make([]string, 0, len(rows))
		for id := range rows {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out := make([]shimWorkspace, 0, len(ids))
		for _, id := range ids {
			var fields map[string]string
			if err := json.Unmarshal(rows[id], &fields); err != nil {
				continue
			}
			wid := fields["id"]
			if wid == "" {
				wid = id
			}
			kind := fields["kind"]
			if kind == "" {
				kind = "workspace"
			}
			out = append(out, shimWorkspace{
				ID:       wid,
				Name:     fields["name"],
				Kind:     kind,
				Archived: fields["status"] == "archived",
			})
		}
		chatWriteJSON(w, http.StatusOK, map[string]any{"workspaces": out})
	})
}

// ---------------------------------------------------------------------------
// GUI shim conversation message store (GET/POST /v1/conv/{id}/messages)
// ---------------------------------------------------------------------------

type shimStoredMessage struct {
	Seq            int64  `json:"seq"`
	ID             string `json:"id"`
	ConversationID string `json:"conversation_id"`
	AuthorID       string `json:"author_id"`
	Content        string `json:"content"`
	CreatedAtMs    int64  `json:"created_at_ms"`
}

type shimWireMessage struct {
	ID             string `json:"id"`
	ConversationID string `json:"conversation_id"`
	AuthorID       string `json:"author_id"`
	Content        string `json:"content"`
	CreatedAtMs    int64  `json:"created_at_ms"`
}

type shimMessagesFile struct {
	NextSeq  map[string]int64               `json:"next_seq"`
	Messages map[string][]shimStoredMessage `json:"messages"`
}

type shimMessageStore struct {
	mu    sync.Mutex
	path  string
	clock func() int64
	data  shimMessagesFile
}

func openShimMessageStore(path string, clock func() int64) (*shimMessageStore, error) {
	s := &shimMessageStore{
		path:  path,
		clock: clock,
		data: shimMessagesFile{
			NextSeq:  map[string]int64{},
			Messages: map[string][]shimStoredMessage{},
		},
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, fmt.Errorf("chatwire: corrupt message store: %w", err)
	}
	if s.data.NextSeq == nil {
		s.data.NextSeq = map[string]int64{}
	}
	if s.data.Messages == nil {
		s.data.Messages = map[string][]shimStoredMessage{}
	}
	return s, nil
}

func (s *shimMessageStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conv, ok := parseShimConvPath(r.URL.Path)
	if !ok {
		chatWriteErr(w, http.StatusNotFound, "not_found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.handleList(w, r, conv)
	case http.MethodPost:
		s.handleSend(w, r, conv)
	default:
		chatWriteErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func parseShimConvPath(path string) (string, bool) {
	const prefix = "/v1/conv/"
	const suffix = "/messages"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	if raw == "" || strings.Contains(raw, "/") {
		return "", false
	}
	conv, err := url.PathUnescape(raw)
	if err != nil || conv == "" || strings.ContainsAny(conv, "/?#") {
		return "", false
	}
	return conv, true
}

func (s *shimMessageStore) handleList(w http.ResponseWriter, r *http.Request, conv string) {
	var after int64
	if raw := r.URL.Query().Get("after"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			chatWriteErr(w, http.StatusBadRequest, "bad_request")
			return
		}
		after = n
	}
	s.mu.Lock()
	all := s.data.Messages[conv]
	latest := s.data.NextSeq[conv]
	out := make([]shimWireMessage, 0, len(all))
	for _, m := range all {
		if m.Seq > after {
			out = append(out, shimWireMessage{
				ID:             m.ID,
				ConversationID: m.ConversationID,
				AuthorID:       m.AuthorID,
				Content:        m.Content,
				CreatedAtMs:    m.CreatedAtMs,
			})
		}
	}
	s.mu.Unlock()
	pos := after
	if latest > pos {
		pos = latest
	}
	chatWriteJSON(w, http.StatusOK, map[string]any{
		"after":    pos,
		"messages": out,
	})
}

func (s *shimMessageStore) handleSend(w http.ResponseWriter, r *http.Request, conv string) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, chatMaxBody+1))
	if err != nil || len(raw) > chatMaxBody {
		chatWriteErr(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		chatWriteErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		chatWriteErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	content := strings.TrimSpace(body.Content)
	if content == "" {
		chatWriteErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	if utf8.RuneCountInString(content) > chatMaxContentLen {
		content = string([]rune(content)[:chatMaxContentLen])
	}
	author := strings.TrimSpace(r.Header.Get("X-Skein-Shim-Author"))
	if len(author) > chatMaxAuthorLen {
		author = author[:chatMaxAuthorLen]
	}

	s.mu.Lock()
	seq := s.data.NextSeq[conv] + 1
	msg := shimStoredMessage{
		Seq:            seq,
		ID:             fmt.Sprintf("m-%d", seq),
		ConversationID: conv,
		AuthorID:       author,
		Content:        content,
		CreatedAtMs:    s.clock(),
	}
	s.data.NextSeq[conv] = seq
	s.data.Messages[conv] = append(s.data.Messages[conv], msg)
	err = writeAtomicJSON(s.path, s.data)
	if err != nil {
		s.data.NextSeq[conv] = seq - 1
		s.data.Messages[conv] = s.data.Messages[conv][:len(s.data.Messages[conv])-1]
		s.mu.Unlock()
		chatWriteErr(w, http.StatusInternalServerError, "internal")
		return
	}
	s.mu.Unlock()

	chatWriteJSON(w, http.StatusOK, map[string]any{
		"message": shimWireMessage{
			ID:             msg.ID,
			ConversationID: msg.ConversationID,
			AuthorID:       msg.AuthorID,
			Content:        msg.Content,
			CreatedAtMs:    msg.CreatedAtMs,
		},
	})
}

// ---------------------------------------------------------------------------
// Durable peer recovery board (stores only code hashes, never raw codes)
// ---------------------------------------------------------------------------

type filePeerRecoverBoard struct {
	mu      sync.Mutex
	path    string
	records map[string]api.PeerRecoverRecord
}

func openFilePeerRecoverBoard(path string) (*filePeerRecoverBoard, error) {
	b := &filePeerRecoverBoard{
		path:    path,
		records: map[string]api.PeerRecoverRecord{},
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return b, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return b, nil
	}
	if err := json.Unmarshal(raw, &b.records); err != nil {
		return nil, fmt.Errorf("chatwire: corrupt peer-recover board: %w", err)
	}
	if b.records == nil {
		b.records = map[string]api.PeerRecoverRecord{}
	}
	return b, nil
}

func (b *filePeerRecoverBoard) Open(rec api.PeerRecoverRecord) error {
	if rec.RecoveryID == "" {
		return errors.New("peerrecover: empty recovery id")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.records[rec.RecoveryID]; exists {
		return errors.New("peerrecover: duplicate recovery id")
	}
	b.records[rec.RecoveryID] = rec
	if err := writeAtomicJSON(b.path, b.records); err != nil {
		delete(b.records, rec.RecoveryID)
		return err
	}
	return nil
}

func (b *filePeerRecoverBoard) Status(recoveryID string) (api.PeerRecoverRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.records[recoveryID]
	if !ok {
		return api.PeerRecoverRecord{}, errors.New("peerrecover: unknown recovery")
	}
	return rec, nil
}

// ---------------------------------------------------------------------------
// JSON + atomic file helpers
// ---------------------------------------------------------------------------

func writeAtomicJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(raw)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	if serr != nil {
		_ = os.Remove(tmp)
		return serr
	}
	if cerr != nil {
		_ = os.Remove(tmp)
		return cerr
	}
	return os.Rename(tmp, path)
}

func chatWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func chatWriteErr(w http.ResponseWriter, status int, code string) {
	chatWriteJSON(w, status, map[string]string{"error": code})
}
