package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

// ---------------------------------------------------------------- edit and delete

func (s *Server) authorOf(m loadedMessage) string { return m.row.AuthorID }

func (s *Server) editMessage(r *http.Request, me string) (any, error) {
	var body struct {
		Content string `json:"content"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	content := strings.TrimSpace(body.Content)
	if content == "" {
		return nil, fail(http.StatusBadRequest, "A message cannot be empty. Delete it instead.")
	}
	if utf8.RuneCountInString(content) > 4000 {
		return nil, fail(http.StatusBadRequest, "Messages can be at most 4000 characters")
	}
	ch, m, err := s.messageFor(r, me)
	if err != nil {
		return nil, err
	}
	if m.row.Archived {
		return nil, fail(http.StatusBadRequest, "Older archived messages cannot be edited")
	}
	if s.authorOf(m) != me {
		return nil, fail(http.StatusForbidden, "You can only edit your own messages")
	}
	if m.kind == "approval" {
		return nil, fail(http.StatusBadRequest, "Approval cards cannot be edited")
	}
	// Editing publishes new text to the room, so it needs the same Send Messages permission as posting.
	canSend := true
	_ = s.view(func(db *store.DB) error {
		if c := db.Channel(ch.ID); c != nil {
			canSend = hasChannelPerm(db, c, me, perms.SendMessages)
		}
		return nil
	})
	if !canSend {
		return nil, fail(http.StatusForbidden, "You cannot send messages here")
	}
	err = s.update(me, func(t *tx) error {
		t.db.EditMessage(ch.ID, m.row.ID, m.row.Content, content, me)
		t.db.IndexMessage(ch.ID, m.row.ID, content)
		return nil
	})
	if err != nil {
		return nil, err
	}
	row := s.currentRow(r.Context(), ch, m.row.ID, me)
	s.emitChannel(ch, "MESSAGE_UPDATE", row)
	return row, nil
}

func (s *Server) deleteMessage(r *http.Request, me string) (any, error) {
	ch, m, err := s.messageFor(r, me)
	if err != nil {
		return nil, err
	}
	own := s.authorOf(m) == me
	if !own {
		allowed := false
		_ = s.view(func(db *store.DB) error {
			allowed = hasChannelPerm(db, &ch, me, perms.ManageMessages)
			return nil
		})
		if !allowed {
			return nil, fail(http.StatusForbidden, "You can delete your own messages. Deleting someone else's needs Manage Messages.")
		}
	}
	err = s.update(me, func(t *tx) error {
		t.db.DeleteMessageOverlay(ch.ID, m.row.ID, me)
		if !own && ch.GuildID != nil {
			t.audit(*ch.GuildID, "message.delete", m.row.ID, "Deleted a message by "+s.authorOf(m), "allowed")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.emitChannel(ch, "MESSAGE_DELETE", map[string]string{"id": m.row.ID, "channel_id": ch.ID})
	return map[string]bool{"ok": true}, nil
}

func isMinorUser(db *store.DB, uid string) bool {
	u := db.User(uid)
	return u != nil && (u.IsMinor || accountProfile(db, u) == "kid")
}

func (s *Server) messageHistory(r *http.Request, me string) (any, error) {
	_, m, err := s.messageFor(r, me)
	if err != nil {
		return nil, err
	}
	var out []map[string]string
	_ = s.view(func(db *store.DB) error { out = db.MessageRevisions(m.row.ID); return nil })
	return out, nil
}

func (s *Server) pinMessage(pin bool) handler {
	return func(r *http.Request, me string) (any, error) {
		ch, m, err := s.messageFor(r, me)
		if err != nil {
			return nil, err
		}
		allowed := false
		_ = s.view(func(db *store.DB) error {
			allowed = hasChannelPerm(db, &ch, me, perms.ManageMessages)
			return nil
		})
		if !allowed {
			return nil, fail(http.StatusForbidden, "You need Manage Messages to pin or unpin messages")
		}
		err = s.update(me, func(t *tx) error {
			t.db.SetPinned(ch.ID, m.row.ID, pin)
			return nil
		})
		if err != nil {
			return nil, err
		}
		row := s.currentRow(r.Context(), ch, m.row.ID, me)
		s.emitChannel(ch, "MESSAGE_UPDATE", row)
		return row, nil
	}
}

func (s *Server) listPins(r *http.Request, me string) (any, error) {
	cid := r.PathValue("cid")
	ch, err := s.visibleChannel(cid, me, true)
	if err != nil {
		return nil, err
	}
	list, err := s.loadChannelMessages(r.Context(), ch.ID, me)
	if err != nil {
		return nil, err
	}
	rows := make([]messageRow, 0, len(list))
	for _, m := range list {
		rows = append(rows, m.row)
	}
	out := []messageRow{}
	for _, m := range s.enrichMessages(ch.ID, me, rows) {
		if m.Pinned && !m.Deleted {
			out = append(out, m)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- attachments

const maxAttachmentBytes = 25 << 20

var attachmentDir string

// SetAttachmentDir tells the server where uploaded files are kept (named by id, never by the user's filename).
func SetAttachmentDir(p string) { attachmentDir = p }

var safeInline = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true}

func cleanFilename(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '"' {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		name = "file"
	}
	if len(name) > 200 {
		name = name[:200]
	}
	return name
}

func (s *Server) canAttach(ch *model.Channel, me string) error {
	var problem string
	_ = s.view(func(db *store.DB) error {
		if !hasChannelPerm(db, ch, me, perms.AttachFiles) {
			problem = "You need Attach Files to upload files here"
		} else if !hasChannelPerm(db, ch, me, perms.SendMessages) {
			problem = "You cannot send messages here"
		} else if isMinorUser(db, me) {
			if v, ok := db.UserPref(me, "kid_attachments"); !ok || v != "1" {
				problem = "An administrator has not allowed file uploads for this Kid account"
			}
		}
		return nil
	})
	if problem != "" {
		return fail(http.StatusForbidden, problem)
	}
	return nil
}

func (s *Server) uploadAttachment(r *http.Request, me string) (any, error) {
	cid := r.PathValue("cid")
	ch, err := s.roomFor(cid, me, true)
	if err != nil {
		return nil, err
	}
	if err := s.canAttach(&ch, me); err != nil {
		return nil, err
	}
	if attachmentDir == "" {
		return nil, fail(http.StatusServiceUnavailable, "File uploads are not set up on this node")
	}
	r.Body = http.MaxBytesReader(nil, r.Body, maxAttachmentBytes+64<<10)
	if err := r.ParseMultipartForm(maxAttachmentBytes + 64<<10); err != nil {
		return nil, fail(http.StatusRequestEntityTooLarge, "That file is too large. The limit is 25 MB.")
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		return nil, fail(http.StatusBadRequest, "Choose a file to upload")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxAttachmentBytes+1))
	if err != nil {
		return nil, fail(http.StatusBadRequest, "Could not read the uploaded file")
	}
	if len(data) > maxAttachmentBytes {
		return nil, fail(http.StatusRequestEntityTooLarge, "That file is too large. The limit is 25 MB.")
	}
	if len(data) == 0 {
		return nil, fail(http.StatusBadRequest, "That file is empty")
	}
	ctype := http.DetectContentType(data)
	if i := strings.Index(ctype, ";"); i > 0 {
		ctype = ctype[:i]
	}
	kid := false
	_ = s.view(func(db *store.DB) error { kid = isMinorUser(db, me); return nil })
	if kid && !safeInline[ctype] && ctype != "application/pdf" && ctype != "text/plain" {
		return nil, fail(http.StatusForbidden, "Kid accounts can attach images, PDF and plain text files only")
	}
	if err := os.MkdirAll(attachmentDir, 0o700); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not store the file")
	}
	var id string
	sum := sha256.Sum256(data)
	a := store.Attachment{ChannelID: ch.ID, UploaderID: me, Filename: cleanFilename(hdr.Filename), ContentType: ctype, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
	if cfg, _, err := imageConfig(data, ctype); err == nil {
		a.Width, a.Height = cfg[0], cfg[1]
	}
	// Take an id first, write the file, and only then record the upload, so a failed write never leaves a
	// database record that points at a file that does not exist.
	err = s.update(me, func(t *tx) error {
		id = t.db.ID("att")
		a.CreatedAt = t.db.NowISO()
		return nil
	})
	if err != nil {
		return nil, err
	}
	a.ID = id
	path := filepath.Join(attachmentDir, id)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not store the file")
	}
	if err = s.update(me, func(t *tx) error {
		t.db.AddAttachment(a)
		s.sweepAttachments(t.db)
		return nil
	}); err != nil {
		_ = os.Remove(path) // only the file this request just wrote
		return nil, err
	}
	a.URL = "/api/attachments/" + id
	return a, nil
}

// sweepAttachments drops unsent uploads older than 24 hours.
func (s *Server) sweepAttachments(db *store.DB) {
	before := db.ISO(db.Now().Add(-24 * 3600e9))
	for _, a := range db.StaleAttachments(before) {
		db.RemoveAttachmentRow(a.ID)
		_ = os.Remove(filepath.Join(attachmentDir, a.ID))
	}
}

func (s *Server) downloadAttachment(w http.ResponseWriter, r *http.Request) {
	// registered through api(), which writes JSON; this handler writes bytes itself, so it is wrapped below.
}

func (s *Server) serveAttachment(r *http.Request, me string) (store.Attachment, []byte, error) {
	var a store.Attachment
	found := false
	_ = s.view(func(db *store.DB) error {
		a, found = db.Attachment(r.PathValue("id"))
		return nil
	})
	if !found || attachmentDir == "" {
		return a, nil, fail(http.StatusNotFound, "Unknown file")
	}
	if a.MessageID == "" && a.UploaderID != me {
		return a, nil, fail(http.StatusNotFound, "Unknown file")
	}
	if _, err := s.visibleChannel(a.ChannelID, me, a.MessageID != ""); err != nil {
		return a, nil, fail(http.StatusNotFound, "Unknown file")
	}
	if a.MessageID != "" {
		deleted := false
		_ = s.view(func(db *store.DB) error {
			if o, ok := db.MessageOverlayIn(a.ChannelID, a.MessageID); ok {
				deleted = o.DeletedAt != ""
			}
			return nil
		})
		if deleted {
			return a, nil, fail(http.StatusNotFound, "Unknown file")
		}
	}
	data, err := os.ReadFile(filepath.Join(attachmentDir, a.ID))
	if err != nil {
		return a, nil, fail(http.StatusNotFound, "Unknown file")
	}
	return a, data, nil
}

// ---------------------------------------------------------------- search

type searchHit struct {
	messageRow
	ChannelName string `json:"channel_name"`
	GuildID     string `json:"guild_id,omitempty"`
}

func ftsQuery(q string) string {
	var terms []string
	for _, w := range strings.Fields(q) {
		w = strings.ReplaceAll(w, "\"", "")
		if w == "" {
			continue
		}
		terms = append(terms, "\""+w+"\"*")
	}
	return strings.Join(terms, " ")
}

// searchableChannels lists the channels me may search: rooms they can view and read history in, and their own DMs,
// narrowed by the chat-access lists for chat-only people.
func (s *Server) searchableChannels(me, channelID, guildID string) []model.Channel {
	var out []model.Channel
	_ = s.view(func(db *store.DB) error {
		gone := db.RoomTombstones()
		var cands []*model.Channel
		if channelID != "" {
			if c := db.Channel(channelID); c != nil {
				cands = append(cands, c)
			}
		} else {
			for _, g := range db.GuildsOf(me) {
				if guildID != "" && g.ID != guildID {
					continue
				}
				cands = append(cands, db.ChannelsOf(g.ID)...)
			}
			if guildID == "" {
				cands = append(cands, db.DMsOf(me)...)
			}
		}
		for _, c := range cands {
			if c.Kind == "category" || gone[c.ID] {
				continue
			}
			if canSee(db, c, me) != nil {
				continue
			}
			if !hasChannelPerm(db, c, me, perms.ReadHistory) {
				continue
			}
			out = append(out, *c)
		}
		return nil
	})
	return out
}

func (s *Server) searchMessages(r *http.Request, me string) (any, error) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		return map[string]any{"total": 0, "results": []searchHit{}}, nil
	}
	if utf8.RuneCountInString(q) > 200 {
		return nil, fail(http.StatusBadRequest, "Search text is too long")
	}
	chans := s.searchableChannels(me, r.URL.Query().Get("channel_id"), r.URL.Query().Get("guild_id"))
	ids := make([]string, 0, len(chans))
	for _, c := range chans {
		ids = append(ids, c.ID)
	}
	// Make sure the index holds every visible message, with edits applied and deletes removed.
	type cand struct {
		row  messageRow
		ch   model.Channel
		text string
	}
	var all []cand
	for _, c := range chans {
		list, err := s.loadChannelMessages(r.Context(), c.ID, me)
		if err != nil {
			return nil, err
		}
		rows := make([]messageRow, 0, len(list))
		for _, m := range list {
			rows = append(rows, m.row)
		}
		for _, m := range s.enrichMessages(c.ID, me, rows) {
			all = append(all, cand{row: m, ch: c})
		}
	}
	_ = s.update(me, func(t *tx) error {
		for _, c := range all {
			if c.row.Deleted {
				continue
			}
			t.db.IndexMessage(c.ch.ID, c.row.ID, c.row.Content)
		}
		return nil
	})
	var matched map[string]bool
	_ = s.view(func(db *store.DB) error {
		matched = db.SearchIndex(ftsQuery(q), ids)
		return nil
	})
	hits := []searchHit{}
	for _, c := range all {
		if c.row.Deleted || !matched[c.row.ID] {
			continue
		}
		h := searchHit{messageRow: c.row, ChannelName: c.ch.Name}
		if c.ch.GuildID != nil {
			h.GuildID = *c.ch.GuildID
		}
		hits = append(hits, h)
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].CreatedAt > hits[j].CreatedAt })
	total := len(hits)
	offset := 0
	fmt.Sscanf(r.URL.Query().Get("offset"), "%d", &offset)
	if offset < 0 || offset > total {
		offset = total
	}
	hits = hits[offset:]
	if len(hits) > 25 {
		hits = hits[:25]
	}
	return map[string]any{"total": total, "results": hits}, nil
}

var _ = mime.FormatMediaType
var _ = guardrails.Verdict(nil)


var errAttachmentUnavailable = fail(http.StatusBadRequest, "That file is not one of your unsent uploads in this room")

// claimAttachments reserves uploads for a message that is about to be sent. Every id must be an unsent upload by
// me in this room, listed once, and not already reserved by another send in progress.
func (s *Server) claimAttachments(ids []string, channelID, me string) error {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	seen := map[string]bool{}
	for _, aid := range ids {
		if seen[aid] || s.claimed[aid] {
			return errAttachmentUnavailable
		}
		seen[aid] = true
	}
	bad := false
	_ = s.view(func(db *store.DB) error {
		for _, aid := range ids {
			a, ok := db.Attachment(aid)
			if !ok || a.ChannelID != channelID || a.UploaderID != me || a.MessageID != "" {
				bad = true
			}
		}
		return nil
	})
	if bad {
		return errAttachmentUnavailable
	}
	if s.claimed == nil {
		s.claimed = map[string]bool{}
	}
	for _, aid := range ids {
		s.claimed[aid] = true
	}
	return nil
}

func (s *Server) releaseAttachments(ids []string) {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	for _, aid := range ids {
		delete(s.claimed, aid)
	}
}
