package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/convsync"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fresh"
	"skeinworks/shim/internal/node/guardian"
	"skeinworks/shim/internal/node/nodelink"
	"skeinworks/shim/internal/node/onboard"
)

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

func (h *householdWiring) handleStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.readRoute(w, r); !ok {
		return
	}
	st := h.stateOf()
	pins := nodelink.Pins(st)
	h.mu.Lock()
	nOffers := len(h.localOffers)
	nAdmitted := len(h.admitted)
	nConvs := len(h.convDir.Conversations())
	nPeers := len(h.peers)
	nNonces := len(h.freshNonces)
	h.mu.Unlock()
	hh := ""
	if st != nil {
		hh = st.Household
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"household":              hh,
		"node_id":                h.nodeID,
		"active_pins":            len(pins),
		"registered_peers":       nPeers,
		"onboard_offers":         nOffers,
		"guardian_conversations": nAdmitted,
		"convsync_conversations": nConvs,
		"fresh_nonces_tracked":   nNonces,
	})
}

// ---------------------------------------------------------------------------
// 1. Onboarding (onboard)
// ---------------------------------------------------------------------------

func (h *householdWiring) handleOnboardStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.readRoute(w, r); !ok {
		return
	}
	h.mu.Lock()
	nOffers := len(h.localOffers)
	nUsed := len(h.usedHashes)
	h.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"local_offers": nOffers,
		"used_hashes":  nUsed,
		"dump":         h.onboardSvc.Dump(),
	})
}

func (h *householdWiring) handleOnboardMint(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		OfferID      string   `json:"offer_id"`
		Devices      int      `json:"devices"`
		Account      string   `json:"account"`
		AllowedTiers []string `json:"allowed_tiers"`
		ExpiresAtMs  int64    `json:"expires_at_ms"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	req.OfferID = strings.TrimSpace(req.OfferID)
	req.Account = strings.TrimSpace(req.Account)
	if req.OfferID == "" || req.Devices < 1 {
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_offer"))
		return
	}
	minted, err := h.onboardSvc.Mint(req.OfferID, req.Devices, h.rnd)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	h.saveOnboardCodes()
	if req.Account != "" {
		tiers := req.AllowedTiers
		if len(tiers) == 0 {
			tiers = []string{"trusted"}
		}
		h.mu.Lock()
		h.localOffers[req.OfferID] = householdLocalOffer{
			OfferID:      req.OfferID,
			Account:      req.Account,
			AllowedTiers: append([]string(nil), tiers...),
			ExpiresAtMs:  req.ExpiresAtMs,
		}
		h.saveOnboardLocked()
		h.mu.Unlock()
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"offer_id": minted.OfferID,
		"codes":    minted.Codes,
		"payloads": minted.Payloads,
		"hashes":   minted.Hashes,
	})
}

func (h *householdWiring) handleOnboardRedeem(w http.ResponseWriter, r *http.Request) {
	principal, raw, ok := h.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Code    string `json:"code"`
		PeerKey string `json:"peer_key"`
		Account string `json:"account"`
		Tier    string `json:"tier"`
		Device  string `json:"device"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	peerKey := strings.TrimSpace(req.PeerKey)
	if peerKey == "" {
		peerKey = principal
	}
	account := strings.TrimSpace(req.Account)
	if account == "" {
		account = principal
	}
	var (
		res onboard.RedeemResult
		err error
	)
	if strings.TrimSpace(req.Tier) != "" {
		res, err = h.onboardSvc.RedeemTier(req.Code, peerKey, account, strings.TrimSpace(req.Tier), strings.TrimSpace(req.Device))
	} else {
		res, err = h.onboardSvc.Redeem(req.Code, peerKey, account, strings.TrimSpace(req.Device))
	}
	if err != nil {
		code := http.StatusUnprocessableEntity
		switch {
		case errors.Is(err, onboard.ErrFlooded):
			code = http.StatusTooManyRequests
		case errors.Is(err, onboard.ErrCodeUsed):
			code = http.StatusConflict
		case errors.Is(err, onboard.ErrAccountMismatch), errors.Is(err, onboard.ErrTierNotAllowed):
			code = http.StatusForbidden
		case errors.Is(err, onboard.ErrCodeUnknown):
			code = http.StatusBadRequest
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	h.mu.Lock()
	h.usedHashes[res.CodeHash] = true
	h.saveOnboardLocked()
	h.mu.Unlock()
	h.saveOnboardCodes()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"offer_id":     res.OfferID,
		"code_hash":    res.CodeHash,
		"account":      res.Account,
		"device":       res.Device,
		"tier":         res.Tier,
		"tiers":        res.Tiers,
		"node_time_ms": res.NodeTimeMs,
		"body":         res.Body,
	})
}

// ---------------------------------------------------------------------------
// 2. Guardian admission & slot verification (guardian)
// ---------------------------------------------------------------------------

func (h *householdWiring) handleGuardianConversations(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.readRoute(w, r); !ok {
		return
	}
	h.mu.Lock()
	out := make([]map[string]any, 0, len(h.admitted))
	for _, c := range h.admitted {
		gSlots := 0
		for _, s := range c.Slots {
			if s.Kind == guardian.SlotGuardian && s.Recipient != "" && len(s.Wrap) > 0 {
				gSlots++
			}
		}
		out = append(out, map[string]any{
			"conversation":   c.Conversation,
			"participants":   c.Participants,
			"policy_ref":     c.PolicyRef,
			"commitment":     c.Commitment,
			"admitted_by":    c.AdmittedBy,
			"slot_count":     len(c.Slots),
			"guardian_slots": gSlots,
		})
	}
	h.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i]["conversation"].(string) < out[j]["conversation"].(string)
	})
	writeBenchJSON(w, http.StatusOK, map[string]any{"conversations": out})
}

func (h *householdWiring) handleGuardianKeys(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Principal string `json:"principal"`
		Kind      string `json:"kind"`       // "participant" or "inspection"
		PublicKey string `json:"public_key"` // hex-encoded 32-byte X25519 public key
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	req.Principal = strings.TrimSpace(req.Principal)
	pub, err := hex.DecodeString(strings.TrimSpace(req.PublicKey))
	if req.Principal == "" || err != nil || len(pub) != guardian.KeySize {
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_key"))
		return
	}
	h.mu.Lock()
	switch req.Kind {
	case "participant":
		h.guardianKeys.Participants[req.Principal] = pub
	case "inspection":
		h.guardianKeys.Inspection[req.Principal] = pub
	default:
		h.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_kind"))
		return
	}
	h.saveGuardianKeysLocked()
	h.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"principal": req.Principal,
		"kind":      req.Kind,
		"stored":    true,
	})
}

func (h *householdWiring) handleGuardianAdmit(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.adminRoute(w, r)
	if !ok {
		return
	}
	var req guardian.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	h.mu.Lock()
	tn := &guardian.TrustedNode{
		NodeID:  h.nodeID,
		NodeKey: h.nodeKey,
		State:   h.stateOf,
		Keys:    h.guardianKeys,
		Rnd:     h.rnd,
	}
	res, err := tn.Admit(req)
	if err != nil {
		h.mu.Unlock()
		code := http.StatusUnprocessableEntity
		switch {
		case errors.Is(err, guardian.ErrBadRequest), errors.Is(err, guardian.ErrNoMinor):
			code = http.StatusBadRequest
		case errors.Is(err, guardian.ErrNotTrusted), errors.Is(err, guardian.ErrMinorUsedNode),
			errors.Is(err, guardian.ErrNotGuardianNode), errors.Is(err, guardian.ErrNodeRetired):
			code = http.StatusForbidden
		}
		writeBenchErr(w, refuse(code, err.Error()))
		return
	}
	rec := householdAdmittedConv{
		Conversation: req.Conversation,
		Participants: append([]string(nil), req.Participants...),
		PolicyRef:    req.PolicyRef,
		Commitment:   res.Commitment,
		AdmittedBy:   h.nodeID,
		Slots:        res.Slots,
	}
	h.admitted[req.Conversation] = rec
	h.convDir.Set(convsync.Conversation{
		ID:           req.Conversation,
		Participants: append([]string(nil), req.Participants...),
	})
	h.saveAdmittedLocked()
	h.saveConvDirLocked()
	h.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"conversation": req.Conversation,
		"commitment":   res.Commitment,
		"entry":        res.Entry,
		"slots":        res.Slots,
	})
}

func (h *householdWiring) handleGuardianVerifySlot(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Conversation string                   `json:"conversation"`
		Epoch        uint64                   `json:"epoch"`
		Recipient    string                   `json:"recipient"`
		Node         string                   `json:"node"`
		Commitment   string                   `json:"commitment"`
		Guardians    []string                 `json:"guardians"`
		Slots        []guardian.Slot          `json:"slots,omitempty"`
		Notice       *guardian.MismatchNotice `json:"notice,omitempty"`
		NoticePubHex string                   `json:"notice_pub_hex,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	// Mode A: verify a caller-supplied signed MismatchNotice.
	if req.Notice != nil {
		var pub ed25519.PublicKey
		if strings.TrimSpace(req.NoticePubHex) != "" {
			b, err := hex.DecodeString(strings.TrimSpace(req.NoticePubHex))
			if err != nil || len(b) != ed25519.PublicKeySize {
				writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_notice_pub"))
				return
			}
			pub = ed25519.PublicKey(b)
		} else if k, ok := fold.LookupNodeKey(req.Notice.SignedBy); ok {
			pub = k
		} else if st := h.stateOf(); st != nil {
			if pin, ok := nodelink.PinFor(nodelink.Pins(st), req.Notice.SignedBy); ok {
				pub = pin.Key
			}
		}
		if err := guardian.VerifyMismatchNotice(*req.Notice, pub); err != nil {
			writeBenchErr(w, refuse(http.StatusUnprocessableEntity, err.Error()))
			return
		}
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"verified":       true,
			"alone_triggers": guardian.NoticeAloneTriggers(*req.Notice),
		})
		return
	}

	h.mu.Lock()
	adm, hasAdm := h.admitted[req.Conversation]
	h.mu.Unlock()
	if !hasAdm {
		writeBenchErr(w, refuse(http.StatusNotFound, "conversation_not_admitted"))
		return
	}

	// Verify that every required guardian of any minor participant has a valid
	// non-empty guardian wrap in the slot list (supplied or stored).
	slotsToCheck := adm.Slots
	if len(req.Slots) > 0 {
		slotsToCheck = req.Slots
	}
	st := h.stateOf()
	requiredGuardians := map[string]bool{}
	if st != nil {
		for _, p := range adm.Participants {
			if pr := st.Principals[p]; pr != nil && pr.Rank == fold.RankMinor {
				for _, g := range st.GuardianLinks[p] {
					requiredGuardians[g] = true
				}
			}
		}
	}
	presentGuardians := map[string]bool{}
	for _, s := range slotsToCheck {
		if s.Kind == guardian.SlotGuardian && s.Recipient != "" && len(s.Wrap) > 0 {
			presentGuardians[s.Recipient] = true
		}
	}
	missing := []string{}
	for g := range requiredGuardians {
		if !presentGuardians[g] {
			missing = append(missing, g)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		writeBenchJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"ok":                false,
			"error":             "missing_guardian_wrap",
			"missing_guardians": missing,
		})
		return
	}

	// Check slot commitment against published commitment using guardian.SelfCheck.
	// The node only signs a mismatch notice with its own node key when checking
	// on its own behalf; it never signs for another node or user.
	node := strings.TrimSpace(req.Node)
	if node == "" {
		node = h.nodeID
	}
	if node != h.nodeID {
		writeBenchErr(w, refuse(http.StatusForbidden, "cannot_sign_for_other_node"))
		return
	}
	guardians := req.Guardians
	if len(guardians) == 0 {
		for g := range requiredGuardians {
			guardians = append(guardians, g)
		}
		sort.Strings(guardians)
	}
	epoch := req.Epoch
	if epoch == 0 {
		epoch = 1
	}
	notice, mismatched, err := guardian.SelfCheck(guardian.SlotCheck{
		Conversation: req.Conversation,
		Epoch:        epoch,
		Recipient:    req.Recipient,
		Node:         node,
		Commitment:   req.Commitment,
	}, adm.Commitment, guardians, h.nodeKey)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	if mismatched {
		writeBenchJSON(w, http.StatusConflict, map[string]any{
			"ok":             false,
			"mismatched":     true,
			"notice":         notice,
			"alone_triggers": guardian.NoticeAloneTriggers(notice),
		})
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"mismatched": false,
		"commitment": adm.Commitment,
	})
}

// ---------------------------------------------------------------------------
// 3. Encrypted conversation sync (convsync)
// ---------------------------------------------------------------------------

func (h *householdWiring) handleConvsyncConversations(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		ID           string   `json:"id"`
		Participants []string `json:"participants"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	if req.ID == "" || len(req.Participants) == 0 {
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_conversation"))
		return
	}
	h.mu.Lock()
	h.convDir.Set(convsync.Conversation{
		ID:           req.ID,
		Participants: append([]string(nil), req.Participants...),
	})
	h.saveConvDirLocked()
	h.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"id":       req.ID,
		"entitled": convsync.Entitled(h.stateOf(), h.convDir, req.ID),
	})
}

func (h *householdWiring) handleConvsyncEntitled(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.readRoute(w, r); !ok {
		return
	}
	convID := strings.TrimSpace(r.URL.Query().Get("conversation"))
	if convID == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_conversation"))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"conversation": convID,
		"entitled":     convsync.Entitled(h.stateOf(), h.convDir, convID),
	})
}

func (h *householdWiring) handleConvsyncAppend(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		Conversation string          `json:"conversation"`
		Record       convsync.Record `json:"record"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	req.Conversation = strings.TrimSpace(req.Conversation)
	if req.Conversation == "" || req.Record.Node == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_record"))
		return
	}
	st := h.stateOf()
	if !convsync.EntitledTo(st, h.convDir, req.Conversation, req.Record.Node) {
		writeBenchErr(w, refuse(http.StatusForbidden, "not_entitled"))
		return
	}
	h.mu.Lock()
	prev, _, _ := h.convStore.Heads(req.Conversation)
	verifier := convsync.ChainVerifier{Keys: convsync.FoldKeys{}}
	if err := verifier.Verify(req.Record, prev); err != nil {
		h.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusUnprocessableEntity, err.Error()))
		return
	}
	if err := h.convStore.Append(req.Conversation, []convsync.Record{req.Record}); err != nil {
		h.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, err.Error()))
		return
	}
	h.saveConvRecordsLocked()
	head, seq, _ := h.convStore.Heads(req.Conversation)
	h.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"conversation": req.Conversation,
		"head":         head,
		"seq":          seq,
	})
}

func (h *householdWiring) handleConvsyncPull(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.readRoute(w, r); !ok {
		return
	}
	// Strip /v1/household/convsync prefix so convsync.Server receives /sync/v1/conv/...
	cloned := r.Clone(r.Context())
	cloned.URL.Path = strings.TrimPrefix(r.URL.Path, householdPrefix+"/convsync")
	h.convServer.ServeHTTP(w, cloned)
}

// ---------------------------------------------------------------------------
// 4. Authority-log-pinned transport (nodelink)
// ---------------------------------------------------------------------------

func (h *householdWiring) handleNodelinkPins(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.readRoute(w, r); !ok {
		return
	}
	pins := nodelink.Pins(h.stateOf())
	h.mu.Lock()
	peers := make(map[string]householdPeerRecord, len(h.peers))
	for k, v := range h.peers {
		peers[k] = v
	}
	h.mu.Unlock()
	ids := make([]string, 0, len(pins))
	for id := range pins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		p := pins[id]
		row := map[string]any{
			"node_id":    p.Node,
			"public_key": hex.EncodeToString(p.Key),
			"tailnet_id": p.TailnetID,
		}
		if pr, ok := peers[id]; ok {
			row["addr"] = pr.Addr
		}
		out = append(out, row)
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"pins": out})
}

func (h *householdWiring) handleNodelinkPeers(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.adminRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
		Addr   string `json:"addr"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.Addr = strings.TrimSpace(req.Addr)
	if req.NodeID == "" || req.Addr == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_peer"))
		return
	}
	pin, pinned := nodelink.PinFor(nodelink.Pins(h.stateOf()), req.NodeID)
	if !pinned {
		writeBenchErr(w, refuse(http.StatusForbidden, nodelink.ErrNoPin.Error()))
		return
	}
	if pin.TailnetID == "" {
		writeBenchErr(w, refuse(http.StatusUnprocessableEntity, nodelink.ErrWhoisMismatch.Error()))
		return
	}
	rec := householdPeerRecord{
		NodeID:    req.NodeID,
		Addr:      req.Addr,
		TailnetID: pin.TailnetID,
	}
	h.mu.Lock()
	h.peers[req.NodeID] = rec
	h.savePeersLocked()
	h.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"node_id":    rec.NodeID,
		"addr":       rec.Addr,
		"tailnet_id": rec.TailnetID,
		"pinned":     true,
	})
}

func (h *householdWiring) handleNodelinkVerifyPin(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		NodeID    string `json:"node_id"`
		TailnetID string `json:"tailnet_id"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	pin, pinned := nodelink.PinFor(nodelink.Pins(h.stateOf()), strings.TrimSpace(req.NodeID))
	if !pinned {
		writeBenchErr(w, refuse(http.StatusForbidden, nodelink.ErrNoPin.Error()))
		return
	}
	if pin.TailnetID == "" || strings.TrimSpace(req.TailnetID) != pin.TailnetID {
		writeBenchErr(w, refuse(http.StatusForbidden, nodelink.ErrWhoisMismatch.Error()))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"node_id":    pin.Node,
		"tailnet_id": pin.TailnetID,
		"public_key": hex.EncodeToString(pin.Key),
	})
}

// ---------------------------------------------------------------------------
// 5. Quorum freshness (fresh)
// ---------------------------------------------------------------------------

type staticFreshMember struct {
	cp authlog.Checkpoint
}

func (m staticFreshMember) Challenge(nonce string) (authlog.Checkpoint, error) {
	return m.cp, nil
}

func (h *householdWiring) handleFreshChallenge(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		ActionID string `json:"action_id"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	n, err := fresh.Issue(strings.TrimSpace(req.ActionID), h.rnd)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, err.Error()))
		return
	}
	h.mu.Lock()
	h.freshNonces[n.Value] = &householdFreshNonce{Action: n.Action, Nonce: n.Value}
	h.freshOrder = append(h.freshOrder, n.Value)
	for len(h.freshOrder) > householdMaxFreshNonce {
		oldest := h.freshOrder[0]
		h.freshOrder = h.freshOrder[1:]
		delete(h.freshNonces, oldest)
	}
	h.saveFreshNoncesLocked()
	h.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"action_id": n.Action,
		"nonce":     n.Value,
	})
}

func (h *householdWiring) handleFreshVerify(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := h.authPostRoute(w, r)
	if !ok {
		return
	}
	var req struct {
		ActionID    string               `json:"action_id"`
		Nonce       string               `json:"nonce"`
		Risk        string               `json:"risk"`
		Requester   string               `json:"requester"`
		Agent       string               `json:"agent"`
		Role        string               `json:"role"`
		Checkpoints []authlog.Checkpoint `json:"checkpoints"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	req.ActionID = strings.TrimSpace(req.ActionID)
	req.Nonce = strings.TrimSpace(req.Nonce)
	if req.ActionID == "" || req.Nonce == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_action_or_nonce"))
		return
	}
	nonceBytes, err := hex.DecodeString(req.Nonce)
	if err != nil || len(nonceBytes) != fresh.NonceBytes {
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_nonce"))
		return
	}

	h.mu.Lock()
	tracked, exists := h.freshNonces[req.Nonce]
	if !exists {
		h.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "unknown_nonce"))
		return
	}
	if tracked.Spent {
		h.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "nonce_replayed"))
		return
	}
	if tracked.Action != req.ActionID {
		h.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusConflict, "action_mismatch"))
		return
	}
	tracked.Spent = true
	h.saveFreshNoncesLocked()
	h.mu.Unlock()

	st := h.stateOf()
	quorum := []string{}
	hh := ""
	if st != nil {
		hh = st.Household
		quorum = fold.ActiveSetAt(fold.CurrentView(st))
		if len(quorum) == 0 {
			quorum = append([]string(nil), st.Quorum...)
		}
	}

	members := map[string]fresh.Member{}
	issued := fresh.Nonce{Action: req.ActionID, Value: req.Nonce}
	for _, cp := range req.Checkpoints {
		if cp.Node == "" {
			continue
		}
		if !issued.Bound(cp) {
			continue
		}
		members[cp.Node] = staticFreshMember{cp: cp}
	}

	act := fresh.Action{
		ID:          req.ActionID,
		Household:   hh,
		Self:        h.nodeID,
		Quorum:      quorum,
		Members:     members,
		Fetcher:     h.fetcher,
		Revocations: h.revs,
		Requester:   req.Requester,
		Agent:       req.Agent,
		Role:        req.Role,
		Rnd:         bytes.NewReader(nonceBytes),
	}

	risk := strings.TrimSpace(req.Risk)
	if risk == "" {
		risk = fresh.RiskHigh
	}
	var (
		freshOK bool
		reason  string
	)
	switch risk {
	case fresh.RiskHigh:
		freshOK, reason = fresh.High(act)
	case fresh.RiskMedium:
		freshOK, reason = fresh.Medium(act)
	case fresh.RiskMediumProcess:
		freshOK, reason = fresh.MediumProcess(act)
	case fresh.RiskAboveChat:
		freshOK, reason = fresh.AboveChat(act)
	default:
		writeBenchErr(w, refuse(http.StatusBadRequest, "unknown_risk"))
		return
	}
	status := http.StatusOK
	if !freshOK {
		status = http.StatusConflict
	}
	writeBenchJSON(w, status, map[string]any{
		"ok":          freshOK,
		"reason":      reason,
		"risk":        risk,
		"action_id":   req.ActionID,
		"quorum_size": len(quorum),
	})
}
