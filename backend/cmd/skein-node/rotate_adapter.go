package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/projection"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/wauthn"
)

func init() {
	rotateNodeHook = openRotateNode
}

// rotateNode reads the state directory in this process. It submits the signed
// rotation through the running node's socket when that socket answers, so the
// running node applies it; otherwise it commits in this process.
type rotateNode struct {
	stateDir  string
	log       *authlog.Log
	committer *api.LogCommitter
	admitter  *authlog.Admitter
	credID    string
}

func wauthnConfig(rpID, origin string) wauthn.Config {
	return wauthn.Config{RPID: rpID, Origins: []string{origin}}
}

func openRotateNode(stateDir, signingHost string) (rotateNodeAPI, error) {
	if stateDir == "" {
		return nil, errors.New("rotate-sheet: -state <dir> is required")
	}
	log, err := authlog.Open(stateDir)
	if err != nil {
		return nil, fmt.Errorf("rotate-sheet: cannot open the state directory: %w", err)
	}
	proj, err := projection.Open(stateDir)
	if err != nil {
		_ = log.Close()
		return nil, fmt.Errorf("rotate-sheet: cannot open the state directory: %w", err)
	}
	origin := signingSchemeFor(signingHost) + "://" + signingHost
	rpID := signingHost
	if h, _, err := net.SplitHostPort(signingHost); err == nil {
		rpID = h
	}
	verifier, err := newAssertionVerifier(wauthnConfig(rpID, origin))
	if err != nil {
		_ = log.Close()
		return nil, err
	}
	committer, err := api.NewCommitter(api.CommitterConfig{
		Log:        log,
		Verifier:   &fold.Guard{Inner: api.NewSignatureVerifier(verifier)},
		Projection: proj,
	})
	if err != nil {
		_ = log.Close()
		return nil, fmt.Errorf("rotate-sheet: cannot read the security log: %w", err)
	}
	n := &rotateNode{stateDir: stateDir, log: log, committer: committer}
	if ks, err := keystore.Open(stateDir); err == nil {
		if key, err := ks.LoadNodeKey(); err == nil {
			pub := key.Public().(ed25519.PublicKey)
			n.admitter = &authlog.Admitter{Log: log, NodeKey: key, Node: hex.EncodeToString(pub)}
		}
	}
	return n, nil
}

func (n *rotateNode) ownerCredential() (string, error) {
	st := n.committer.State()
	if st == nil || st.Household == "" {
		return "", errors.New("no household in this state directory")
	}
	var ids []string
	for id, c := range st.Credentials {
		if c == nil || c.Principal != st.Owner || c.Status != fold.CredActive || c.Device == "" {
			continue
		}
		d := st.Devices[c.Device]
		if d != nil && d.Tier == "personal" && d.Principal == st.Owner {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return "", errors.New("no active owner passkey on a personal device")
	}
	sort.Strings(ids)
	return ids[0], nil
}

func (n *rotateNode) OwnerCredential() (string, error) {
	id, err := n.ownerCredential()
	if err != nil {
		return "", err
	}
	n.credID = id
	return id, nil
}

func (n *rotateNode) ActiveSheet() (recovery.Active, error) {
	st := n.committer.State()
	if st == nil || st.Household == "" || len(st.Sheet.SignPub) == 0 {
		return recovery.Active{}, errors.New("no household in this state directory")
	}
	cred, err := n.ownerCredential()
	if err != nil {
		return recovery.Active{}, err
	}
	env, err := n.log.NextEnvelope(entry.Signer{Kind: entry.SignerCredential, ID: cred})
	if err != nil {
		return recovery.Active{}, err
	}
	act := recovery.Active{
		Household:      st.Household,
		Generation:     st.Sheet.Generation,
		SignPub:        append([]byte{}, st.Sheet.SignPub...),
		Parents:        env.Parents,
		SignerSeq:      env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash,
	}
	if n.admitter != nil {
		if tk, err := n.admitter.IssueTicket(); err == nil {
			act.Admission = &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
		}
	}
	return act, nil
}

func (n *rotateNode) socketCandidates() []string {
	return []string{
		filepath.Join(n.stateDir, "run", "node.sock"),
		filepath.Join(filepath.Dir(n.stateDir), "sock", "node.sock"),
		filepath.Join(n.stateDir, "node.sock"),
	}
}

func (n *rotateNode) SubmitRotate(e entry.Entry, assertion []byte) (uint64, error) {
	if len(assertion) == 0 {
		return 0, errRotateAssertionRequired
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return 0, err
	}
	for _, sock := range n.socketCandidates() {
		if _, err := os.Stat(sock); err != nil {
			continue
		}
		pos, ok, err := postEntry(sock, raw)
		if ok {
			return pos, err
		}
	}
	_, pos, err := n.committer.Commit(e)
	return pos, err
}

// postEntry sends e to the running node. ok is false when the socket did not answer.
func postEntry(sock string, raw []byte) (uint64, bool, error) {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}
	client := &http.Client{Transport: tr}
	res, err := client.Post("http://skein-node/v1/entries", "application/json", bytes.NewReader(raw))
	if err != nil {
		return 0, false, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if res.StatusCode != http.StatusOK {
		return 0, true, fmt.Errorf("the node answered %d %s", res.StatusCode, bytes.TrimSpace(body))
	}
	var out struct {
		FoldPos uint64 `json:"fold_pos"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return 0, true, err
	}
	return out.FoldPos, true, nil
}
