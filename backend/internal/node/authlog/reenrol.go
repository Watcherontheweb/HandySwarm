package authlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
)

// KindNodeReenrol is the entry kind Reenrol writes (folded by the fold
// package's node.reenrol).
const KindNodeReenrol = "node.reenrol"

// The sheet entry kinds whose bodies move the sheet signer (fold package).
const (
	kindSheetRotate  = "sheet.rotate"
	kindSheetRecover = "sheet.recover"
)

const (
	nodeKeyName    = "node.key"
	retiredKeyStem = "node.key.retired-"
)

var (
	// ErrNeedsSheet reports a re-enrolment the recovery sheet did not sign.
	ErrNeedsSheet = errors.New("authlog: node re-enrolment needs the recovery sheet's signature")
	// ErrRetiredExists reports that the retired key file name is already taken;
	// nothing was changed.
	ErrRetiredExists = errors.New("authlog: retired node key file already exists")
)

// reenrolBody mirrors the fold's node.reenrol body.
type reenrolBody struct {
	OldNode string `json:"old_node"`
	NewNode string `json:"new_node"`
	Tier    string `json:"tier"`
}

// Reenrol gives a node restored from an older backup a new key (plan 4.3).
// It moves node.key to node.key.retired-<seq> (seq: the last checkpoint the
// old key signed in this database, 0 if none; the file keeps mode 0400),
// creates a new node key through the keystore and builds a node.reenrol
// entry {old_node, new_node, tier}, signed by the sheet through sheetSigner
// and self-admitted by the new node: its admission names the new node and
// checkpoint 1, the first checkpoint of the new chain, which covers it.
//
// The caller appends e to the log and writes the new chain's first
// checkpoint. Writers built with RetiredKeys(dir) refuse the old key.
//
// Everything is read and checked before any file moves. If sheetSigner fails
// after the key swap, the new key is returned with the unsigned entry and the
// error, so the signing can be retried; the old key stays retired.
func Reenrol(dir string, sheetSigner func(entry.Entry) (entry.Signature, error)) (newPub ed25519.PublicKey, e entry.Entry, err error) {
	if sheetSigner == nil {
		return nil, entry.Entry{}, ErrNeedsSheet
	}
	ks, err := keystore.Open(dir)
	if err != nil {
		return nil, entry.Entry{}, err
	}
	oldPriv, err := ks.LoadNodeKey()
	if err != nil {
		return nil, entry.Entry{}, err
	}
	oldPub := oldPriv.Public().(ed25519.PublicKey)
	oldHex := hex.EncodeToString(oldPub)

	l, err := Open(dir)
	if err != nil {
		return nil, entry.Entry{}, err
	}
	plan, err := l.reenrolPlan(oldPub)
	l.Close()
	if err != nil {
		return nil, entry.Entry{}, err
	}

	retired := filepath.Join(dir, retiredKeyStem+strconv.FormatUint(plan.seq, 10))
	if _, err := os.Lstat(retired); err == nil {
		return nil, entry.Entry{}, fmt.Errorf("%w: %s", ErrRetiredExists, filepath.Base(retired))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, entry.Entry{}, err
	}
	if err := os.Rename(filepath.Join(dir, nodeKeyName), retired); err != nil {
		return nil, entry.Entry{}, err
	}
	if err := syncDir(dir); err != nil {
		return nil, entry.Entry{}, err
	}
	newPub, err = ks.CreateNodeKey()
	if err != nil {
		return nil, entry.Entry{}, err
	}
	newPriv, err := ks.LoadNodeKey()
	if err != nil {
		return nil, entry.Entry{}, err
	}
	newHex := hex.EncodeToString(newPub)

	body, err := json.Marshal(reenrolBody{OldNode: oldHex, NewNode: newHex, Tier: plan.tier})
	if err != nil {
		return nil, entry.Entry{}, err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, entry.Entry{}, err
	}
	e = entry.Entry{
		V:              1,
		Kind:           KindNodeReenrol,
		Household:      plan.household,
		Signer:         plan.sheet,
		SignerSeq:      plan.sheetSeq,
		PrevSignerHash: plan.sheetPrev,
		Parents:        plan.heads,
		Body:           body,
		Admission:      &entry.Admission{Node: newHex, Parents: []string{}, CheckpointSeq: 1, Nonce: hex.EncodeToString(nonce)},
	}
	sig, err := sheetSigner(e)
	if err != nil {
		return newPub, e, fmt.Errorf("authlog: sheet signature: %w", err)
	}
	if sig.Signer != plan.sheet || len(sig.Sig) == 0 {
		return newPub, e, ErrNeedsSheet
	}
	e.Signatures = append(e.Signatures, sig)
	if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: newHex}, newPriv); err != nil {
		return newPub, e, err
	}
	return newPub, e, nil
}

type reenrolPlan struct {
	household string
	tier      string
	heads     []string
	sheet     entry.Signer
	sheetSeq  uint64
	sheetPrev string
	seq       uint64
}

// reenrolPlan reads what a re-enrolment of oldPub needs from the log: the
// household from genesis, the current sheet signer (followed from genesis through rotations and recoveries), the old node's tier (genesis, node.enrol
// and earlier node.reenrol entries), the heads, the sheet's next signer
// sequence and the last checkpoint seq of the old key's chain.
func (l *Log) reenrolPlan(oldPub ed25519.PublicKey) (reenrolPlan, error) {
	var p reenrolPlan
	all, err := l.All()
	if err != nil {
		return p, err
	}
	oldHex := hex.EncodeToString(oldPub)
	haveGenesis := false
	for _, e := range all {
		switch e.Kind {
		case genesis.Kind:
			var b genesis.Body
			if err := json.Unmarshal(e.Body, &b); err != nil {
				return p, fmt.Errorf("authlog: genesis body: %w", err)
			}
			haveGenesis = true
			p.household = b.Household
			p.sheet = genesis.SheetSigner(b)
			if b.FirstNode.Key == oldHex {
				p.tier = b.FirstNode.Tier
			}
		case "node.enrol":
			var b struct {
				Key  string `json:"key"`
				Tier string `json:"tier"`
			}
			if json.Unmarshal(e.Body, &b) == nil && b.Key == oldHex {
				p.tier = b.Tier
			}
		case KindNodeReenrol:
			var b reenrolBody
			if json.Unmarshal(e.Body, &b) == nil && b.NewNode == oldHex {
				p.tier = b.Tier
			}
		}
	}
	if !haveGenesis {
		return p, ErrNoGenesis
	}
	p.sheet = currentSheetSigner(all, p.sheet)
	if p.tier == "" {
		return p, errors.New("authlog: the node key is not enrolled in this log")
	}
	ev, err := l.NextEnvelope(p.sheet)
	if err != nil {
		return p, err
	}
	p.sheetSeq, p.sheetPrev, p.heads = ev.SignerSeq, ev.PrevSignerHash, ev.Parents
	last, err := l.latestFor(oldPub)
	if err != nil {
		return p, err
	}
	if last != nil {
		p.seq = last.Seq
	}
	return p, nil
}

// currentSheetSigner follows sheet.rotate and sheet.recover entries, in log
// order, from the genesis sheet to the current generation's signer. A step is
// taken only if it is well formed: the generation goes up by one, the new key
// is 32 bytes, a rotation is signed by a passkey and a recovery by the
// then-current sheet. Signatures are not checked here (the fold does that);
// an entry the fold would refuse for other reasons can still mislead this
// choice, in which case the fold refuses the re-enrolment as ErrNeedsSheet.
func currentSheetSigner(all []entry.Entry, genesisSheet entry.Signer) entry.Signer {
	cur := genesisSheet
	gen := uint32(1)
	for _, e := range all {
		var next struct {
			Generation uint32 `json:"generation"`
			SignPub    []byte `json:"sign_pub"`
			NewSheet   *struct {
				Generation uint32 `json:"generation"`
				SignPub    []byte `json:"sign_pub"`
			} `json:"new_sheet"`
		}
		switch e.Kind {
		case kindSheetRotate:
			initial := e.Signer.Kind == entry.SignerNode && gen == 1
			if (e.Signer.Kind != entry.SignerCredential && !initial) || json.Unmarshal(e.Body, &next) != nil {
				continue
			}
			if next.Generation == gen+1 && len(next.SignPub) == ed25519.PublicKeySize {
				gen, cur = next.Generation, entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(next.SignPub)}
			}
		case kindSheetRecover:
			if e.Signer != cur || json.Unmarshal(e.Body, &next) != nil || next.NewSheet == nil {
				continue
			}
			if next.Generation == gen && next.NewSheet.Generation == gen+1 && len(next.NewSheet.SignPub) == ed25519.PublicKeySize {
				gen, cur = next.NewSheet.Generation, entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(next.NewSheet.SignPub)}
			}
		}
	}
	return cur
}

// RetiredKeys returns a Writer.Retired hook for the keys retired in dir
// (node.key.retired-* files). A retired file that is not a regular 0400
// Ed25519 key is an error.
func RetiredKeys(dir string) (func(ed25519.PublicKey) bool, error) {
	names, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, d := range names {
		if !strings.HasPrefix(d.Name(), retiredKeyStem) {
			continue
		}
		path := filepath.Join(dir, d.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
			return nil, fmt.Errorf("authlog: unsafe retired key file %s", d.Name())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(raw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("authlog: retired key file %s is not a node key", d.Name())
		}
		set[hex.EncodeToString(ed25519.PrivateKey(raw).Public().(ed25519.PublicKey))] = true
	}
	return func(pub ed25519.PublicKey) bool { return set[hex.EncodeToString(pub)] }, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
