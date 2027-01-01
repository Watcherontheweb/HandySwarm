package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"sync"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

var initialSheetMu sync.Mutex

func (p *nodeProc) enrollInitialSheet(spec fold.SheetSpec, key ed25519.PrivateKey) error {
	initialSheetMu.Lock()
	defer initialSheetMu.Unlock()
	if p.committer == nil || p.commits == nil || p.log == nil || len(p.nodeKey) != ed25519.PrivateKeySize {
		return errors.New("security log unavailable")
	}
	node := hex.EncodeToString(p.nodeKey.Public().(ed25519.PublicKey))
	st := p.committer.State()
	if !st.InitialSheetEnrollmentAllowed(node) {
		return errors.New("initial backup key enrollment unavailable")
	}
	signer := entry.Signer{Kind: entry.SignerNode, ID: node}
	env, err := p.log.NextEnvelope(signer)
	if err != nil {
		return err
	}
	raw, err := canon.Marshal(spec)
	if err != nil {
		return err
	}
	e := entry.Entry{
		V: 1, Kind: fold.KindSheetRotate, Household: env.Household, Signer: signer,
		SignerSeq: env.SignerSeq, PrevSignerHash: env.PrevSignerHash,
		Parents: append([]string{}, env.Parents...), Body: raw,
	}
	if err := entry.SignEd25519(&e, signer, p.nodeKey); err != nil {
		return err
	}
	proof := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(spec.SignPub)}
	if err := entry.SignEd25519(&e, proof, key); err != nil {
		return err
	}
	_, _, err = p.commits.Commit(e)
	return err
}
