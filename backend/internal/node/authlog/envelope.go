package authlog

import (
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// ErrNoGenesis reports a log that holds no genesis entry.
var ErrNoGenesis = errors.New("authlog: no genesis in the log")

// Envelope is what the next entry of one signer must carry so that the fold accepts its place in the signer's chain:
// the household, the signer sequence number one past the signer's last entry, the hash of that entry (empty before
// the signer's first entry), and the current authority heads as parents. The admission block is not part of it: an
// admitting node issues that (Admitter.IssueTicket).
type Envelope struct {
	Household      string
	SignerSeq      uint64
	PrevSignerHash string
	Parents        []string
}

// NextEnvelope returns the envelope of the next entry signed by signer, read from the log as it is now.
func (l *Log) NextEnvelope(signer entry.Signer) (Envelope, error) {
	all, err := l.All()
	if err != nil {
		return Envelope{}, err
	}
	var ev Envelope
	if ev.Household, _, err = genesisOf(all); err != nil {
		return Envelope{}, err
	}
	for _, e := range all {
		if e.Signer == signer && e.SignerSeq >= ev.SignerSeq {
			h, err := entry.Hash(e)
			if err != nil {
				return Envelope{}, err
			}
			ev.SignerSeq, ev.PrevSignerHash = e.SignerSeq, h
		}
	}
	ev.SignerSeq++
	if ev.Parents, err = l.Heads(); err != nil {
		return Envelope{}, err
	}
	return ev, nil
}

// CurrentSheetSigner returns the signer of the active sheet generation: the genesis sheet, followed through
// sheet.rotate and sheet.recover entries in log order (signatures are the fold's business, see currentSheetSigner).
func (l *Log) CurrentSheetSigner() (entry.Signer, error) {
	all, err := l.All()
	if err != nil {
		return entry.Signer{}, err
	}
	_, sheet, err := genesisOf(all)
	if err != nil {
		return entry.Signer{}, err
	}
	return currentSheetSigner(all, sheet), nil
}

// genesisOf returns the household and the genesis sheet signer of the log's genesis entry.
func genesisOf(all []entry.Entry) (string, entry.Signer, error) {
	for _, e := range all {
		if e.Kind != genesis.Kind {
			continue
		}
		var b genesis.Body
		if err := json.Unmarshal(e.Body, &b); err != nil {
			return "", entry.Signer{}, fmt.Errorf("authlog: genesis body: %w", err)
		}
		return b.Household, genesis.SheetSigner(b), nil
	}
	return "", entry.Signer{}, ErrNoGenesis
}
