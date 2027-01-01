// Turn requests as conversation log entries (G4-10). A turn request is a signed entry of the conversation log, so
// every node judges it from the same data instead of from one node's queue. This file adds the bodies of the two
// turn kinds and the entry builders that carry them. It adds no second signer: the session signature comes from
// SignInner in inner.go and the envelope signature from SignEd25519 in entry.go.
//
// FLAG (recorded): the prompt text is not in a turn.request entry. It is ordinary encrypted content in a KindContent
// entry that the request cites by hash; the turn.request body carries no prompt.
//
// FLAG (recorded): a consumed marker is per idempotency key, not per request entry.
//
// Nothing here reads a clock, waits, decrypts, or writes a key, a token or a body to an error string.
package convlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/contentcrypto"
)

// MaxTurnKeyLen is the largest idempotency key a turn request may carry, in bytes.
const MaxTurnKeyLen = 128

// turnIDDomain is the domain prefix of a turn request identity hash, so a turn request identity never hashes like an
// entry or like an inner plaintext.
const turnIDDomain = "skein-conv-turn-v1:"

// Refusals this file adds. Every one has its own negative test. None of them carries a key, a token or a body.
var (
	// ErrTurnKeyEmpty reports a turn request with no idempotency key.
	ErrTurnKeyEmpty = errors.New("convlog: turn request idempotency key is empty")
	// ErrTurnKeyTooLong reports a turn request idempotency key over MaxTurnKeyLen bytes.
	ErrTurnKeyTooLong = errors.New("convlog: turn request idempotency key is too long")
	// ErrTurnBody reports a body that is not a turn request body.
	ErrTurnBody = errors.New("convlog: malformed turn request body")
	// ErrTurnConsumedBody reports a body that is not a turn consumed body.
	ErrTurnConsumedBody = errors.New("convlog: malformed turn consumed body")
	// ErrTurnHash reports a turn entry that names no entry hash.
	ErrTurnHash = errors.New("convlog: turn entry names no entry hash")
	// ErrTurnEnvelope reports a turn entry envelope this code will not build.
	ErrTurnEnvelope = errors.New("convlog: malformed turn entry envelope")
)

// TurnRequestBody is the plaintext body of a KindTurnRequest entry. It carries no prompt: the prompt is encrypted
// content in a KindContent entry the request cites by hash. The field types follow turn.Request.
type TurnRequestBody struct {
	IdempotencyKey string `json:"idempotency_key"`
	LeaseToken     uint64 `json:"lease_token"`
	SessionID      string `json:"session_id"`
	CredentialID   string `json:"credential_id"`
}

// TurnConsumedBody is the body of a KindTurnConsumed entry: the hash of the request entry the node ran, and the
// idempotency key that request carried. The marker is per key, not per request entry.
type TurnConsumedBody struct {
	RequestHash    string `json:"request_hash"`
	IdempotencyKey string `json:"idempotency_key"`
}

// turnIDPreimage is the canonical bytes a turn request identity covers.
type turnIDPreimage struct {
	Conversation string `json:"conversation"`
	Key          string `json:"key"`
}

// EncodeTurnRequest returns the canonical JSON of a turn request body. An empty key and a key over MaxTurnKeyLen
// bytes are refused.
func EncodeTurnRequest(b TurnRequestBody) ([]byte, error) {
	if err := checkTurnKey(b.IdempotencyKey); err != nil {
		return nil, err
	}
	raw, err := canon.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("convlog: encode turn request: %w", err)
	}
	return raw, nil
}

// DecodeTurnRequest reads a turn request body from canonical JSON. Unknown fields are refused, and so are an empty
// key and a key over MaxTurnKeyLen bytes.
func DecodeTurnRequest(raw []byte) (TurnRequestBody, error) {
	var b TurnRequestBody
	if err := decodeStrict(raw, &b); err != nil {
		return TurnRequestBody{}, fmt.Errorf("%w: %v", ErrTurnBody, err)
	}
	if err := checkTurnKey(b.IdempotencyKey); err != nil {
		return TurnRequestBody{}, err
	}
	return b, nil
}

// EncodeTurnConsumed returns the canonical JSON of a turn consumed body.
func EncodeTurnConsumed(b TurnConsumedBody) ([]byte, error) {
	if b.RequestHash == "" {
		return nil, ErrTurnHash
	}
	if err := checkTurnKey(b.IdempotencyKey); err != nil {
		return nil, err
	}
	raw, err := canon.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("convlog: encode turn consumed: %w", err)
	}
	return raw, nil
}

// DecodeTurnConsumed reads a turn consumed body from canonical JSON. Unknown fields are refused.
func DecodeTurnConsumed(raw []byte) (TurnConsumedBody, error) {
	var b TurnConsumedBody
	if err := decodeStrict(raw, &b); err != nil {
		return TurnConsumedBody{}, fmt.Errorf("%w: %v", ErrTurnConsumedBody, err)
	}
	if b.RequestHash == "" {
		return TurnConsumedBody{}, ErrTurnHash
	}
	if err := checkTurnKey(b.IdempotencyKey); err != nil {
		return TurnConsumedBody{}, err
	}
	return b, nil
}

// TurnRequestID is the identity of a turn request: the conversation and the idempotency key. Two requests with the
// same key in the same conversation are the same request, so before either carries a consumed marker they carry the
// same ID. The result is the lower case hex hash of the canonical preimage.
func TurnRequestID(conversation, idempotencyKey string) (string, error) {
	if conversation == "" {
		return "", ErrTurnEnvelope
	}
	if err := checkTurnKey(idempotencyKey); err != nil {
		return "", err
	}
	raw, err := canon.Marshal(turnIDPreimage{Conversation: conversation, Key: idempotencyKey})
	if err != nil {
		return "", fmt.Errorf("convlog: turn request id: %w", err)
	}
	sum, err := canon.EntryHash(turnIDDomain, raw)
	if err != nil {
		return "", fmt.Errorf("convlog: turn request id: %w", err)
	}
	return hex.EncodeToString(sum[:]), nil
}

// TurnRequestInner builds the inner plaintext of a turn request: the canonical body is the inner body, so the author
// signs the request itself with the session key.
func TurnRequestInner(author string, sessionPub []byte, claimedMs int64, body TurnRequestBody) (Inner, error) {
	raw, err := EncodeTurnRequest(body)
	if err != nil {
		return Inner{}, err
	}
	return Inner{
		V:          InnerVersion,
		Author:     author,
		SessionPub: append([]byte(nil), sessionPub...),
		ClaimedMs:  claimedMs,
		Body:       raw,
	}, nil
}

// SignTurnRequest signs a turn request inner plaintext with the author's session key. It is SignInner: this file
// writes no second signer.
func SignTurnRequest(in Inner, sessionPriv ed25519.PrivateKey) (Signature, error) {
	return SignInner(in, sessionPriv)
}

// VerifyTurnRequest checks a turn request inner signature against the session certificate the authority projection
// holds. It is VerifyInnerFor: this file writes no second verifier.
func VerifyTurnRequest(auth InnerAuthority, in Inner, sig Signature) error {
	return VerifyInnerFor(auth, in, sig)
}

// SealTurnRequest seals a turn request inner plaintext and its session signature under one epoch key. It is
// SealContent: the envelope is signed separately by the epoch key.
func SealTurnRequest(epoch uint64, key [contentcrypto.KeySize]byte, nonce [contentcrypto.NonceSize]byte, in Inner, sig Signature, aad []byte) (SealedContent, error) {
	return SealContent(epoch, key, nonce, in, sig, aad)
}

// OpenTurnRequest opens a sealed turn request and returns its body.
func OpenTurnRequest(key [contentcrypto.KeySize]byte, commitment [contentcrypto.CommitmentSize]byte, nonce [contentcrypto.NonceSize]byte, ct, aad []byte) (TurnRequestBody, error) {
	in, _, err := OpenInner(key, commitment, nonce, ct, aad)
	if err != nil {
		return TurnRequestBody{}, err
	}
	return DecodeTurnRequest(in.Body)
}

// TurnRequestEntry builds the envelope of a turn request entry. The caller signs the envelope with the epoch key
// through SignEd25519 and appends it to the log; the session signature over the same body is made with
// SignTurnRequest and travels with the entry.
func TurnRequestEntry(conversation, epoch string, signer Signer, signerSeq uint64, parents []string, authorityHead string, body TurnRequestBody) (Entry, error) {
	raw, err := EncodeTurnRequest(body)
	if err != nil {
		return Entry{}, err
	}
	return turnEntry(KindTurnRequest, conversation, epoch, signer, signerSeq, parents, authorityHead, raw)
}

// TurnConsumedEntry builds the envelope of the marker a node writes after it ran a request. It names the request
// entry hash and the key that request carried.
func TurnConsumedEntry(conversation, epoch string, signer Signer, signerSeq uint64, parents []string, authorityHead string, requestHash, idempotencyKey string) (Entry, error) {
	raw, err := EncodeTurnConsumed(TurnConsumedBody{RequestHash: requestHash, IdempotencyKey: idempotencyKey})
	if err != nil {
		return Entry{}, err
	}
	return turnEntry(KindTurnConsumed, conversation, epoch, signer, signerSeq, parents, authorityHead, raw)
}

// TurnEntryBody reads the body of a turn entry: a turn request body for KindTurnRequest, a turn consumed body for
// KindTurnConsumed. It refuses any other kind.
func TurnEntryBody(e Entry) (json.RawMessage, error) {
	switch e.Kind {
	case KindTurnRequest:
		if _, err := DecodeTurnRequest(e.Body); err != nil {
			return nil, err
		}
	case KindTurnConsumed:
		if _, err := DecodeTurnConsumed(e.Body); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: kind %q is not a turn kind", ErrKind, e.Kind)
	}
	return append(json.RawMessage(nil), e.Body...), nil
}

func turnEntry(kind, conversation, epoch string, signer Signer, signerSeq uint64, parents []string, authorityHead string, body []byte) (Entry, error) {
	if conversation == "" || epoch == "" {
		return Entry{}, ErrTurnEnvelope
	}
	if signer.ID == "" || (signer.Kind != SignerEpoch && signer.Kind != SignerNode && signer.Kind != SignerSession) {
		return Entry{}, ErrSignerKind
	}
	if signerSeq == 0 {
		return Entry{}, ErrBadSeq
	}
	if len(parents) == 0 {
		return Entry{}, ErrNoParents
	}
	seen := make(map[string]bool, len(parents))
	for _, p := range parents {
		if p == "" || seen[p] {
			return Entry{}, ErrBadParents
		}
		seen[p] = true
	}
	return Entry{
		V:             Version,
		Kind:          kind,
		Conversation:  conversation,
		Epoch:         epoch,
		Signer:        signer,
		SignerSeq:     signerSeq,
		Parents:       append([]string(nil), parents...),
		AuthorityHead: authorityHead,
		Body:          append(json.RawMessage(nil), body...),
		Signatures:    []Signature{},
	}, nil
}

func checkTurnKey(key string) error {
	if key == "" {
		return ErrTurnKeyEmpty
	}
	if len(key) > MaxTurnKeyLen {
		return ErrTurnKeyTooLong
	}
	return nil
}

// decodeStrict reads one canonical JSON object into out and refuses any field out does not declare.
func decodeStrict(raw []byte, out any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty body")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing bytes after the body")
	}
	return nil
}
