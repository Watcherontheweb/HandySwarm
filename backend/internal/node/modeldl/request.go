package modeldl

// This file holds the model request record shared by core recommendations,
// apps and the community app. Every field is untrusted plain text: control
// characters are stripped on entry and Render returns a plain-text view with
// no markup. Nothing approves a request by timer, agent or server: only a
// passkey-approved signed admin approval bound to the exact request hash lifts
// the default deny.
//
// The G8-08 approval gate types in approval.go (Request, Approval,
// RequestHash, Allowed, Gate) already own those names in this package, so the
// record defined here is named ModelRequest and its approval ModelApproval.
// Approve binds a ModelApproval to the exact ModelRequest hash; no timer,
// agent or server can produce one.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// ModelRequest is one model download request.
type ModelRequest struct {
	Name       string
	SizeBytes  int64
	SourceURL  string
	Licence    string
	SHA256     string
	Requester  string
	Unverified bool
}

// ModelApproval is a passkey-approved signed admin approval bound to one
// model request hash.
type ModelApproval struct {
	RequestHash string
	Admin       string
	Passkey     bool
	Signature   []byte
}

var (
	ErrModelEmptyName    = errors.New("modeldl: request name is empty")
	ErrModelSize         = errors.New("modeldl: request size must be greater than zero")
	ErrModelSource       = errors.New("modeldl: request source must be an https or magnet URL")
	ErrModelHash         = errors.New("modeldl: request hash must be 64 hex characters, or empty with Unverified")
	ErrModelLicence      = errors.New("modeldl: request licence is empty")
	ErrModelNoApproval   = errors.New("modeldl: approval is missing")
	ErrModelHashMismatch = errors.New("modeldl: approval is not bound to this request")
	ErrModelNotPasskey   = errors.New("modeldl: approval was not made with a passkey")
	ErrModelNoAdmin      = errors.New("modeldl: approval has no admin")
	ErrModelUnsigned     = errors.New("modeldl: approval is not signed")
	ErrModelBadSignature = errors.New("modeldl: approval signature is not valid")
)

// modelOpenLicences is the fixed small list of open licences that draw no
// warning.
var modelOpenLicences = map[string]bool{
	"apache-2.0":   true,
	"mit":          true,
	"bsd-3-clause": true,
	"bsd-2-clause": true,
	"mpl-2.0":      true,
	"cc-by-4.0":    true,
}

// NewRequest validates every field, strips control characters and normalises
// the record. It refuses an empty name, a size that is not greater than zero,
// a source URL that is not https or magnet, a hash that is not 64 hex
// characters unless it is empty with Unverified set, and an empty licence.
func NewRequest(r ModelRequest) (ModelRequest, error) {
	out := ModelRequest{
		Name:       modelStripControl(r.Name),
		SizeBytes:  r.SizeBytes,
		SourceURL:  modelStripControl(r.SourceURL),
		Licence:    modelStripControl(r.Licence),
		SHA256:     strings.ToLower(modelStripControl(r.SHA256)),
		Requester:  modelStripControl(r.Requester),
		Unverified: r.Unverified,
	}
	if out.Name == "" {
		return ModelRequest{}, ErrModelEmptyName
	}
	if out.SizeBytes <= 0 {
		return ModelRequest{}, ErrModelSize
	}
	if !modelValidSourceURL(out.SourceURL) {
		return ModelRequest{}, ErrModelSource
	}
	if out.SHA256 == "" {
		if !out.Unverified {
			return ModelRequest{}, ErrModelHash
		}
		out.Unverified = true
	} else {
		if !modelValidHash(out.SHA256) {
			return ModelRequest{}, ErrModelHash
		}
		out.Unverified = false
	}
	if out.Licence == "" {
		return ModelRequest{}, ErrModelLicence
	}
	return out, nil
}

// ModelRequestHash returns the hex sha-256 of the canonical request bytes. An
// approval must be bound to this exact hash.
func ModelRequestHash(req ModelRequest) (string, error) {
	h := sha256.Sum256([]byte(fmt.Sprintf(
		"skein-model-request-v1\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s\x00%t",
		req.Name, req.SizeBytes, req.SourceURL, req.Licence, req.SHA256, req.Requester, req.Unverified,
	)))
	return hex.EncodeToString(h[:]), nil
}

// ModelApprovalPreimage returns the bytes an admin signs to approve a request.
func ModelApprovalPreimage(a ModelApproval) []byte {
	return []byte("skein-model-request-approval-v1\x00" + a.RequestHash + "\x00" + a.Admin)
}

// Approve succeeds only with a passkey-approved signed admin approval bound to
// the exact request hash. Nothing else approves: no timer, no agent, no server.
func Approve(req ModelRequest, approval *ModelApproval) error {
	if approval == nil {
		return ErrModelNoApproval
	}
	hash, err := ModelRequestHash(req)
	if err != nil {
		return err
	}
	if approval.RequestHash != hash {
		return ErrModelHashMismatch
	}
	if !approval.Passkey {
		return ErrModelNotPasskey
	}
	if strings.TrimSpace(approval.Admin) == "" {
		return ErrModelNoAdmin
	}
	if len(approval.Signature) != ed25519.SignatureSize {
		return ErrModelUnsigned
	}
	return nil
}

// ApproveWith is Approve plus an Ed25519 signature check against the admin key.
func ApproveWith(req ModelRequest, approval *ModelApproval, adminPub ed25519.PublicKey) error {
	if err := Approve(req, approval); err != nil {
		return err
	}
	if !ed25519.Verify(adminPub, ModelApprovalPreimage(*approval), approval.Signature) {
		return ErrModelBadSignature
	}
	return nil
}

// LicenceWarning returns a warning for unknown or non-open licences, and an
// empty string for the fixed open list.
func LicenceWarning(licence string) string {
	l := strings.ToLower(strings.TrimSpace(modelStripControl(licence)))
	if modelOpenLicences[l] {
		return ""
	}
	return "Licence " + l + " is not on the open list; review it before downloading."
}

// Render returns a plain-text view of the request with no markup.
func Render(req ModelRequest) string {
	var b strings.Builder
	b.WriteString("Model request\n")
	b.WriteString("Name: " + modelStripControl(req.Name) + "\n")
	b.WriteString(fmt.Sprintf("Size: %d bytes\n", req.SizeBytes))
	b.WriteString("Source: " + modelStripControl(req.SourceURL) + "\n")
	b.WriteString("Licence: " + modelStripControl(req.Licence) + "\n")
	b.WriteString("SHA256: " + modelStripControl(req.SHA256) + "\n")
	b.WriteString("Requester: " + modelStripControl(req.Requester) + "\n")
	if req.Unverified {
		b.WriteString("Unverified: yes\n")
	}
	return b.String()
}

func modelStripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func modelValidSourceURL(u string) bool {
	if strings.HasPrefix(u, "https://") {
		return len(strings.TrimPrefix(u, "https://")) > 0
	}
	if strings.HasPrefix(u, "magnet:") {
		return len(u) > len("magnet:")
	}
	return false
}

func modelValidHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
