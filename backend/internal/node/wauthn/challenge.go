package wauthn

import "crypto/sha256"

// ChallengeType names what a challenge is for. The type is hashed into the challenge bytes, so a ceremony answered
// for one purpose can never verify as another: the authenticator signs the type along with the payload without
// either side having to remember to check a separate field.
type ChallengeType string

// The four challenge types of Gate 2.
const (
	// Register is a passkey registration for an ordinary enrolment.
	Register ChallengeType = "register"
	// EntrySign is a signature over an authority log entry hash.
	EntrySign ChallengeType = "entry-sign"
	// SessionCert is a session certificate request.
	SessionCert ChallengeType = "session-cert"
	// SheetRecoverRegister is a passkey registration made while recovering from the recovery sheet.
	SheetRecoverRegister ChallengeType = "sheet-recover-register"
)

// challengePrefix starts every challenge preimage. The version lets a later format never collide with this one.
const challengePrefix = "skein-chal-v1:"

// Challenge returns SHA-256("skein-chal-v1:" + type + 0x00 + payload). The 0x00 separates the type from the payload
// and cannot occur inside a type name, so no (type, payload) pair can be read as another.
func Challenge(t ChallengeType, payload []byte) []byte {
	h := sha256.New()
	h.Write([]byte(challengePrefix))
	h.Write([]byte(t))
	h.Write([]byte{0})
	h.Write(payload)
	return h.Sum(nil)
}
