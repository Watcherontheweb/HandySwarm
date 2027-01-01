package server

import (
	"context"
	"errors"
)

// The node side of passkey sign-in (plan 3.6), as the GUI backend sees it. Everything the node decides (certificate
// checks, nonces, session limits, replacement, revocation) stays behind PasskeyNode; the GUI's sessions table is a
// non-authoritative cache of what the node allowed. The socket client that implements it is G2-45.

// VerifiedCert is a session certificate the node has verified.
type VerifiedCert struct {
	Principal    string
	SessionPub   []byte // raw 32-byte Ed25519 public key
	Node         string
	ClientNode   string
	DeviceID     string
	SharedDevice bool
	IssuedAtMs   int64
	EndsAtMs     int64 // personal-device hard end; 0 = none
	IdleLimitMs  int64 // shared-device idle limit; 0 = none
	Scope        []string
}

// SignInState is where a passkey sign-in stands at the node.
type SignInState string

// The sign-in states.
const (
	SignInPending SignInState = "pending"
	SignInDone    SignInState = "done"
	SignInRefused SignInState = "refused"
	SignInExpired SignInState = "expired"
)

// SignInResult is the node's answer about one sign-in. Cert is set only when State is SignInDone.
type SignInResult struct {
	State SignInState
	Cert  VerifiedCert
}

// SessionCertVerifier is how the GUI learns what became of a sign-in. Sessions are created only from a certificate
// it reports done. G2-39 uses this type; it does not redefine it.
type SessionCertVerifier interface {
	SignInResult(ctx context.Context, requestID, clientNode string) (SignInResult, error)
}

// SessionStatus is the node's view of a session. Ended is final.
type SessionStatus struct {
	Ended  bool
	Reason string
}

// SignInOpen is what the GUI backend tells the node when it opens a sign-in.
type SignInOpen struct {
	SessionPub      []byte // raw 32-byte Ed25519 public key
	ClientNode      string // from the tailnet peer identity only
	BrowserInstance string
	// Tier is the device tier the user picked on the GUI before sign-in: "personal" or "shared" (the GUI defaults to
	// shared). The node checks it against the device registration under G2-22's rules and refuses a mismatch with
	// ErrTierMismatch; the certificate it builds carries the checked tier.
	Tier string
	// GUIOrigin is the exact origin of the GUI page (scheme://host[:port]), taken from the request's checked Origin
	// header. The signing page posts the certificate back to its opener with this as postMessage's targetOrigin.
	GUIOrigin string
}

// SignInTicket is the node's answer to OpenSignIn.
type SignInTicket struct {
	SigningHost, RequestID, Nonce string
}

// Device tiers the GUI may ask for.
const (
	TierPersonal = "personal"
	TierShared   = "shared"
)

// ErrTierMismatch is returned (wrapped is fine) by PasskeyNode.OpenSignIn when the tier the user picked does not match
// the device's registration (G2-22). The GUI answers 403 with code "tier_mismatch".
var ErrTierMismatch = errors.New("server: device tier does not match the registration")

// ErrPoPRefused is returned (wrapped is fine) by PasskeyNode.VerifyPoP when the proof itself is wrong: unknown, used
// or foreign nonce, or a bad signature. Any other VerifyPoP error is a node failure and answers 503.
var ErrPoPRefused = errors.New("server: proof of possession refused")

// ErrSessionGone is returned (wrapped is fine) by PasskeyNode.IssueNonce and VerifyPoP when the node says the session is
// over: it has no such session (it restarted) or has ended it. The GUI treats it as an ended session: it removes the
// row and sends the browser to sign in. Touch and Heartbeat say the same with Ended, and End treats it as done.
var ErrSessionGone = errors.New("server: the node has no live session")

// PasskeyNode is the node half of passkey sign-in and session life.
type PasskeyNode interface {
	SessionCertVerifier
	// OpenSignIn opens a session-certificate request for a browser on o.ClientNode, after checking o.Tier.
	OpenSignIn(ctx context.Context, o SignInOpen) (SignInTicket, error)
	// CompleteSignIn checks the certificate the signing page handed back to the GUI by postMessage: it must be
	// byte-identical to the one the node built and countersigned for requestID, for clientNode, with a verified
	// passkey assertion. The answer is the same as SignInResult's.
	CompleteSignIn(ctx context.Context, requestID, clientNode string, cert []byte) (SignInResult, error)
	// BeginSession records the GUI session for a done sign-in and returns the GUI session ids it ended by
	// same-browser-instance replacement (an end, never a rotation).
	BeginSession(ctx context.Context, requestID, sessionID, browserInstance string) (replaced []string, err error)
	// IssueNonce returns a single-use proof-of-possession nonce for a session.
	IssueNonce(ctx context.Context, sessionID string) (string, error)
	// VerifyPoP checks a proof over the labelled bytes ("skein-pop-v1" | nonce | method | target) and spends the
	// nonce. method/target are G2-27's labels: the HTTP method and URL path; ("GET", "ws/connect") at websocket
	// connect; ("FRAME", "frame/<type>") for a state-changing frame.
	VerifyPoP(ctx context.Context, sessionID string, nonce, method, target string, sig []byte) error
	// Touch is called once per authenticated user request, after its proof.
	Touch(ctx context.Context, sessionID string) (SessionStatus, error)
	// Heartbeat is the open socket's re-check. It never extends anything.
	Heartbeat(ctx context.Context, sessionID string) (SessionStatus, error)
	// End is sign-out.
	End(ctx context.Context, sessionID string) error
	// Reload reports a page load that lost the session key: a shared-device session ends, a personal one does not.
	Reload(ctx context.Context, sessionID string) (ended bool, err error)
}
