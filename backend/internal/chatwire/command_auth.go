package chatwire

import (
	"crypto/subtle"

	"skeinworks/shim/internal/node/chattools"
)

// verifyCommandAuth checks that a chattools authorization is valid and bound
// to this bot and these exact command arguments, by comparing its digest
// with one computed for this request.
func verifyCommandAuth(ws *chattools.Workspace, req chattools.RunCommandRequest, auth chattools.Authorization) error {
	if ws == nil || !auth.Valid() {
		return ErrNotAuthorized
	}
	want, err := chattools.AuthorizeRunCommand(ws.BotID(), req)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(auth.Digest()), []byte(want.Digest())) != 1 {
		return ErrNotAuthorized
	}
	return nil
}
