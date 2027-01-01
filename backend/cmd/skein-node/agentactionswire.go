package main

import (
	"bytes"
	"net/http/httptest"
)

// callNodeAsUser lets agent actions (chat requests to read or change settings)
// call node API routes as the signed-in person, through the same bridge the browser uses.
func (p *nodeProc) callNodeAsUser(userID, method, nodePath string, body []byte) (int, []byte) {
	return p.callNodeSessionAsUser(userID, "", method, nodePath, body)
}

func (p *nodeProc) callNodeSessionAsUser(userID, sessionID, method, nodePath string, body []byte) (int, []byte) {
	req := httptest.NewRequest(method, nodePath, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	p.guiNodeBridge(rec, req, userID, sessionID, req.URL.Path)
	return rec.Code, rec.Body.Bytes()
}
