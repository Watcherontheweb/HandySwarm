package model

import "strings"

// Job note codes. The server stores English notes; copies sent to the interface
// also carry a stable code (and any names or details) so each language can show
// its own sentence instead of the stored English.
const (
	NoteNoModel          = "no_model"
	NoteNoEngine         = "no_engine"
	NoteEngineUnreach    = "engine_unreachable"
	NoteEngineLost       = "engine_lost"
	NoteEmptyResponse    = "empty_response"
	NoteWorkerRefused    = "worker_refused"
	NoteStreamEnded      = "stream_ended"
	NoteRestarted        = "restarted"
	NoteSpendKid         = "spend_kid"
	NoteSpendAccount     = "spend_account"
	NoteSkeindMalformed  = "skeind_malformed"
	NoteSkeindTimeout    = "skeind_timeout"
	NoteMaxDuration      = "max_duration"
	NoteEncodeFailed     = "encode_failed"
	NoteCanceled         = "canceled"
	NoteCanceledBy       = "canceled_by"
	NoteApprovedBy       = "approved_by"
	NoteDeniedBy         = "denied_by"
	NoteWaitingFor       = "waiting_for"
	NoteGuardrailsRefuse = "guardrails_refused"
	NoteFailedDetail     = "failed_detail"
)

func cut(s, prefix, suffix string) (string, bool) {
	if strings.HasPrefix(s, prefix) && strings.HasSuffix(s, suffix) && len(s) >= len(prefix)+len(suffix) {
		return s[len(prefix) : len(s)-len(suffix)], true
	}
	return "", false
}

// NoteReason classifies a stored job note into a code and its arguments.
func NoteReason(note, status, phase string) (string, map[string]string) {
	n := strings.TrimSpace(note)
	if n == "" {
		return "", nil
	}
	switch n {
	case "No AI model is running on this computer or any paired device right now. Load a model in Model Library or connect a cloud provider to chat.":
		return NoteNoModel, nil
	case "No local inference engine is configured yet. Open Setup Wizard or Model Library to connect a local model server.":
		return NoteNoEngine, nil
	case "Worker stream ended without a result":
		return NoteStreamEnded, nil
	case "interrupted by a server restart (not re-run automatically)", "interrupted by a server restart":
		return NoteRestarted, nil
	case "This reply would use a paid AI service, and this Kid account is not allowed to spend credits. A parent or guardian can allow Spend Credits or switch to a free local model.":
		return NoteSpendKid, nil
	case "This reply would use a paid AI service, and your account does not have Spend Credits. An administrator can grant Spend Credits or switch to a free local model.":
		return NoteSpendAccount, nil
	case "skeind sent a malformed event":
		return NoteSkeindMalformed, nil
	case "job exceeded the maximum duration":
		return NoteMaxDuration, nil
	case "failed to encode chat request":
		return NoteEncodeFailed, nil
	case "Canceled", "Canceled.":
		return NoteCanceled, nil
	}
	if v, ok := cut(n, "I couldn't reach your local model engine at ", " right now. Make sure your local inference server is running and try again."); ok {
		return NoteEngineUnreach, map[string]string{"endpoint": v}
	}
	if v, ok := cut(n, "Lost connection to the local model engine at ", " while generating a reply."); ok {
		return NoteEngineLost, map[string]string{"endpoint": v}
	}
	if v, ok := cut(n, "The local model (", ") returned an empty response. Try sending your message again."); ok {
		return NoteEmptyResponse, map[string]string{"model": v}
	}
	if strings.HasPrefix(n, "Worker refused the job: ") {
		return NoteWorkerRefused, map[string]string{"detail": strings.TrimPrefix(n, "Worker refused the job: ")}
	}
	if v, ok := cut(n, "skeind sent nothing for ", ": worker timed out"); ok {
		return NoteSkeindTimeout, map[string]string{"duration": v}
	}
	if v, ok := cut(n, "Canceled by ", " before it ran"); ok {
		return NoteCanceledBy, map[string]string{"name": v}
	}
	if strings.HasPrefix(n, "Approved by ") {
		return NoteApprovedBy, map[string]string{"name": strings.TrimPrefix(n, "Approved by ")}
	}
	if v, ok := cut(n, "Denied by ", "; it never ran"); ok {
		return NoteDeniedBy, map[string]string{"name": v}
	}
	if strings.HasPrefix(n, "Waiting for ") {
		rest := strings.TrimPrefix(n, "Waiting for ")
		if i := strings.Index(rest, ": "); i >= 0 {
			return NoteWaitingFor, map[string]string{"name": rest[:i], "detail": rest[i+2:]}
		}
		return NoteWaitingFor, map[string]string{"name": rest}
	}
	if phase == "refused by the guardrails" || status == "rejected" {
		return NoteGuardrailsRefuse, map[string]string{"detail": n}
	}
	if status == "failed" {
		return NoteFailedDetail, map[string]string{"detail": n}
	}
	return "", nil
}

func (j *Job) annotateNote() {
	j.NoteCode, j.NoteArgs = NoteReason(j.Note, j.Status, j.Phase)
}
