package modeldl

import (
	"encoding/json"
	"errors"
	"testing"
)

type fakeScanner struct {
	res   ScanResult
	err   error
	calls int
}

func (f *fakeScanner) Scan(hash string) (ScanResult, error) {
	f.calls++
	return f.res, f.err
}

type fakeJournal struct {
	entries []JournalEntry
}

func (f *fakeJournal) Append(e JournalEntry) error {
	f.entries = append(f.entries, e)
	return nil
}

func signedImportReq(hash string) ImportRequest {
	return ImportRequest{Signed: true, Signer: "owner-1", Hash: hash}
}

func TestG3Modeldl_UnsignedRefused(t *testing.T) {
	j := &fakeJournal{}
	s := &fakeScanner{res: ScanResult{Format: "safetensors"}}

	req := ImportRequest{Hash: "hash-a"} // Signed false
	res, err := ImportLocal(req, s, j)
	if !errors.Is(err, ErrUnsigned) {
		t.Fatalf("err = %v, want ErrUnsigned", err)
	}
	if res.Outcome != ResultRefused {
		t.Fatalf("outcome = %q, want refused", res.Outcome)
	}
	if s.calls != 0 {
		t.Fatalf("scan ran %d times for an unsigned request, want 0", s.calls)
	}

	j2 := &fakeJournal{}
	req2 := ImportRequest{Signed: true, Signer: "", Hash: "hash-a"}
	res2, err2 := ImportLocal(req2, s, j2)
	if !errors.Is(err2, ErrUnsigned) {
		t.Fatalf("err = %v, want ErrUnsigned for empty signer", err2)
	}
	if res2.Outcome != ResultRefused {
		t.Fatalf("outcome = %q, want refused", res2.Outcome)
	}

	if len(j.entries) != 1 || j.entries[0].Outcome != string(ResultRefused) {
		t.Fatalf("journal = %+v, want one refused entry", j.entries)
	}
	if len(j2.entries) != 1 || j2.entries[0].Outcome != string(ResultRefused) {
		t.Fatalf("journal = %+v, want one refused entry", j2.entries)
	}
}

func TestG3Modeldl_ScanFailQuarantines(t *testing.T) {
	j := &fakeJournal{}
	s := &fakeScanner{err: errors.New("scan failed")}

	res, err := ImportLocal(signedImportReq("hash-b"), s, j)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if res.Outcome != ResultQuarantined {
		t.Fatalf("outcome = %q, want quarantined", res.Outcome)
	}
	if res.InCatalog {
		t.Fatal("quarantined file reported as in catalog")
	}
	if s.calls != 1 {
		t.Fatalf("scan calls = %d, want 1", s.calls)
	}
	if len(j.entries) != 1 {
		t.Fatalf("journal entries = %d, want 1", len(j.entries))
	}
	e := j.entries[0]
	if e.Action != ActionModelImport || e.Hash != "hash-b" || e.Outcome != string(ResultQuarantined) {
		t.Fatalf("journal entry = %+v, want {model_import hash-b quarantined}", e)
	}
}

func TestG3Modeldl_PickleRefused(t *testing.T) {
	j := &fakeJournal{}
	s := &fakeScanner{res: ScanResult{Format: FormatPickle}}

	res, err := ImportLocal(signedImportReq("hash-c"), s, j)
	if !errors.Is(err, ErrPickle) {
		t.Fatalf("err = %v, want ErrPickle", err)
	}
	if res.Outcome != ResultRefused {
		t.Fatalf("outcome = %q, want refused", res.Outcome)
	}
	if len(j.entries) != 1 || j.entries[0].Outcome != string(ResultRefused) {
		t.Fatalf("journal = %+v, want one refused entry", j.entries)
	}
}

func TestG3Modeldl_PickleAllowedOnlyForApprovedHash(t *testing.T) {
	s := &fakeScanner{res: ScanResult{Format: FormatPickle}}

	// Approval recorded against a different hash must not count.
	j1 := &fakeJournal{}
	req := signedImportReq("hash-d")
	req.PickleApproved = map[string]bool{"hash-other": true}
	res, err := ImportLocal(req, s, j1)
	if !errors.Is(err, ErrPickle) {
		t.Fatalf("err = %v, want ErrPickle for an approval on another hash", err)
	}
	if res.Outcome != ResultRefused {
		t.Fatalf("outcome = %q, want refused", res.Outcome)
	}

	// Approval for the exact hash is accepted.
	j2 := &fakeJournal{}
	req2 := signedImportReq("hash-d")
	req2.PickleApproved = map[string]bool{"hash-d": true}
	res2, err2 := ImportLocal(req2, s, j2)
	if err2 != nil {
		t.Fatalf("err = %v, want nil", err2)
	}
	if res2.Outcome != ResultAccepted {
		t.Fatalf("outcome = %q, want accepted", res2.Outcome)
	}
	if len(j2.entries) != 1 || j2.entries[0].Outcome != string(ResultAccepted) {
		t.Fatalf("journal = %+v, want one accepted entry", j2.entries)
	}
}

func TestG3Modeldl_AcceptedNotInCatalog(t *testing.T) {
	j := &fakeJournal{}
	s := &fakeScanner{res: ScanResult{Format: "safetensors"}}

	res, err := ImportLocal(signedImportReq("hash-e"), s, j)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if res.Outcome != ResultAccepted {
		t.Fatalf("outcome = %q, want accepted", res.Outcome)
	}
	if res.InCatalog {
		t.Fatal("imported model reported as added to the approved catalog")
	}
	if res.Note == "" {
		t.Fatal("accepted result must say the model is not in the catalog")
	}
}

func TestG3Modeldl_JournalEntryPerOutcomeWithoutPaths(t *testing.T) {
	cases := []struct {
		name    string
		scan    *fakeScanner
		req     ImportRequest
		outcome Result
	}{
		{"accepted", &fakeScanner{res: ScanResult{Format: "safetensors"}}, signedImportReq("hash-f"), ResultAccepted},
		{"refused", &fakeScanner{res: ScanResult{Format: FormatPickle}}, signedImportReq("hash-g"), ResultRefused},
		{"quarantined", &fakeScanner{err: errors.New("scan failed")}, signedImportReq("hash-h"), ResultQuarantined},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := &fakeJournal{}
			res, _ := ImportLocal(tc.req, tc.scan, j)
			if res.Outcome != tc.outcome {
				t.Fatalf("outcome = %q, want %q", res.Outcome, tc.outcome)
			}
			if len(j.entries) != 1 {
				t.Fatalf("journal entries = %d, want exactly 1", len(j.entries))
			}
			e := j.entries[0]
			if e.Action != ActionModelImport {
				t.Fatalf("action = %q, want %q", e.Action, ActionModelImport)
			}
			if e.Hash != tc.req.Hash {
				t.Fatalf("hash = %q, want %q", e.Hash, tc.req.Hash)
			}
			if e.Outcome != string(tc.outcome) {
				t.Fatalf("outcome = %q, want %q", e.Outcome, tc.outcome)
			}
			raw, err := json.Marshal(e)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if len(fields) != 3 {
				t.Fatalf("journal entry has %d fields, want exactly action, hash, outcome: %s", len(fields), raw)
			}
			for _, key := range []string{"action", "hash", "outcome"} {
				if _, ok := fields[key]; !ok {
					t.Fatalf("journal entry is missing field %q: %s", key, raw)
				}
			}
		})
	}
}
