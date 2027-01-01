package fold_test

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
)

// deviceLog is genesis, the owner's second passkey (added) and its approval.
func deviceLog(t *testing.T, approve bool) (entry.Entry, entry.Entry, []entry.Entry) {
	t.Helper()
	g := genesisEntry(t)
	add := signed(t, "cred-owner-2", 1, KindCredentialAdd, CredentialAddBody{
		Principal: ownerID, CredentialID: "cred-owner-2", PubCOSE: []byte{3}, Alg: -7, Device: "d2", AuthorPendingSeq: 1,
	}, g)
	log := []entry.Entry{g, add}
	last := add
	if approve {
		last = signed(t, ownerCred, 2, KindCredentialApprove, TargetBody{Target: h(t, add)}, add)
		log = append(log, last)
	}
	return g, last, log
}

func register(t *testing.T, cred string, seq uint64, parent entry.Entry) entry.Entry {
	return signed(t, cred, seq, KindDeviceRegister, DeviceRegisterBody{Node: "node-r", Tag: "shared", Principal: ownerID}, parent)
}

func TestG2FoldDeviceSigner_ActiveCredentialRegisters(t *testing.T) {
	_, last, log := deviceLog(t, true)
	e := register(t, "cred-owner-2", 2, last)
	st := foldAll(t, append(log, e))
	if _, bad := st.Rejected[h(t, e)]; bad || st.Devices["node-r"] == nil {
		t.Fatalf("an active credential: %v", st.Rejected)
	}
}

func TestG2FoldDeviceSigner_PendingRevokedAndNonCredentialSignersRefused(t *testing.T) {
	// Pending signer.
	_, add, log := deviceLog(t, false)
	pend := register(t, "cred-owner-2", 2, add)
	if err := applyErr(t, log, pend); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("pending signer: want ErrNotAuthorized, got %v", err)
	}
	// Revoked signer.
	_, last, alog := deviceLog(t, true)
	rev := signed(t, ownerCred, 3, KindCredentialRevoke, TargetBody{Target: "cred-owner-2"}, last)
	alog = append(alog, rev)
	if err := applyErr(t, alog, register(t, "cred-owner-2", 2, rev)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("revoked signer: want ErrNotAuthorized, got %v", err)
	}
	// An unknown credential, and signers that are not credentials.
	g := genesisEntry(t)
	for name, e := range map[string]entry.Entry{
		"unknown credential": register(t, "cred-nobody", 2, g),
		"node signer": func() entry.Entry {
			e := register(t, ownerCred, 2, g)
			e.Signer = entry.Signer{Kind: entry.SignerNode, ID: keyHex(0x4e)}
			return e
		}(),
		"sheet signer": func() entry.Entry {
			e := register(t, ownerCred, 2, g)
			e.Signer = entry.Signer{Kind: entry.SignerSheet, ID: sheetSignerID()}
			return e
		}(),
		"session signer": func() entry.Entry {
			e := register(t, ownerCred, 2, g)
			e.Signer = entry.Signer{Kind: entry.SignerSession, ID: "sess-1"}
			return e
		}(),
	} {
		if err := applyErr(t, []entry.Entry{g}, e); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("%s: want ErrNotAuthorized, got %v", name, err)
		}
	}
}
