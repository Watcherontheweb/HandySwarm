// Package backup: pure backup verification. CheckBackup checks the age-format
// header shape of an encrypted backup file, then delegates the size, SHA-256
// and manifest signature checks to Verify (G6-01). Due and RestoreTestDue are
// advisory only: they report whether a periodic check is due and never block
// or unlock anything (R1). Nothing here reads a clock or sleeps.
package backup

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ageHeaderLine is the first line of every age-format file.
const ageHeaderLine = "age-encryption.org/v1"

// x25519StanzaPrefix marks an X25519 recipient stanza in the age header.
const x25519StanzaPrefix = "-> X25519 "

// headerMACPrefix marks the header MAC line that ends the age header.
const headerMACPrefix = "--- "

// CheckIntervalMs is one month: 30 days in milliseconds.
const CheckIntervalMs = int64(30 * 24 * 60 * 60 * 1000)

// RestoreTestIntervalMs is one year: 365 days in milliseconds.
const RestoreTestIntervalMs = int64(365 * 24 * 60 * 60 * 1000)

// Refusal reasons for the header shape. Compare with errors.Is.
var (
	// ErrBadHeader reports a file whose first line is not the age header line.
	ErrBadHeader = errors.New("backup: file is not an age-encryption.org/v1 file")
	// ErrNoX25519 reports an age header with no X25519 recipient stanza.
	ErrNoX25519 = errors.New("backup: age header has no X25519 stanza")
	// ErrNoHeaderMAC reports an age header with no MAC line.
	ErrNoHeaderMAC = errors.New("backup: age header has no MAC line")
)

// CheckBackup verifies one encrypted backup file. It refuses a file whose
// header is not age-format (first line "age-encryption.org/v1", at least one
// X25519 stanza, a header MAC line), then checks the file size and SHA-256
// and the manifest signature through Verify. It needs no key and no sheet:
// only the node public key the manifest names. CreatedMs is never consulted.
func CheckBackup(file io.Reader, m Manifest, nodeKey ed25519.PublicKey) error {
	data, err := io.ReadAll(file)
	if err != nil {
		return fmt.Errorf("backup: read backup file: %w", err)
	}
	if err := checkHeader(data); err != nil {
		return err
	}
	return Verify(m, nodeKey, bytes.NewReader(data))
}

// checkHeader checks the age-format header shape of data.
func checkHeader(data []byte) error {
	if len(data) == 0 {
		return ErrBadHeader
	}
	lines := strings.Split(string(data), "\n")
	if strings.TrimSuffix(lines[0], "\r") != ageHeaderLine {
		return ErrBadHeader
	}
	hasX25519 := false
	hasMAC := false
	for _, line := range lines[1:] {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, x25519StanzaPrefix) {
			hasX25519 = true
		}
		if strings.HasPrefix(line, headerMACPrefix) {
			hasMAC = true
		}
	}
	if !hasX25519 {
		return ErrNoX25519
	}
	if !hasMAC {
		return ErrNoHeaderMAC
	}
	return nil
}

// Due reports whether a monthly backup check is due: true once 30 days have
// passed since lastCheckMs, and always when lastCheckMs is 0 (never checked).
// A missed check only warns; Due never blocks or unlocks anything (R1).
func Due(lastCheckMs, nowMs int64) bool {
	return nowMs-lastCheckMs >= CheckIntervalMs
}

// RestoreTestDue reports whether the yearly restore-test offer is due: true
// once 365 days have passed since lastRestoreTestMs, and always when
// lastRestoreTestMs is 0. It is an offer only and never blocks anything.
func RestoreTestDue(lastRestoreTestMs, nowMs int64) bool {
	return nowMs-lastRestoreTestMs >= RestoreTestIntervalMs
}
