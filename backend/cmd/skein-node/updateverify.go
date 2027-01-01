package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"skeinworks/shim/internal/node/update"
)

// Read-only verification against the keys compiled into this build.
func runUpdateVerify(args []string) int {
	var artifactPath, releasePath string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-artifact", "--artifact":
			if i+1 >= len(args) {
				fmt.Fprintln(updateErr, "missing value for -artifact")
				return 1
			}
			i++
			artifactPath = args[i]
		case "-release", "--release":
			if i+1 >= len(args) {
				fmt.Fprintln(updateErr, "missing value for -release")
				return 1
			}
			i++
			releasePath = args[i]
		default:
			if len(args[i]) > 0 && args[i][0] == '-' {
				fmt.Fprintf(updateErr, "unknown flag: %s\n", args[i])
				return 1
			}
			fmt.Fprintf(updateErr, "unexpected argument: %s\n", args[i])
			return 1
		}
	}
	if artifactPath == "" {
		fmt.Fprintln(updateErr, "missing required flag -artifact")
		return 1
	}
	if releasePath == "" {
		fmt.Fprintln(updateErr, "missing required flag -release")
		return 1
	}

	data, err := os.ReadFile(releasePath)
	if err != nil {
		fmt.Fprintln(updateErr, err)
		return 1
	}
	var rf updateReleaseFile
	if err := json.Unmarshal(data, &rf); err != nil {
		fmt.Fprintln(updateErr, err)
		return 1
	}

	artifactFile, err := os.Open(artifactPath)
	if err != nil {
		fmt.Fprintln(updateErr, err)
		return 1
	}
	defer artifactFile.Close()

	if len(builtinUpdateReleaseKeys) != 3 {
		fmt.Fprintln(updateErr, "expected exactly 3 builtin update release keys")
		return 1
	}
	var pubKeys [3]ed25519.PublicKey
	for i, encoded := range builtinUpdateReleaseKeys {
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			fmt.Fprintln(updateErr, err)
			return 1
		}
		if len(decoded) != ed25519.PublicKeySize {
			fmt.Fprintln(updateErr, "invalid builtin update release key length")
			return 1
		}
		pubKeys[i] = ed25519.PublicKey(decoded)
	}
	keys := update.KeySet{Keys: pubKeys}

	if rf.Payload.AppID != "handyswarm" {
		fmt.Fprintln(updateErr, "unexpected app_id")
		return 1
	}
	if len(rf.Signatures) < 2 {
		fmt.Fprintln(updateErr, "at least two signatures required")
		return 1
	}

	payloadMap := map[string]string{
		"app_id":  rf.Payload.AppID,
		"arch":    rf.Payload.Arch,
		"os":      rf.Payload.OS,
		"sha256":  rf.Payload.SHA256,
		"version": rf.Payload.Version,
	}
	canonical, err := json.Marshal(payloadMap)
	if err != nil {
		fmt.Fprintln(updateErr, err)
		return 1
	}
	signed := make([]byte, 0, len("handyswarm-release-v1")+1+len(canonical))
	signed = append(signed, []byte("handyswarm-release-v1")...)
	signed = append(signed, 0)
	signed = append(signed, canonical...)

	for _, sig := range rf.Signatures {
		keyID, sigBytes := sig.KeyIndex, sig.Sig
		if keyID < 0 || keyID >= len(pubKeys) {
			fmt.Fprintln(updateErr, "signature key id out of range")
			return 1
		}
		if !ed25519.Verify(pubKeys[keyID], signed, sigBytes) {
			fmt.Fprintln(updateErr, "signature verification failed")
			return 1
		}
	}

	if err := update.Verify(keys, rf.Payload, rf.Signatures, artifactFile, update.Platform{OS: rf.Payload.OS, Arch: rf.Payload.Arch}, ""); err != nil {
		fmt.Fprintln(updateErr, err)
		return 1
	}

	fmt.Fprintln(updateStdout, "PASS")
	return 0
}
