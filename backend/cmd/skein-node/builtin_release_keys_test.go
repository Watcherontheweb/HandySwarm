package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/update"
)

func TestBuiltinReleaseKeysFreshInstall(t *testing.T) {
	state := t.TempDir()
	ks, err := readUpdateReleaseKeys(state)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Ay1Wq7BgF6gHnbvblnmNMdCfYzPH9TbKtlKWywesx4M",
		"a6t1nAQBRYogRf7mLBppqhBExo1HZ92g4qcitWPxJgY",
		"IFQuxSONWUcAxGjZlq3DHdBH3usPpWhVuGetevesaXM",
	}
	got := []string{}
	for _, k := range ks.Keys {
		got = append(got, base64.RawURLEncoding.EncodeToString(k))
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fresh install keys = %v, want %v", got, want)
	}
	if _, err := os.Stat(filepath.Join(state, "release-keys.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh install should not create a key file: %v", err)
	}
}

func TestBuiltinReleaseKeysVerification(t *testing.T) {
	saved := builtinUpdateReleaseKeys
	t.Cleanup(func() { builtinUpdateReleaseKeys = saved })
	var priv []ed25519.PrivateKey
	var encoded []string
	for i := 0; i < 4; i++ {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv = append(priv, key)
		encoded = append(encoded, base64.RawURLEncoding.EncodeToString(pub))
	}
	copy(builtinUpdateReleaseKeys[:], encoded[:3])
	state := t.TempDir()
	ks, err := readUpdateReleaseKeys(state)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if base64.RawURLEncoding.EncodeToString(ks.Keys[i]) != encoded[i] {
			t.Fatal("test key was not loaded through the built-in path")
		}
	}
	artifact := []byte("throwaway release artifact")
	sum := sha256.Sum256(artifact)
	p := update.Payload{AppID: "handyswarm", Version: "0.1.0-alpha", OS: "linux", Arch: "amd64", SHA256: hex.EncodeToString(sum[:])}
	canonical, err := canon.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	pre := append(append([]byte("handyswarm-release-v1"), 0), canonical...)
	sign := func(key, index int) update.Signature {
		return update.Signature{KeyIndex: index, Sig: ed25519.Sign(priv[key], pre)}
	}
	verify := func(set update.KeySet, sigs ...update.Signature) error {
		return update.Verify(set, p, sigs, bytes.NewReader(artifact), update.Platform{OS: "linux", Arch: "amd64"}, "")
	}
	if err := verify(ks, sign(0, 0), sign(2, 2)); err != nil {
		t.Fatalf("two valid signatures: %v", err)
	}
	fail := map[string][]update.Signature{
		"none":                nil,
		"one":                 {sign(0, 0)},
		"duplicate":           {sign(0, 0), sign(0, 0)},
		"unknown index":       {sign(0, 0), sign(3, 3)},
		"unknown key at slot": {sign(0, 0), sign(3, 1)},
		"only unknown key":    {sign(3, 0), sign(3, 1)},
	}
	for name, sigs := range fail {
		if err := verify(ks, sigs...); err == nil {
			t.Errorf("%s: release was accepted", name)
		}
	}

	builtinUpdateReleaseKeys = saved
	shipped, err := readUpdateReleaseKeys(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(shipped, sign(0, 0), sign(1, 1)); err == nil {
		t.Fatal("shipped keys accepted unknown signers")
	}

	file := filepath.Join(state, "release-keys.json")
	override, _ := json.Marshal(encoded[:3])
	if err := os.WriteFile(file, override, 0o600); err != nil {
		t.Fatal(err)
	}
	over, err := readUpdateReleaseKeys(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(over, sign(0, 0), sign(1, 1)); err != nil {
		t.Fatalf("state override: %v", err)
	}
	if err := os.WriteFile(file, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUpdateReleaseKeys(state); err == nil {
		t.Fatal("malformed override must be refused")
	}
}
