// Package wauthn holds the small in-house WebAuthn checks used by the node:
// strict clientDataJSON parsing, strict origin matching and the authenticator
// data flag rules. It does no CBOR and no signature verification.
package wauthn

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ClientData is the parsed clientDataJSON object of a WebAuthn ceremony.
type ClientData struct {
	// Type is the raw "type" value, for example "webauthn.get".
	Type string
	// Challenge is the raw, unpadded base64url "challenge" value.
	Challenge string
	// Origin is the raw "origin" string; it is compared exactly.
	Origin string
	// CrossOrigin is nil when the member is absent from the document.
	CrossOrigin *bool
	// TopOrigin is nil when the member is absent from the document.
	TopOrigin *string
}

// Ceremony types recognised by VerifyClientData.
const (
	TypeCreate = "webauthn.create"
	TypeGet    = "webauthn.get"
)

// ParseClientData parses a clientDataJSON document. The document must be a
// single JSON object. Unknown members are ignored, duplicate members are
// refused, and any content after the closing brace is refused.
func ParseClientData(raw []byte) (ClientData, error) {
	var cd ClientData
	if len(bytes.TrimSpace(raw)) == 0 {
		return ClientData{}, errors.New("wauthn: clientData is empty")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return ClientData{}, fmt.Errorf("wauthn: clientData is not valid JSON: %v", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return ClientData{}, errors.New("wauthn: clientData must be a JSON object")
	}

	seen := make(map[string]bool)
	var haveType, haveChallenge, haveOrigin bool

	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return ClientData{}, fmt.Errorf("wauthn: clientData key: %v", err)
		}
		key, ok := kt.(string)
		if !ok {
			return ClientData{}, errors.New("wauthn: clientData key must be a string")
		}
		if seen[key] {
			return ClientData{}, fmt.Errorf("wauthn: duplicate clientData key %q", key)
		}
		seen[key] = true

		switch key {
		case "type":
			var s string
			if err := decodeStringField(dec, &s, key); err != nil {
				return ClientData{}, err
			}
			cd.Type = s
			haveType = true
		case "challenge":
			var s string
			if err := decodeStringField(dec, &s, key); err != nil {
				return ClientData{}, err
			}
			cd.Challenge = s
			haveChallenge = true
		case "origin":
			var s string
			if err := decodeStringField(dec, &s, key); err != nil {
				return ClientData{}, err
			}
			cd.Origin = s
			haveOrigin = true
		case "crossOrigin":
			var b bool
			if err := decodeBoolField(dec, &b, key); err != nil {
				return ClientData{}, err
			}
			cd.CrossOrigin = &b
		case "topOrigin":
			var s string
			if err := decodeStringField(dec, &s, key); err != nil {
				return ClientData{}, err
			}
			cd.TopOrigin = &s
		default:
			var junk json.RawMessage
			if err := dec.Decode(&junk); err != nil {
				return ClientData{}, fmt.Errorf("wauthn: clientData field %q: %v", key, err)
			}
		}
	}

	if !haveType {
		return ClientData{}, errors.New("wauthn: clientData is missing type")
	}
	if !haveChallenge {
		return ClientData{}, errors.New("wauthn: clientData is missing challenge")
	}
	if !haveOrigin {
		return ClientData{}, errors.New("wauthn: clientData is missing origin")
	}

	tok, err = dec.Token()
	if err != nil {
		return ClientData{}, fmt.Errorf("wauthn: clientData object: %v", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '}' {
		return ClientData{}, errors.New("wauthn: clientData object is not closed")
	}
	if _, err := dec.Token(); err != io.EOF {
		return ClientData{}, errors.New("wauthn: trailing data after clientData object")
	}
	return cd, nil
}

// VerifyClientData applies the strict client data rules: the type must equal
// wantType exactly, the origin must be one of origins as an exact string,
// crossOrigin must be absent or false, topOrigin must be absent even when it
// equals the origin, and the challenge must be unpadded base64url that decodes
// to wantChallenge.
func VerifyClientData(cd ClientData, wantType string, origins []string, wantChallenge []byte) error {
	if cd.Type != wantType {
		return fmt.Errorf("wauthn: clientData type %q is not %q", cd.Type, wantType)
	}
	if !originAllowed(cd.Origin, origins) {
		return errors.New("wauthn: clientData origin is not an allowed origin")
	}
	if cd.CrossOrigin != nil && *cd.CrossOrigin {
		return errors.New("wauthn: clientData crossOrigin is true")
	}
	if cd.TopOrigin != nil {
		return errors.New("wauthn: clientData topOrigin must be absent")
	}
	got, err := decodeChallenge(cd.Challenge)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, wantChallenge) {
		return errors.New("wauthn: clientData challenge does not match")
	}
	return nil
}

// originAllowed compares the origin as an exact string: scheme, host and port
// all matter, there is no trailing slash tolerance, no case folding and no
// subdomain matching.
func originAllowed(origin string, origins []string) bool {
	for _, o := range origins {
		if o == origin {
			return true
		}
	}
	return false
}

// decodeChallenge decodes an unpadded base64url challenge. Padding, the
// standard alphabet and any whitespace are refused.
func decodeChallenge(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("wauthn: clientData challenge is empty")
	}
	if strings.ContainsAny(s, "=+ \t\r\n/") {
		return nil, errors.New("wauthn: clientData challenge must be unpadded base64url")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("wauthn: clientData challenge is not base64url")
	}
	return b, nil
}

func decodeStringField(dec *json.Decoder, dst *string, key string) error {
	var s string
	if err := dec.Decode(&s); err != nil {
		return fmt.Errorf("wauthn: clientData field %q: %v", key, err)
	}
	*dst = s
	return nil
}

func decodeBoolField(dec *json.Decoder, dst *bool, key string) error {
	var b bool
	if err := dec.Decode(&b); err != nil {
		return fmt.Errorf("wauthn: clientData field %q: %v", key, err)
	}
	*dst = b
	return nil
}
