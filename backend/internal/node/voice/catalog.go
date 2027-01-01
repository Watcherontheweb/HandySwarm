// Package voice implements SkeinWorks's local speech-in (STT) and talk-back (TTS)
// subsystem: a license-clean voice catalog, persisted user voice settings with
// loopback-first endpoint validation, and bounded HTTP clients for local
// Whisper-compatible transcription and OpenAI-compatible speech synthesis.
//
// SkeinWorks NEVER bundles voice weights, Whisper weights, or model binaries
// (D135/D136). Curated free voices are strictly permissively licensed
// (MIT, Apache-2.0, or CC0-1.0 only) and user-fetched at runtime. Users may
// also plug in any custom/BYO voice or local OpenAI-compatible TTS server.
package voice

import (
	"errors"
	"fmt"
	"strings"
)

// Engine identifiers for catalog entries.
const (
	EngineBrowser = "browser"
	EngineKokoro  = "kokoro"
	EnginePiper   = "piper"
	EngineBYO     = "byo"
)

// Curated free voice license identifiers permitted in the catalog.
// Only strictly permissive licenses are allowed so SkeinWorks's Apache-2.0
// license is never compromised.
const (
	LicenseApache2      = "Apache-2.0"
	LicenseMIT          = "MIT"
	LicenseCC0          = "CC0-1.0"
	LicenseBuiltinOS    = "Built-in OS/Browser"
	LicenseUserSupplied = "User-supplied"
)

// VoiceEntry describes one selectable talk-back voice option.
type VoiceEntry struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Engine         string `json:"engine"`
	Language       string `json:"language"`
	License        string `json:"license"`
	UpstreamSource string `json:"upstream_source"`
	Bundled        bool   `json:"bundled"`
	UserFetched    bool   `json:"user_fetched"`
	BYOCompatible  bool   `json:"byo_compatible"`
	Description    string `json:"description"`
}

// CatalogResponse is returned by GET /v1/voice/catalog.
type CatalogResponse struct {
	Voices       []VoiceEntry `json:"voices"`
	BundledCount int          `json:"bundled_count"`
	LicenseNote  string       `json:"license_note"`
}

var defaultCatalog = []VoiceEntry{
	{
		ID:             "browser-default",
		Name:           "Built-in OS / Browser Voice",
		Engine:         EngineBrowser,
		Language:       "auto",
		License:        LicenseBuiltinOS,
		UpstreamSource: "Web Speech API (speechSynthesis)",
		Bundled:        false,
		UserFetched:    false,
		BYOCompatible:  true,
		Description:    "Uses the device's built-in speechSynthesis voice with zero server setup.",
	},
	{
		ID:             "kokoro-af_heart",
		Name:           "Kokoro — Heart (US English)",
		Engine:         EngineKokoro,
		Language:       "en-US",
		License:        LicenseApache2,
		UpstreamSource: "hexgrad/Kokoro-82M",
		Bundled:        false,
		UserFetched:    true,
		BYOCompatible:  true,
		Description:    "Natural US English female voice; user-fetched at runtime for a local Kokoro server.",
	},
	{
		ID:             "kokoro-am_michael",
		Name:           "Kokoro — Michael (US English)",
		Engine:         EngineKokoro,
		Language:       "en-US",
		License:        LicenseApache2,
		UpstreamSource: "hexgrad/Kokoro-82M",
		Bundled:        false,
		UserFetched:    true,
		BYOCompatible:  true,
		Description:    "Clear US English male voice; user-fetched at runtime for a local Kokoro server.",
	},
	{
		ID:             "kokoro-bf_emma",
		Name:           "Kokoro — Emma (UK English)",
		Engine:         EngineKokoro,
		Language:       "en-GB",
		License:        LicenseApache2,
		UpstreamSource: "hexgrad/Kokoro-82M",
		Bundled:        false,
		UserFetched:    true,
		BYOCompatible:  true,
		Description:    "UK English female voice; user-fetched at runtime for a local Kokoro server.",
	},
	{
		ID:             "piper-en_US-lessac-medium",
		Name:           "Piper — Lessac Medium (US English)",
		Engine:         EnginePiper,
		Language:       "en-US",
		License:        LicenseMIT,
		UpstreamSource: "rhasspy/piper-voices",
		Bundled:        false,
		UserFetched:    true,
		BYOCompatible:  true,
		Description:    "Fast CPU-friendly US English voice; user-fetched at runtime for a local Piper server.",
	},
	{
		ID:             "piper-en_US-libritts_r-medium",
		Name:           "Piper — LibriTTS-R Medium (US English)",
		Engine:         EnginePiper,
		Language:       "en-US",
		License:        LicenseCC0,
		UpstreamSource: "rhasspy/piper-voices",
		Bundled:        false,
		UserFetched:    true,
		BYOCompatible:  true,
		Description:    "Public-domain (CC0-1.0) multi-speaker US English voice; user-fetched for local Piper.",
	},
	{
		ID:             "piper-en_GB-alba-medium",
		Name:           "Piper — Alba Medium (UK English)",
		Engine:         EnginePiper,
		Language:       "en-GB",
		License:        LicenseCC0,
		UpstreamSource: "rhasspy/piper-voices",
		Bundled:        false,
		UserFetched:    true,
		BYOCompatible:  true,
		Description:    "Public-domain (CC0-1.0) Scottish/UK English voice; user-fetched for local Piper.",
	},
	{
		ID:             "byo-custom",
		Name:           "Custom / BYO Voice",
		Engine:         EngineBYO,
		Language:       "any",
		License:        LicenseUserSupplied,
		UpstreamSource: "User-configured local OpenAI-compatible /v1/audio/speech server",
		Bundled:        false,
		UserFetched:    true,
		BYOCompatible:  true,
		Description:    "Plug in any custom voice ID and local OpenAI-compatible TTS server (Piper, Kokoro, XTTS, or private model).",
	},
}

// DefaultCatalog returns a defensive copy of the curated voice catalog.
func DefaultCatalog() []VoiceEntry {
	out := make([]VoiceEntry, len(defaultCatalog))
	copy(out, defaultCatalog)
	return out
}

// DefaultCatalogResponse builds the full catalog payload with license notice.
func DefaultCatalogResponse() CatalogResponse {
	return CatalogResponse{
		Voices:       DefaultCatalog(),
		BundledCount: 0,
		LicenseNote:  "No voice or speech weights are bundled in HandySwarm. Curated free local voices are strictly MIT, Apache-2.0, or CC0-1.0 and user-fetched at runtime. You may also plug in any custom/BYO local OpenAI-compatible TTS server.",
	}
}

// IsPermissiveCuratedLicense returns true iff lic is one of MIT, Apache-2.0, or CC0-1.0.
func IsPermissiveCuratedLicense(lic string) bool {
	switch strings.TrimSpace(lic) {
	case LicenseMIT, LicenseApache2, LicenseCC0:
		return true
	default:
		return false
	}
}

// ValidateCatalog verifies that no catalog entry bundles weights and that every
// curated local voice uses a strictly permissive license (MIT, Apache-2.0, or CC0-1.0).
func ValidateCatalog(entries []VoiceEntry) error {
	if len(entries) == 0 {
		return errors.New("voice: catalog must not be empty")
	}
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if strings.TrimSpace(e.ID) == "" {
			return errors.New("voice: catalog entry missing id")
		}
		if seen[e.ID] {
			return fmt.Errorf("voice: duplicate catalog id %q", e.ID)
		}
		seen[e.ID] = true
		if e.Bundled {
			return fmt.Errorf("voice: catalog entry %q must not be bundled (D135/D136)", e.ID)
		}
		switch e.Engine {
		case EngineBrowser:
			if e.License != LicenseBuiltinOS {
				return fmt.Errorf("voice: browser entry %q has unexpected license %q", e.ID, e.License)
			}
		case EngineBYO:
			if e.License != LicenseUserSupplied {
				return fmt.Errorf("voice: byo entry %q has unexpected license %q", e.ID, e.License)
			}
		default:
			if !IsPermissiveCuratedLicense(e.License) {
				return fmt.Errorf("voice: curated entry %q has disallowed license %q (must be MIT, Apache-2.0, or CC0-1.0)", e.ID, e.License)
			}
		}
	}
	return nil
}
