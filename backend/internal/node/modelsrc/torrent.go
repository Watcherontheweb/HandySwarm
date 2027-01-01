package modelsrc

import (
	"context"
	"errors"
	"strings"
)

// TorrentSettings holds the settings of the decentralized (torrent/magnet)
// source. Every field defaults to off: the source is disabled, seeding is
// off, DHT is off and the peer/IP exposure notice has not been acknowledged.
// Enabling the source, enabling seeding and enabling DHT are signed settings:
// ChangeSetting refuses an unsigned change to any of them.
//
// The next slice mounts StartTorrent into the node; nothing in this slice
// starts a transfer on its own.
type TorrentSettings struct {
	Enabled              bool
	Seeding              bool
	UpCapBytes           int64
	DownCapBytes         int64
	DHT                  bool
	ExposureAcknowledged bool
}

// Caps limits one transfer. Caps only limit: they never grant bandwidth.
// A zero field means no transfer in that direction. While seeding is off the
// upload cap is zero, so nothing is uploaded.
type Caps struct {
	UpCapBytes   int64
	DownCapBytes int64
}

// Engine fetches a magnet and returns the local path of the downloaded file.
// The torrent library (anacrolix/torrent) is not vendored in this slice, so
// no production engine exists yet; a nil engine is refused with ErrNoEngine
// until a later slice wires one in.
type Engine interface {
	Fetch(ctx context.Context, magnet string, caps Caps) (path string, err error)
}

// Approval is a passkey approval of one download, bound to the magnet's info
// hash. An approval for a different info hash, or one without a signature,
// does not approve anything.
type Approval struct {
	InfoHash  string
	Signature []byte
}

var (
	ErrSourceDisabled          = errors.New("modelsrc: the decentralized source is not enabled")
	ErrExposureNotAcknowledged = errors.New("modelsrc: the peer/IP exposure notice has not been acknowledged")
	ErrNotApproved             = errors.New("modelsrc: the download is not passkey-approved for this magnet")
	ErrNoEngine                = errors.New("modelsrc: no torrent engine is vendored yet")
	ErrBadMagnet               = errors.New("modelsrc: the magnet link is malformed")
	ErrUnsignedSetting         = errors.New("modelsrc: enabling the source, seeding or DHT needs a signed setting")
)

const btihPrefix = "xt=urn:btih:"

// InfoHash extracts the info hash from a magnet link. It accepts the 40
// character hex and 32 character base32 forms and returns the hash in lower
// case. A magnet without a well-formed xt=urn:btih value is refused.
func InfoHash(magnet string) (string, error) {
	i := strings.Index(magnet, btihPrefix)
	if i < 0 {
		return "", ErrBadMagnet
	}
	rest := magnet[i+len(btihPrefix):]
	if j := strings.IndexByte(rest, '&'); j >= 0 {
		rest = rest[:j]
	}
	if len(rest) != 40 && len(rest) != 32 {
		return "", ErrBadMagnet
	}
	return strings.ToLower(rest), nil
}

// CapsFor derives the transfer caps from the settings. Caps only limit: while
// seeding is off the upload cap is zero, so nothing is uploaded.
func CapsFor(s TorrentSettings) Caps {
	up := s.UpCapBytes
	if !s.Seeding {
		up = 0
	}
	return Caps{UpCapBytes: up, DownCapBytes: s.DownCapBytes}
}

// StartTorrent gates one decentralized download. It refuses unless the source
// is enabled, the peer/IP exposure notice has been acknowledged, the download
// is passkey-approved for this magnet's info hash and an engine is present.
// While no torrent library is vendored, a nil engine is the only engine and
// the call is refused with ErrNoEngine.
func StartTorrent(ctx context.Context, settings TorrentSettings, approval *Approval, magnet string, engine Engine) (string, error) {
	if !settings.Enabled {
		return "", ErrSourceDisabled
	}
	if !settings.ExposureAcknowledged {
		return "", ErrExposureNotAcknowledged
	}
	if engine == nil {
		return "", ErrNoEngine
	}
	hash, err := InfoHash(magnet)
	if err != nil {
		return "", err
	}
	if approval == nil || approval.InfoHash != hash || len(approval.Signature) == 0 {
		return "", ErrNotApproved
	}
	return engine.Fetch(ctx, magnet, CapsFor(settings))
}

// ChangeSetting applies a settings change. Enabling the source, enabling
// seeding and enabling DHT are signed settings: an unsigned change that turns
// any of them on is refused. Turning them off, and every other field, may
// change unsigned.
func ChangeSetting(cur, next TorrentSettings, signed bool) (TorrentSettings, error) {
	if !signed {
		if next.Enabled && !cur.Enabled {
			return cur, ErrUnsignedSetting
		}
		if next.Seeding && !cur.Seeding {
			return cur, ErrUnsignedSetting
		}
		if next.DHT && !cur.DHT {
			return cur, ErrUnsignedSetting
		}
	}
	return next, nil
}

// ExposureNotice is the fixed plain-text notice the UI must show before the
// source can be enabled. It says that peers see the node's address and that
// Tor is weak for torrents.
func ExposureNotice() string {
	return "Downloading or seeding over the decentralized source shows other peers your node's network address: peers can see the address you connect from. Tor does not remove this: Tor is weak for torrents, because the torrent protocol can leak your address outside the Tor circuit. Only enable this source if you accept that peers will see your address."
}
