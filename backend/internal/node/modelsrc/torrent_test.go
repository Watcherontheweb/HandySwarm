package modelsrc

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const testHash = "0123456789012345678901234567890123456789" // 40 hex chars, synthetic

func testMagnet() string {
	return "magnet:?xt=urn:btih:" + testHash + "&dn=synthetic"
}

type fakeEngine struct {
	path      string
	err       error
	gotMagnet string
	gotCaps   Caps
	calls     int
}

func (f *fakeEngine) Fetch(_ context.Context, magnet string, caps Caps) (string, error) {
	f.calls++
	f.gotMagnet = magnet
	f.gotCaps = caps
	return f.path, f.err
}

func enabledSettings() TorrentSettings {
	return TorrentSettings{Enabled: true, ExposureAcknowledged: true, DownCapBytes: 1 << 20}
}

func approved() *Approval {
	return &Approval{InfoHash: testHash, Signature: []byte{1, 2, 3, 4}}
}

func TestG3Torrent_DefaultsOff(t *testing.T) {
	var s TorrentSettings
	if s.Enabled {
		t.Fatal("the decentralized source must default to off")
	}
	if s.Seeding {
		t.Fatal("seeding must default to off")
	}
	if s.DHT {
		t.Fatal("DHT must default to off")
	}
	if s.ExposureAcknowledged {
		t.Fatal("the exposure notice must default to unacknowledged")
	}
}

func TestG3Torrent_RefusesDisabled(t *testing.T) {
	_, err := StartTorrent(context.Background(), TorrentSettings{}, approved(), testMagnet(), &fakeEngine{})
	if !errors.Is(err, ErrSourceDisabled) {
		t.Fatalf("want ErrSourceDisabled, got %v", err)
	}
}

func TestG3Torrent_RefusesExposureUnacknowledged(t *testing.T) {
	s := enabledSettings()
	s.ExposureAcknowledged = false
	_, err := StartTorrent(context.Background(), s, approved(), testMagnet(), &fakeEngine{})
	if !errors.Is(err, ErrExposureNotAcknowledged) {
		t.Fatalf("want ErrExposureNotAcknowledged, got %v", err)
	}
}

func TestG3Torrent_RefusesUnapproved(t *testing.T) {
	s := enabledSettings()
	eng := &fakeEngine{}
	if _, err := StartTorrent(context.Background(), s, nil, testMagnet(), eng); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("want ErrNotApproved for a missing approval, got %v", err)
	}
	other := &Approval{InfoHash: strings.Repeat("ab", 20), Signature: []byte{9}}
	if _, err := StartTorrent(context.Background(), s, other, testMagnet(), eng); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("want ErrNotApproved for another magnet's approval, got %v", err)
	}
	unsigned := &Approval{InfoHash: testHash}
	if _, err := StartTorrent(context.Background(), s, unsigned, testMagnet(), eng); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("want ErrNotApproved for an unsigned approval, got %v", err)
	}
	if eng.calls != 0 {
		t.Fatalf("the engine must not run for an unapproved download, ran %d times", eng.calls)
	}
}

func TestG3Torrent_RefusesBadMagnet(t *testing.T) {
	s := enabledSettings()
	if _, err := StartTorrent(context.Background(), s, approved(), "https://node-a.example/synthetic", &fakeEngine{}); !errors.Is(err, ErrBadMagnet) {
		t.Fatalf("want ErrBadMagnet, got %v", err)
	}
	if _, err := StartTorrent(context.Background(), s, approved(), "magnet:?xt=urn:btih:short", &fakeEngine{}); !errors.Is(err, ErrBadMagnet) {
		t.Fatalf("want ErrBadMagnet for a short hash, got %v", err)
	}
}

func TestG3Torrent_RefusesNilEngine(t *testing.T) {
	_, err := StartTorrent(context.Background(), enabledSettings(), approved(), testMagnet(), nil)
	if !errors.Is(err, ErrNoEngine) {
		t.Fatalf("want ErrNoEngine, got %v", err)
	}
}

func TestG3Torrent_StartsAndPassesCaps(t *testing.T) {
	s := enabledSettings()
	s.UpCapBytes = 4096 // seeding is off, so this must not become an upload cap
	eng := &fakeEngine{path: "synthetic-path"}
	path, err := StartTorrent(context.Background(), s, approved(), testMagnet(), eng)
	if err != nil {
		t.Fatalf("StartTorrent: %v", err)
	}
	if path != "synthetic-path" {
		t.Fatalf("want the engine's path, got %q", path)
	}
	if eng.gotMagnet != testMagnet() {
		t.Fatalf("the engine got the wrong magnet")
	}
	if eng.gotCaps.UpCapBytes != 0 {
		t.Fatalf("upload must not happen while seeding is off, got cap %d", eng.gotCaps.UpCapBytes)
	}
	if eng.gotCaps.DownCapBytes != s.DownCapBytes {
		t.Fatalf("the download cap must be passed through")
	}
}

func TestG3Torrent_CapsOnlyLimit(t *testing.T) {
	s := enabledSettings()
	s.Seeding = true
	s.UpCapBytes = 4096
	caps := CapsFor(s)
	if caps.UpCapBytes != 4096 {
		t.Fatalf("want the configured upload cap while seeding, got %d", caps.UpCapBytes)
	}
	s.Seeding = false
	if got := CapsFor(s); got.UpCapBytes != 0 {
		t.Fatalf("upload must be zero while seeding is off, got %d", got.UpCapBytes)
	}
}

func TestG3Torrent_ChangeSettingUnsignedRefused(t *testing.T) {
	off := TorrentSettings{}
	on := TorrentSettings{Enabled: true}
	if _, err := ChangeSetting(off, on, false); !errors.Is(err, ErrUnsignedSetting) {
		t.Fatalf("enabling the source unsigned must be refused, got %v", err)
	}
	seeding := TorrentSettings{Enabled: true, Seeding: true}
	if _, err := ChangeSetting(on, seeding, false); !errors.Is(err, ErrUnsignedSetting) {
		t.Fatalf("enabling seeding unsigned must be refused, got %v", err)
	}
	dht := TorrentSettings{Enabled: true, DHT: true}
	if _, err := ChangeSetting(on, dht, false); !errors.Is(err, ErrUnsignedSetting) {
		t.Fatalf("enabling DHT unsigned must be refused, got %v", err)
	}
}

func TestG3Torrent_ChangeSettingSignedAllowed(t *testing.T) {
	off := TorrentSettings{}
	on := TorrentSettings{Enabled: true, Seeding: true, DHT: true}
	next, err := ChangeSetting(off, on, true)
	if err != nil {
		t.Fatalf("a signed change must be allowed: %v", err)
	}
	if next != on {
		t.Fatalf("the signed change must apply, got %+v", next)
	}
	// Turning things off stays allowed unsigned.
	back := TorrentSettings{}
	if _, err := ChangeSetting(on, back, false); err != nil {
		t.Fatalf("turning the source off unsigned must be allowed: %v", err)
	}
}

func TestG3Torrent_ExposureNoticeText(t *testing.T) {
	notice := ExposureNotice()
	lower := strings.ToLower(notice)
	for _, want := range []string{"peers", "address", "tor", "weak", "torrent"} {
		if !strings.Contains(lower, want) {
			t.Fatalf("the notice must mention %q, got %q", want, notice)
		}
	}
}

func TestG3Torrent_InfoHash(t *testing.T) {
	got, err := InfoHash(testMagnet())
	if err != nil {
		t.Fatalf("InfoHash: %v", err)
	}
	if got != testHash {
		t.Fatalf("want %q, got %q", testHash, got)
	}
}
