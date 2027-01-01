package modelverify

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

const marker = "SYNTHETIC-CONTENT-MARKER-9f3a"

func sumHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func ggufFile(body int) []byte {
	out := []byte("GGUF")
	v := make([]byte, 4)
	binary.LittleEndian.PutUint32(v, 3)
	out = append(out, v...)
	for i := 0; i < body; i++ {
		out = append(out, byte(i%251))
	}
	return append(out, []byte(marker)...)
}

func safetensorsFile(header string) []byte {
	h := []byte(header)
	l := make([]byte, 8)
	binary.LittleEndian.PutUint64(l, uint64(len(h)))
	out := append([]byte{}, l...)
	out = append(out, h...)
	return append(out, []byte(marker)...)
}

func pickleFile(protocol byte, body int) []byte {
	out := []byte{0x80, protocol}
	for i := 0; i < body; i++ {
		out = append(out, byte(i%253))
	}
	return append(out, []byte(marker)...)
}

func zipFile(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range names {
		fw, err := w.Create(n)
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := fw.Write([]byte(marker)); err != nil {
			t.Fatalf("zip write: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

type errReader struct {
	data []byte
	err  error
}

func (e *errReader) Read(p []byte) (int, error) {
	if len(e.data) == 0 {
		return 0, e.err
	}
	n := copy(p, e.data)
	e.data = e.data[n:]
	return n, nil
}

// countingReader records how many bytes the code under test pulled out of the
// caller-supplied reader.
type countingReader struct {
	r     io.Reader
	total int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.total += n
	return n, err
}

func TestG3ModelVerify_GGUFMatchingHashAccepted(t *testing.T) {
	f := ggufFile(64)
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.Format != FormatGGUF || res.Quarantine || res.Unsafe || !res.Loadable() {
		t.Fatalf("result = %+v", res)
	}
	if res.SHA256 != sumHex(f) {
		t.Fatalf("digest mismatch")
	}
}

func TestG3ModelVerify_SafetensorsMatchingHashAccepted(t *testing.T) {
	f := safetensorsFile(`{"weights": {"dtype": "F32", "shape": [2, 2]}}`)
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.Format != FormatSafetensors || res.Quarantine || res.Unsafe {
		t.Fatalf("result = %+v", res)
	}
}

func TestG3ModelVerify_UppercaseExpectedHashAccepted(t *testing.T) {
	f := ggufFile(16)
	res, err := Verify(bytes.NewReader(f), strings.ToUpper(sumHex(f)))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.Quarantine || res.Format != FormatGGUF {
		t.Fatalf("result = %+v", res)
	}
}

func TestG3ModelVerify_HashMismatchQuarantines(t *testing.T) {
	f := ggufFile(32)
	other := make([]byte, 32)
	if _, err := rand.Read(other); err != nil {
		t.Fatalf("rand: %v", err)
	}
	res, err := Verify(bytes.NewReader(f), sumHex(other))
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("err = %v", err)
	}
	if !res.Quarantine || res.Loadable() {
		t.Fatalf("result = %+v", res)
	}
	if res.Reason != ReasonHashMismatch {
		t.Fatalf("reason = %q", res.Reason)
	}
}

func TestG3ModelVerify_MalformedExpectedHash(t *testing.T) {
	f := ggufFile(8)
	cases := map[string]string{
		"empty":       "",
		"too_short":   sumHex(f)[:63],
		"too_long":    sumHex(f) + "00",
		"not_hex":     strings.Repeat("z", 64),
		"prefixed":    "0x" + sumHex(f)[:62],
		"spaced_hash": sumHex(f)[:32] + " " + sumHex(f)[32:],
	}
	for name, want := range cases {
		res, err := Verify(bytes.NewReader(f), want)
		if !errors.Is(err, ErrBadExpectedHash) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if !res.Quarantine || res.Loadable() {
			t.Fatalf("%s: result = %+v", name, res)
		}
		if res.SHA256 != "" {
			t.Fatalf("%s: digest should not be reported: %q", name, res.SHA256)
		}
	}
}

func TestG3ModelVerify_PickleProtocolRefused(t *testing.T) {
	for _, protocol := range []byte{2, 3, 4, 5} {
		f := pickleFile(protocol, 24)
		res, err := Verify(bytes.NewReader(f), sumHex(f))
		if !errors.Is(err, ErrUnsafeFormat) {
			t.Fatalf("protocol %d: err = %v", protocol, err)
		}
		if !res.Quarantine || res.Loadable() {
			t.Fatalf("protocol %d: result = %+v", protocol, res)
		}
		if res.Format != FormatPickle || !res.Unsafe {
			t.Fatalf("protocol %d: result = %+v", protocol, res)
		}
	}
}

func TestG3ModelVerify_PickleProtocolOutsideRangeRefused(t *testing.T) {
	for _, protocol := range []byte{0, 1, 6} {
		f := pickleFile(protocol, 8)
		res, err := Verify(bytes.NewReader(f), sumHex(f))
		if !errors.Is(err, ErrUnknownFormat) {
			t.Fatalf("protocol %d: err = %v", protocol, err)
		}
		if !res.Quarantine || res.Unsafe {
			t.Fatalf("protocol %d: result = %+v", protocol, res)
		}
	}
}

func TestG3ModelVerify_ZipPickleEntryRefused(t *testing.T) {
	for _, name := range []string{"weights.pkl", "data.pkl", "nested/weights.pkl"} {
		f := zipFile(t, "readme.txt", name)
		res, err := Verify(bytes.NewReader(f), sumHex(f))
		if !errors.Is(err, ErrUnsafeFormat) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if !res.Quarantine || res.Format != FormatPickle || !res.Unsafe {
			t.Fatalf("%s: result = %+v", name, res)
		}
	}
}

func TestG3ModelVerify_ZipPickleApprovedIsUnsafeButAllowed(t *testing.T) {
	f := zipFile(t, "readme.txt", "weights.pkl")
	digest := sumHex(f)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	approval, err := SignApproval(priv, digest)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	res, err := VerifyWith(bytes.NewReader(f), digest, approval)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.Format != FormatPickle || !res.Unsafe {
		t.Fatalf("result = %+v", res)
	}
	if res.Quarantine || !res.Loadable() {
		t.Fatalf("approved file should load: %+v", res)
	}
	if res.Reason != ReasonApproved {
		t.Fatalf("reason = %q", res.Reason)
	}
	_ = pub
}

func TestG3ModelVerify_ApprovalWithoutSignatureRefused(t *testing.T) {
	f := zipFile(t, "weights.pkl")
	digest := sumHex(f)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	good, err := SignApproval(priv, digest)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	cases := map[string]Approval{
		"no_approval":      {},
		"decision_not_set": {FileSHA256: digest, Signer: good.Signer, Signature: good.Signature},
		"unsigned":         {FileSHA256: digest, ApprovedUnsafe: true},
		"wrong_signature":  {FileSHA256: digest, ApprovedUnsafe: true, Signer: good.Signer, Signature: bytes.Repeat([]byte{1}, ed25519.SignatureSize)},
		"other_file":       {FileSHA256: strings.Repeat("ab", 32), ApprovedUnsafe: true, Signer: good.Signer, Signature: good.Signature},
		"short_public_key": {FileSHA256: digest, ApprovedUnsafe: true, Signer: good.Signer[:8], Signature: good.Signature},
	}
	for name, approval := range cases {
		res, err := VerifyWith(bytes.NewReader(f), digest, approval)
		if !errors.Is(err, ErrUnsafeFormat) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if !res.Quarantine || !res.Unsafe || res.Format != FormatPickle {
			t.Fatalf("%s: result = %+v", name, res)
		}
	}
}

func TestG3ModelVerify_ApprovalDoesNotLiftOtherRefusals(t *testing.T) {
	f := ggufFile(16)
	digest := sumHex(f)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	approval, err := SignApproval(priv, digest)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	other := make([]byte, 32)
	if _, err := rand.Read(other); err != nil {
		t.Fatalf("rand: %v", err)
	}
	res, err := VerifyWith(bytes.NewReader(f), sumHex(other), approval)
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("err = %v", err)
	}
	if !res.Quarantine {
		t.Fatalf("result = %+v", res)
	}
}

func TestG3ModelVerify_ZipWithoutPickleRefusedAsUnknown(t *testing.T) {
	f := zipFile(t, "readme.txt", "weights.bin", "config.json")
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if !errors.Is(err, ErrUnknownFormat) {
		t.Fatalf("err = %v", err)
	}
	if !res.Quarantine || res.Format != FormatUnknown || res.Unsafe {
		t.Fatalf("result = %+v", res)
	}
}

func TestG3ModelVerify_UnknownFormatRefused(t *testing.T) {
	f := []byte("this is not a model file at all, just prose bytes")
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if !errors.Is(err, ErrUnknownFormat) {
		t.Fatalf("err = %v", err)
	}
	if !res.Quarantine || res.Format != FormatUnknown {
		t.Fatalf("result = %+v", res)
	}
}

func TestG3ModelVerify_TruncatedGGUF(t *testing.T) {
	f := []byte("GGUF")
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("err = %v", err)
	}
	if !res.Quarantine || res.Format != FormatTruncated {
		t.Fatalf("result = %+v", res)
	}
}

func TestG3ModelVerify_TruncatedSafetensors(t *testing.T) {
	header := `{"weights": {"dtype": "F32"}}`
	l := make([]byte, 8)
	binary.LittleEndian.PutUint64(l, uint64(len(header)+4096))
	f := append(append([]byte{}, l...), []byte(header)...)
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("err = %v", err)
	}
	if !res.Quarantine || res.Format != FormatTruncated {
		t.Fatalf("result = %+v", res)
	}
}

func TestG3ModelVerify_TruncatedZipRefused(t *testing.T) {
	full := zipFile(t, "weights.bin")
	f := full[:len(full)-40]
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if err == nil {
		t.Fatalf("expected a refusal, result = %+v", res)
	}
	if !res.Quarantine || res.Loadable() {
		t.Fatalf("result = %+v", res)
	}
}

func TestG3ModelVerify_EmptyFile(t *testing.T) {
	res, err := Verify(bytes.NewReader(nil), strings.Repeat("0", 64))
	if !errors.Is(err, ErrEmptyFile) {
		t.Fatalf("err = %v", err)
	}
	if !res.Quarantine || res.Format != FormatEmpty {
		t.Fatalf("result = %+v", res)
	}
	if res.SHA256 != sumHex(nil) {
		t.Fatalf("digest = %q", res.SHA256)
	}
}

func TestG3ModelVerify_ReadErrorQuarantines(t *testing.T) {
	f := ggufFile(16)
	r := &errReader{data: f, err: errors.New("synthetic read failure")}
	res, err := Verify(r, sumHex(f))
	if !errors.Is(err, ErrUnreadable) {
		t.Fatalf("err = %v", err)
	}
	if !res.Quarantine || res.Format != FormatUnreadable {
		t.Fatalf("result = %+v", res)
	}
	if res.SHA256 != "" {
		t.Fatalf("digest should not be reported: %q", res.SHA256)
	}
}

func TestG3ModelVerify_ResultCarriesNoFileContent(t *testing.T) {
	f := ggufFile(48)
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	shown := res.SHA256 + "|" + res.Format + "|" + res.Reason
	if strings.Contains(shown, marker) {
		t.Fatalf("result leaked file content")
	}
	if strings.Contains(shown, "GGUF") {
		t.Fatalf("result leaked file bytes")
	}
}

func TestG3ModelVerify_ReadsTheFileOnce(t *testing.T) {
	f := ggufFile(200)
	full := append(append([]byte{}, f...), []byte(marker)...)
	c := &countingReader{r: io.MultiReader(bytes.NewReader(f), strings.NewReader(marker))}
	res, err := Verify(c, sumHex(full))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.SHA256 != sumHex(full) {
		t.Fatalf("digest = %q", res.SHA256)
	}
	if c.total != len(full) {
		t.Fatalf("read %d bytes from the caller reader, want %d", c.total, len(full))
	}
}

func TestG3ModelVerify_LargeSafetensorsHeaderBeyondHeadWindow(t *testing.T) {
	header := `{"weights": {"dtype": "F32"}}`
	pad := strings.Repeat(" ", 0)
	_ = pad
	l := make([]byte, 8)
	binary.LittleEndian.PutUint64(l, uint64(len(header)))
	f := append(append([]byte{}, l...), []byte(header)...)
	f = append(f, bytes.Repeat([]byte{7}, ScanBytes)...)
	f = append(f, []byte(marker)...)
	res, err := Verify(bytes.NewReader(f), sumHex(f))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.Format != FormatSafetensors || res.Quarantine {
		t.Fatalf("result = %+v", res)
	}
}
