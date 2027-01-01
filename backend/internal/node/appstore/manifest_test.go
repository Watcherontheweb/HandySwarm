package appstore

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

const testSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func validManifest() Manifest {
	return Manifest{
		Format:       FormatVersion,
		AppID:        "example.panel",
		Version:      "1.0.0",
		Kind:         KindUIPanel,
		ProductRange: "example-range",
		OS:           "linux",
		Arch:         "amd64",
		Files: []File{
			{Path: "panel/main.js", SHA256: testSHA, Size: 128},
			{Path: "panel/data.json", SHA256: testSHA, Size: 64},
		},
		Permissions: []string{"ui.panel", "inventory.read"},
		Models: []ModelRequest{
			{
				Name:      "example-model",
				SourceURL: "https://models.example/model.bin",
				Licence:   "example-licence",
				SHA256:    testSHA,
				SizeBytes: 4096,
			},
		},
		Licence:   "example-licence",
		Publisher: "example-publisher",
		Price:     PriceFree,
	}
}

func encodeManifest(t *testing.T, m Manifest) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

func expectRefusal(t *testing.T, m Manifest) {
	t.Helper()
	if err := Validate(m); err == nil {
		t.Fatalf("expected a refusal, got none")
	}
}

func TestG9AppStore_ValidManifest(t *testing.T) {
	raw := encodeManifest(t, validManifest())
	m, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("valid manifest refused: %v", err)
	}
	if m.AppID != "example.panel" || m.Format != FormatVersion {
		t.Fatalf("manifest did not round-trip")
	}
	if len(m.Files) != 2 || len(m.Permissions) != 2 || len(m.Models) != 1 {
		t.Fatalf("manifest fields were lost")
	}
	if err := Validate(m); err != nil {
		t.Fatalf("Validate refused a valid manifest: %v", err)
	}
}

func TestG9AppStore_UnknownFieldRefused(t *testing.T) {
	raw := encodeManifest(t, validManifest())
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	generic["extra_field"] = "nope"
	raw, err := json.Marshal(generic)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := ParseManifest(raw); err == nil {
		t.Fatalf("unknown field was accepted")
	}
}

func TestG9AppStore_TrailingDataRefused(t *testing.T) {
	raw := append(encodeManifest(t, validManifest()), []byte(`{"format":1}`)...)
	if _, err := ParseManifest(raw); err == nil {
		t.Fatalf("trailing data was accepted")
	}
}

func TestG9AppStore_BadFormatRefused(t *testing.T) {
	m := validManifest()
	m.Format = 2
	expectRefusal(t, m)
	m = validManifest()
	m.Format = 0
	expectRefusal(t, m)
}

func TestG9AppStore_BadAppIDRefused(t *testing.T) {
	for _, id := range []string{"", "ab", "Example.Panel", "bad id", "bad_id", strings.Repeat("a", MaxAppIDLen+1)} {
		m := validManifest()
		m.AppID = id
		expectRefusal(t, m)
	}
	m := validManifest()
	m.AppID = strings.Repeat("a", MaxAppIDLen)
	if err := Validate(m); err != nil {
		t.Fatalf("max length app id refused: %v", err)
	}
}

func TestG9AppStore_BadVersionRefused(t *testing.T) {
	for _, v := range []string{"", "1", "1.0", "1.0.0.0", "1.0.x", "01.0.0", "1.0.0-beta", "v1.0.0"} {
		m := validManifest()
		m.Version = v
		expectRefusal(t, m)
	}
}

func TestG9AppStore_UnknownKindRefused(t *testing.T) {
	m := validManifest()
	m.Kind = "plugin"
	expectRefusal(t, m)
	for _, k := range Kinds {
		m := validManifest()
		m.Kind = k
		if err := Validate(m); err != nil {
			t.Fatalf("kind %q refused: %v", k, err)
		}
	}
}

func TestG9AppStore_UnknownPriceRefused(t *testing.T) {
	m := validManifest()
	m.Price = "subscription"
	expectRefusal(t, m)
	m.Price = ""
	expectRefusal(t, m)
}

func TestG9AppStore_EmptyFieldRefused(t *testing.T) {
	fields := []func(*Manifest){
		func(m *Manifest) { m.ProductRange = "" },
		func(m *Manifest) { m.OS = "" },
		func(m *Manifest) { m.Arch = "" },
		func(m *Manifest) { m.Licence = "" },
		func(m *Manifest) { m.Publisher = "" },
	}
	for _, set := range fields {
		m := validManifest()
		set(&m)
		expectRefusal(t, m)
	}
}

func TestG9AppStore_NoFilesRefused(t *testing.T) {
	m := validManifest()
	m.Files = nil
	expectRefusal(t, m)
}

func TestG9AppStore_AbsoluteFilePathRefused(t *testing.T) {
	for _, p := range []string{"/panel/main.js", "C:\\panel\\main.js", `\\host\share\main.js`} {
		m := validManifest()
		m.Files[0].Path = p
		expectRefusal(t, m)
	}
}

func TestG9AppStore_DotDotPathRefused(t *testing.T) {
	for _, p := range []string{"../panel/main.js", "panel/../main.js", "..", "panel/./main.js", "panel//main.js", "panel/", ""} {
		m := validManifest()
		m.Files[0].Path = p
		expectRefusal(t, m)
	}
}

func TestG9AppStore_DuplicateFilePathRefused(t *testing.T) {
	m := validManifest()
	m.Files = append(m.Files, File{Path: "panel/main.js", SHA256: testSHA, Size: 8})
	expectRefusal(t, m)
}

func TestG9AppStore_BadFileSHARefused(t *testing.T) {
	for _, s := range []string{"", "abc", strings.ToUpper(testSHA), testSHA[:63], testSHA + "ab"} {
		m := validManifest()
		m.Files[0].SHA256 = s
		expectRefusal(t, m)
	}
}

func TestG9AppStore_NegativeFileSizeRefused(t *testing.T) {
	m := validManifest()
	m.Files[0].Size = -1
	expectRefusal(t, m)
}

func TestG9AppStore_UnknownPermissionRefused(t *testing.T) {
	m := validManifest()
	m.Permissions = append(m.Permissions, "fs.write")
	expectRefusal(t, m)
	m = validManifest()
	m.Permissions = []string{"net.any"}
	expectRefusal(t, m)
	for _, p := range Permissions {
		m := validManifest()
		m.Permissions = []string{p}
		if err := Validate(m); err != nil {
			t.Fatalf("permission %q refused: %v", p, err)
		}
	}
}

func TestG9AppStore_DuplicatePermissionRefused(t *testing.T) {
	m := validManifest()
	m.Permissions = []string{"ui.panel", "ui.panel"}
	expectRefusal(t, m)
}

func TestG9AppStore_ModelBadURLRefused(t *testing.T) {
	for _, u := range []string{"", "http://models.example/model.bin", "ftp://models.example/model.bin", "models.example/model.bin", "https://", "https://user" + "@models.example/model.bin"} {
		m := validManifest()
		m.Models[0].SourceURL = u
		expectRefusal(t, m)
	}
}

func TestG9AppStore_ModelBadSHARefused(t *testing.T) {
	m := validManifest()
	m.Models[0].SHA256 = "deadbeef"
	expectRefusal(t, m)
}

func TestG9AppStore_ModelNonPositiveSizeRefused(t *testing.T) {
	m := validManifest()
	m.Models[0].SizeBytes = 0
	expectRefusal(t, m)
	m = validManifest()
	m.Models[0].SizeBytes = -5
	expectRefusal(t, m)
}

func TestG9AppStore_ModelMissingNameOrLicenceRefused(t *testing.T) {
	m := validManifest()
	m.Models[0].Name = ""
	expectRefusal(t, m)
	m = validManifest()
	m.Models[0].Licence = ""
	expectRefusal(t, m)
	m = validManifest()
	m.Models = append(m.Models, m.Models[0])
	expectRefusal(t, m)
}

func TestG9AppStore_CheckNoWeights_CleanFiles(t *testing.T) {
	files := []File{
		{Path: "panel/main.js", SHA256: testSHA, Size: 128},
		{Path: "panel/data.json", SHA256: testSHA, Size: 64},
	}
	if err := CheckNoWeights(files, func(string) (io.Reader, error) {
		return bytes.NewReader([]byte("console.log(1)\n")), nil
	}); err != nil {
		t.Fatalf("clean files refused: %v", err)
	}
}

func TestG9AppStore_CheckNoWeights_GGUFRefused(t *testing.T) {
	body := append([]byte("GGUF"), make([]byte, 16)...)
	refuseWeightBytes(t, "model.ggufish", body)
}

func TestG9AppStore_CheckNoWeights_SafetensorsRefused(t *testing.T) {
	header := []byte(`{"weights":{"DTYPE":"F32","SHAPE":[2,2]}}`)
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(header)))
	body := make([]byte, 0, 8+len(header))
	body = append(body, lenBuf[:]...)
	body = append(body, header...)
	refuseWeightBytes(t, "panel/blob.dat", body)
}

func TestG9AppStore_CheckNoWeights_PickleRefused(t *testing.T) {
	for _, proto := range []byte{2, 3, 4, 5} {
		refuseWeightBytes(t, "panel/blob.dat", []byte{0x80, proto, '}', 0x94})
	}
}

func TestG9AppStore_CheckNoWeights_PickleProtocolOneAllowed(t *testing.T) {
	if err := CheckNoWeights([]File{{Path: "panel/blob.dat", SHA256: testSHA, Size: 4}}, func(string) (io.Reader, error) {
		return bytes.NewReader([]byte{0x80, 0x01, '}', 0x94}), nil
	}); err != nil {
		t.Fatalf("protocol 1 marker refused: %v", err)
	}
}

func TestG9AppStore_CheckNoWeights_ONNXRefused(t *testing.T) {
	refuseWeightBytes(t, "panel/blob.dat", []byte{0x08, 0x07, 0x12, 0x06, 'e', 'x', 'a', 'm', 'p', 'l', 'e'})
}

func TestG9AppStore_CheckNoWeights_ZipEntriesRefused(t *testing.T) {
	for name, size := range map[string]int64{
		"bundle/model.pkl":         1024,
		"bundle/model.gguf":        1024,
		"bundle/model.safetensors": 1024,
		"bundle/model.onnx":        1024,
		"bundle/weights.bin":       BinWeightBytes + 1,
	} {
		if err := CheckNoWeights([]File{{Path: "panel/bundle.zip", SHA256: testSHA, Size: 1 << 20}}, func(string) (io.Reader, error) {
			return bytes.NewReader(makeZip(t, name, size)), nil
		}); err == nil {
			t.Fatalf("zip entry %q was accepted", name)
		}
	}
}

func TestG9AppStore_CheckNoWeights_ZipWithoutCentralDirectoryRefused(t *testing.T) {
	body := append([]byte("PK\x03\x04"), make([]byte, 64)...)
	err := CheckNoWeights([]File{{Path: "panel/bundle.zip", SHA256: testSHA, Size: int64(len(body))}}, func(string) (io.Reader, error) {
		return bytes.NewReader(body), nil
	})
	if err == nil {
		t.Fatalf("a zip with no central directory was accepted")
	}
}

func TestG9AppStore_CheckNoWeights_ZipWithPlainEntriesAllowed(t *testing.T) {
	body := makeZip(t, "panel/readme.txt", 32)
	body = append(body, makeZip(t, "panel/small.bin", 16)...)
	if err := CheckNoWeights([]File{{Path: "panel/bundle.zip", SHA256: testSHA, Size: int64(len(body))}}, func(string) (io.Reader, error) {
		return bytes.NewReader(body), nil
	}); err != nil {
		t.Fatalf("plain zip refused: %v", err)
	}
}

func TestG9AppStore_CheckNoWeights_SmallBinAllowed(t *testing.T) {
	files := []File{{Path: "panel/small.bin", SHA256: testSHA, Size: 1024}}
	if err := CheckNoWeights(files, func(string) (io.Reader, error) {
		return bytes.NewReader(make([]byte, 16)), nil
	}); err != nil {
		t.Fatalf("small .bin refused: %v", err)
	}
}

func TestG9AppStore_CheckNoWeights_BadExtensionRefused(t *testing.T) {
	for _, name := range []string{"a.gguf", "a.safetensors", "a.pt", "a.pth", "a.ckpt", "a.onnx"} {
		files := []File{{Path: "panel/" + name, SHA256: testSHA, Size: 16}}
		err := CheckNoWeights(files, func(string) (io.Reader, error) {
			return bytes.NewReader([]byte("hello")), nil
		})
		if err == nil {
			t.Fatalf("%q was accepted", name)
		}
	}
}

func TestG9AppStore_CheckNoWeights_BigBinRefused(t *testing.T) {
	files := []File{{Path: "panel/big.bin", SHA256: testSHA, Size: BinWeightBytes + 1}}
	err := CheckNoWeights(files, func(string) (io.Reader, error) {
		return bytes.NewReader([]byte("hello")), nil
	})
	if err == nil {
		t.Fatalf("a .bin over %d bytes was accepted", BinWeightBytes)
	}
}

func TestG9AppStore_CheckNoWeights_UnreviewedSizeRefused(t *testing.T) {
	files := []File{{Path: "panel/huge.js", SHA256: testSHA, Size: MaxFileBytes + 1}}
	called := false
	err := CheckNoWeights(files, func(string) (io.Reader, error) {
		called = true
		return bytes.NewReader(nil), nil
	})
	if err == nil {
		t.Fatalf("an unreviewed file was accepted")
	}
	if called {
		t.Fatalf("an unreviewed file was read")
	}
}

func TestG9AppStore_CheckNoWeights_OpenErrorPropagated(t *testing.T) {
	boom := errors.New("no such file")
	files := []File{{Path: "panel/main.js", SHA256: testSHA, Size: 8}}
	err := CheckNoWeights(files, func(string) (io.Reader, error) {
		return nil, boom
	})
	if err == nil || !errors.Is(err, boom) {
		t.Fatalf("open error was not reported: %v", err)
	}
	if err := CheckNoWeights(files, nil); err == nil {
		t.Fatalf("a missing file source was accepted")
	}
}

func refuseWeightBytes(t *testing.T, path string, body []byte) {
	t.Helper()
	files := []File{{Path: path, SHA256: testSHA, Size: int64(len(body))}}
	err := CheckNoWeights(files, func(string) (io.Reader, error) {
		return bytes.NewReader(body), nil
	})
	if err == nil {
		t.Fatalf("weight payload in %q was accepted", path)
	}
}

func makeZip(t *testing.T, name string, size int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if size > 0 {
		if _, err := f.Write(make([]byte, size)); err != nil {
			t.Fatalf("zip write: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}
