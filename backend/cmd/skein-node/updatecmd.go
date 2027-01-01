package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"skeinworks/shim/internal/node/update"
)

// G6-21: the staged update, rollback and version floor commands. They drive
// update.Machine over a real-disk update.FS. Nothing here reads a clock, starts
// a timer or restarts anything: the swapped binary takes effect at the next
// start. Release keys are built in. An existing <state>/release-keys.json
// replaces them. A malformed or unreadable key file refuses every
// stage with exit 2.

// updateStdout and updateStderr are where the update commands write. They are
// variables so the tests in this package can capture the output; production
// leaves them on the process streams.
var (
	updateStdout io.Writer = os.Stdout
	updateErr    io.Writer = os.Stderr
)

// updateReleaseKeysRefusal is the fixed sentence printed when the release key
// file is missing or malformed.
const updateReleaseKeysRefusal = "skein-node update: release keys are missing or malformed"

// updateOwnerKeyRefusal is printed when a signed rollback order is requested
// without a valid real Ed25519 owner public key on disk.
const updateOwnerKeyRefusal = "skein-node update rollback: owner key is missing or malformed"

// updateRebuildNotice is the fixed sentence serve writes when a rollback left a
// rebuild marker behind.
const updateRebuildNotice = "skein-node serve: the projection must be rebuilt after a rollback"

// updateReleaseFile is the JSON shape of a release file.
type updateReleaseFile struct {
	Payload    update.Payload     `json:"payload"`
	Signatures []update.Signature `json:"signatures"`
}

// updateEvidenceFile is the JSON shape of a probe evidence file.
type updateEvidenceFile struct {
	Events []update.ProbeEvent `json:"events"`
	Roles  update.Roles        `json:"roles"`
}

// runUpdate is skein-node update <stage|install|probe|rollback|status>.
func runUpdate(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(updateErr, updateUsage)
		return 2
	}
	switch args[0] {
	case "verify":
		return runUpdateVerify(args[1:])
	case "stage":
		return runUpdateStage(args[1:])
	case "install":
		return runUpdateInstall(args[1:])
	case "probe":
		return runUpdateProbe(args[1:])
	case "rollback":
		return runUpdateRollback(args[1:])
	case "status":
		return runUpdateStatus(args[1:])
	default:
		fmt.Fprintf(updateErr, "skein-node update: unknown action %q\n%s\n", args[0], updateUsage)
		return 2
	}
}

const updateUsage = "usage: skein-node update <verify|stage|install|probe|rollback|status> [flags]"

func runUpdateStage(args []string) int {
	fl := flag.NewFlagSet("update stage", flag.ContinueOnError)
	fl.SetOutput(updateErr)
	var state, binary, artifact, release string
	fl.StringVar(&state, "state", "", "state directory (required)")
	fl.StringVar(&binary, "binary", "", "running binary to swap (required)")
	fl.StringVar(&artifact, "artifact", "", "artifact file (required)")
	fl.StringVar(&release, "release", "", "release file (required)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if state == "" || binary == "" || artifact == "" || release == "" || fl.NArg() != 0 {
		fmt.Fprintln(updateErr, "skein-node update stage: -state, -binary, -artifact and -release are required")
		return 2
	}
	keys, err := readUpdateReleaseKeys(state)
	if err != nil {
		fmt.Fprintln(updateErr, updateReleaseKeysRefusal)
		return 2
	}
	art, err := os.ReadFile(artifact)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update stage: %v\n", err)
		return 1
	}
	raw, err := os.ReadFile(release)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update stage: %v\n", err)
		return 1
	}
	var rf updateReleaseFile
	if err := json.Unmarshal(raw, &rf); err != nil {
		fmt.Fprintln(updateErr, updateReleaseKeysRefusal)
		return 2
	}
	m, err := openUpdateMachine(state, binary, keys)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update stage: %v\n", err)
		return 1
	}
	if err := m.Stage(art, rf.Payload, rf.Signatures); err != nil {
		fmt.Fprintf(updateErr, "skein-node update stage: %v\n", err)
		return 1
	}
	// The machine keeps the staged payload only for this invocation, so the
	// command records it for status and for the committed floor version.
	if err := writeUpdateStagedRecord(state, rf.Payload); err != nil {
		fmt.Fprintf(updateErr, "skein-node update stage: %v\n", err)
		return 1
	}
	fmt.Fprintf(updateStdout, "skein-node update: staged %s\n", rf.Payload.Version)
	return 0
}

func runUpdateInstall(args []string) int {
	fl := flag.NewFlagSet("update install", flag.ContinueOnError)
	fl.SetOutput(updateErr)
	var state, binary string
	fl.StringVar(&state, "state", "", "state directory (required)")
	fl.StringVar(&binary, "binary", "", "running binary to swap (required)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if state == "" || binary == "" || fl.NArg() != 0 {
		fmt.Fprintln(updateErr, "skein-node update install: -state and -binary are required")
		return 2
	}
	keys, err := readUpdateReleaseKeys(state)
	if err != nil {
		fmt.Fprintln(updateErr, updateReleaseKeysRefusal)
		return 2
	}
	m, err := openUpdateMachine(state, binary, keys)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update install: %v\n", err)
		return 1
	}
	if err := m.Install(); err != nil {
		fmt.Fprintf(updateErr, "skein-node update install: %v\n", err)
		return 1
	}
	fmt.Fprintln(updateStdout, "skein-node update: installed; the new binary takes effect at the next start")
	return 0
}

func runUpdateProbe(args []string) int {
	fl := flag.NewFlagSet("update probe", flag.ContinueOnError)
	fl.SetOutput(updateErr)
	var state, evidence string
	fl.StringVar(&state, "state", "", "state directory (required)")
	fl.StringVar(&evidence, "evidence", "", "evidence file (required)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if state == "" || evidence == "" || fl.NArg() != 0 {
		fmt.Fprintln(updateErr, "skein-node update probe: -state and -evidence are required")
		return 2
	}
	keys, err := readUpdateReleaseKeys(state)
	if err != nil {
		fmt.Fprintln(updateErr, updateReleaseKeysRefusal)
		return 2
	}
	raw, err := os.ReadFile(evidence)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update probe: %v\n", err)
		return 1
	}
	var ev updateEvidenceFile
	if err := json.Unmarshal(raw, &ev); err != nil {
		fmt.Fprintln(updateErr, "skein-node update probe: evidence is malformed")
		return 2
	}
	m, err := openUpdateMachine(state, "", keys)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update probe: %v\n", err)
		return 1
	}
	floorBefore := m.Floor()
	reasons, err := m.Probe(ev.Events, ev.Roles)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update probe: %v\n", err)
		return 1
	}
	if len(reasons) > 0 {
		for _, r := range reasons {
			fmt.Fprintf(updateStdout, "skein-node update probe: %s\n", r)
		}
		fmt.Fprintln(updateStdout, "skein-node update: install stays probing")
		return 0
	}
	// The floor is ready and the machine committed it. The machine does not
	// carry the staged payload across invocations, so the version it persisted
	// is filled in from the staged record this command keeps. Nothing about the
	// floor is decided by elapsed time.
	version := floorBefore
	if v, ok := readUpdateStagedVersion(state); ok {
		version = v
	}
	if version == "" {
		fmt.Fprintln(updateErr, "skein-node update probe: no version is recorded for the committed floor")
		return 1
	}
	if err := writeUpdateFloor(state, version); err != nil {
		fmt.Fprintf(updateErr, "skein-node update probe: %v\n", err)
		return 1
	}
	fmt.Fprintf(updateStdout, "skein-node update: floor committed at %s\n", version)
	return 0
}

func runUpdateRollback(args []string) int {
	fl := flag.NewFlagSet("update rollback", flag.ContinueOnError)
	fl.SetOutput(updateErr)
	var state, binary, order, sig, ownerKeyPath string
	var peerApproved bool
	fl.StringVar(&state, "state", "", "state directory (required)")
	fl.StringVar(&binary, "binary", "", "running binary to swap (required)")
	fl.StringVar(&order, "order", "", "rollback order JSON file (optional)")
	fl.StringVar(&sig, "sig", "", "Ed25519 rollback order signature file (optional)")
	fl.StringVar(&ownerKeyPath, "owner-key", "", "path to owner Ed25519 public key JSON file (default: <state>/owner-key.json)")
	fl.BoolVar(&peerApproved, "peer-approved", false, "record peer approval for multi-user rollback orders")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if state == "" || binary == "" || fl.NArg() != 0 {
		fmt.Fprintln(updateErr, "skein-node update rollback: -state and -binary are required")
		return 2
	}
	if (order == "") != (sig == "") {
		fmt.Fprintln(updateErr, "skein-node update rollback: -order and -sig are given together")
		return 2
	}
	keys, err := readUpdateReleaseKeys(state)
	if err != nil {
		fmt.Fprintln(updateErr, updateReleaseKeysRefusal)
		return 2
	}
	if order != "" {
		ownerPub, err := readUpdateOwnerKey(state, ownerKeyPath)
		if err != nil {
			fmt.Fprintln(updateErr, updateOwnerKeyRefusal)
			return 2
		}
		rawOrder, err := os.ReadFile(order)
		if err != nil {
			fmt.Fprintf(updateErr, "skein-node update rollback: %v\n", err)
			return 1
		}
		var ord update.RollbackOrder
		if err := json.Unmarshal(rawOrder, &ord); err != nil {
			fmt.Fprintln(updateErr, "skein-node update rollback: rollback order is malformed")
			return 2
		}
		rawSig, err := os.ReadFile(sig)
		if err != nil {
			fmt.Fprintf(updateErr, "skein-node update rollback: %v\n", err)
			return 1
		}
		sigBytes, err := decodeUpdateSignature(rawSig)
		if err != nil {
			fmt.Fprintf(updateErr, "skein-node update rollback: %v\n", err)
			return 2
		}
		m, err := openUpdateMachineWithOwner(state, binary, keys, ownerPub)
		if err != nil {
			fmt.Fprintf(updateErr, "skein-node update rollback: %v\n", err)
			return 1
		}
		if err := m.RollbackTo(ord, sigBytes, peerApproved); err != nil {
			fmt.Fprintf(updateErr, "skein-node update rollback: %v\n", err)
			return 1
		}
		fmt.Fprintln(updateStdout, "skein-node update: rolled back; the projection must be rebuilt")
		return 0
	}
	m, err := openUpdateMachine(state, binary, keys)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update rollback: %v\n", err)
		return 1
	}
	if err := m.Rollback(); err != nil {
		fmt.Fprintf(updateErr, "skein-node update rollback: %v\n", err)
		return 1
	}
	fmt.Fprintln(updateStdout, "skein-node update: rolled back; the projection must be rebuilt")
	return 0
}

func runUpdateStatus(args []string) int {
	fl := flag.NewFlagSet("update status", flag.ContinueOnError)
	fl.SetOutput(updateErr)
	var state string
	fl.StringVar(&state, "state", "", "state directory (required)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if state == "" || fl.NArg() != 0 {
		fmt.Fprintln(updateErr, "skein-node update status: -state is required")
		return 2
	}
	// Status verifies nothing, so a missing key file is not a refusal here; the
	// machine is built with an empty release set.
	keys, err := readUpdateReleaseKeys(state)
	if err != nil {
		keys = update.KeySet{}
	}
	m, err := openUpdateMachine(state, "", keys)
	if err != nil {
		fmt.Fprintf(updateErr, "skein-node update status: %v\n", err)
		return 1
	}
	version, haveVersion := "", false
	if p, ok := m.Staged(); ok && p.Version != "" {
		version, haveVersion = p.Version, true
	} else if v, ok := readUpdateStagedVersion(state); ok {
		version, haveVersion = v, true
	}
	fmt.Fprintf(updateStdout, "skein-node update: state=%s", m.State())
	if haveVersion {
		fmt.Fprintf(updateStdout, " version=%s", version)
	}
	if m.Floor() != "" {
		fmt.Fprintf(updateStdout, " floor=%s", m.Floor())
	}
	fmt.Fprintln(updateStdout)
	return 0
}

// openUpdateMachine builds the machine over the real disk. If <state>/owner-key.json
// exists it loads that real owner key; otherwise for non-signed-order commands
// it generates a fresh ephemeral non-signing public key (never hardcoded).
func openUpdateMachine(state, binary string, keys update.KeySet) (*update.Machine, error) {
	ownerPub, err := readUpdateOwnerKey(state, "")
	if err != nil {
		ephem, _, kerr := ed25519.GenerateKey(rand.Reader)
		if kerr != nil {
			return nil, kerr
		}
		ownerPub = ephem
	}
	return openUpdateMachineWithOwner(state, binary, keys, ownerPub)
}

func openUpdateMachineWithOwner(state, binary string, keys update.KeySet, ownerPub ed25519.PublicKey) (*update.Machine, error) {
	if len(ownerPub) != ed25519.PublicKeySize || isAllZeroKey(ownerPub) {
		return nil, errors.New("owner key is missing or malformed")
	}
	root := filepath.Join(state, "update")
	if err := os.MkdirAll(filepath.Join(root, "snapshots"), 0o700); err != nil {
		return nil, err
	}
	paths := update.Paths{
		Binary:       binary,
		Staged:       filepath.Join(root, "staged"),
		Previous:     filepath.Join(root, "previous"),
		SnapshotDir:  filepath.Join(root, "snapshots"),
		ProjectionDB: filepath.Join(state, "projection.db"),
		GuiDB:        filepath.Join(state, "gui.db"),
		Floor:        filepath.Join(root, "floor"),
		State:        filepath.Join(root, "state"),
		Rebuild:      filepath.Join(root, "rebuild"),
	}
	return update.NewMachine(update.Config{
		FS:       osUpdateFS{},
		Keys:     keys,
		Platform: update.Platform{OS: runtime.GOOS, Arch: runtime.GOARCH},
		OwnerPub: ownerPub,
		Paths:    paths,
	})
}

func isAllZeroKey(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// readUpdateOwnerKey loads a real 32-byte Ed25519 owner public key from
// keyPath (or <state>/owner-key.json when keyPath is empty). Supports either a
// JSON string or {"owner_pub":"..."} / {"public_key":"..."} encoded as
// base64url, standard base64, or hex. All-zero keys are refused.
func readUpdateOwnerKey(state, keyPath string) (ed25519.PublicKey, error) {
	p := keyPath
	if strings.TrimSpace(p) == "" {
		p = filepath.Join(state, "owner-key.json")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		var obj struct {
			OwnerPub  string `json:"owner_pub"`
			PublicKey string `json:"public_key"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, err
		}
		encoded = obj.OwnerPub
		if encoded == "" {
			encoded = obj.PublicKey
		}
	}
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, errors.New("owner key is empty")
	}
	for _, fn := range []func(string) ([]byte, error){
		base64.RawURLEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.StdEncoding.DecodeString,
		hex.DecodeString,
	} {
		if b, err := fn(encoded); err == nil && len(b) == ed25519.PublicKeySize {
			if isAllZeroKey(b) {
				return nil, errors.New("owner key may not be all zero")
			}
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("owner key must be a 32-byte Ed25519 public key")
}

// decodeUpdateSignature decodes a 64-byte Ed25519 signature from raw bytes,
// base64url, standard base64, or hex.
func decodeUpdateSignature(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	s := strings.TrimSpace(string(raw))
	for _, fn := range []func(string) ([]byte, error){
		base64.RawURLEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.StdEncoding.DecodeString,
		hex.DecodeString,
	} {
		if b, err := fn(s); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	return nil, errors.New("rollback signature is malformed")
}

// Built-in release public keys, in index order 0, 1, 2.
var builtinUpdateReleaseKeys = [3]string{
	"Ay1Wq7BgF6gHnbvblnmNMdCfYzPH9TbKtlKWywesx4M",
	"a6t1nAQBRYogRf7mLBppqhBExo1HZ92g4qcitWPxJgY",
	"IFQuxSONWUcAxGjZlq3DHdBH3usPpWhVuGetevesaXM",
}

// readUpdateReleaseKeys reads the three base64url Ed25519 release keys. This
// is a built-in set if the file is missing; an existing state file overrides it.
// A malformed or unreadable file is an error.
func readUpdateReleaseKeys(state string) (update.KeySet, error) {
	raw, err := os.ReadFile(filepath.Join(state, "release-keys.json"))
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = json.Marshal(builtinUpdateReleaseKeys[:])
	}
	if err != nil {
		return update.KeySet{}, err
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return update.KeySet{}, err
	}
	if len(list) != 3 {
		return update.KeySet{}, errors.New("release keys: want exactly three")
	}
	var keys [3]ed25519.PublicKey
	for i, s := range list {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			b, err = base64.URLEncoding.DecodeString(s)
			if err != nil {
				return update.KeySet{}, err
			}
		}
		if len(b) != ed25519.PublicKeySize {
			return update.KeySet{}, errors.New("release keys: want 32-byte keys")
		}
		keys[i] = ed25519.PublicKey(b)
	}
	return update.KeySet{Keys: keys}, nil
}

// writeUpdateStagedRecord records the staged payload for status and for the
// committed floor version.
func writeUpdateStagedRecord(state string, p update.Payload) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return updateWriteFile(filepath.Join(state, "update", "staged.json"), raw)
}

// readUpdateStagedVersion returns the recorded staged version.
func readUpdateStagedVersion(state string) (string, bool) {
	raw, err := os.ReadFile(filepath.Join(state, "update", "staged.json"))
	if err != nil {
		return "", false
	}
	var p update.Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", false
	}
	if p.Version == "" {
		return "", false
	}
	return p.Version, true
}

// writeUpdateFloor writes the committed version floor.
func writeUpdateFloor(state, version string) error {
	return updateWriteFile(filepath.Join(state, "update", "floor"), []byte(version))
}

// osUpdateFS is the real-disk update.FS. Writes go to a temp file then rename;
// files are 0600.
type osUpdateFS struct{}

func (osUpdateFS) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }

func (osUpdateFS) WriteFile(p string, data []byte) error { return updateWriteFile(p, data) }

func (osUpdateFS) Rename(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }

func (osUpdateFS) Remove(p string) error { return os.Remove(p) }

func (osUpdateFS) Exists(p string) (bool, error) {
	_, err := os.Stat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// updateWriteFile writes data to p through a temp file in the same directory
// and renames it over p. The file is 0600.
func updateWriteFile(p string, data []byte) error {
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".skein-update-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, p)
}

// warnUpdateRebuild writes the fixed rebuild sentence when a rollback left the
// marker behind. It never rebuilds, restarts or schedules anything.
func warnUpdateRebuild(state string, stderr io.Writer) {
	if _, err := os.Stat(filepath.Join(state, "update", "rebuild")); err == nil {
		fmt.Fprintln(stderr, updateRebuildNotice)
	}
}
