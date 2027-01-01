package lifecycle

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// DefaultSigningHost is the signing host name a standalone desktop install
// uses when the settings file does not name one. "localhost" makes the node
// serve its signing pages over plain http on the loopback address.
const DefaultSigningHost = "localhost"

// FillNodeDefaults gives a standalone desktop install sensible per-user
// values for any of node.state, node.socket and node.signing_host that the
// settings file leaves empty, so a fresh install starts its bundled node.
// Values that are already set are never changed. A config that attaches to
// a node that is already running (node.url) is left alone. base is the
// per-user folder that holds the settings file. It reports whether it
// filled anything in.
func FillNodeDefaults(n *NodeConfig, base string) bool {
	if n.URL != "" || base == "" {
		return false
	}
	changed := false
	if n.State == "" {
		n.State = filepath.Join(base, "node-state")
		changed = true
	}
	if n.Socket == "" {
		state := n.State
		if !filepath.IsAbs(state) {
			state = filepath.Join(base, state)
		}
		n.Socket = filepath.Join(state, "run", "node.sock")
		changed = true
	}
	if n.SigningHost == "" {
		n.SigningHost = DefaultSigningHost
		changed = true
	}
	return changed
}

// SaveNodeDefaults writes the filled-in node.state, node.socket and
// node.signing_host back to the settings file at path, keeping every other
// setting exactly as it was. Fields that are already set in the file are
// never overwritten. A missing file is created.
func SaveNodeDefaults(path string, n NodeConfig) error {
	doc := map[string]json.RawMessage{}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &doc); err != nil {
			return err
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return err
	}
	node := map[string]json.RawMessage{}
	if raw, ok := doc["node"]; ok && len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &node); err != nil {
			return err
		}
	}
	setIfEmpty := func(key, val string) {
		if val == "" {
			return
		}
		if raw, ok := node[key]; ok {
			var s string
			if json.Unmarshal(raw, &s) == nil && s != "" {
				return
			}
		}
		v, _ := json.Marshal(val)
		node[key] = v
	}
	setIfEmpty("state", n.State)
	setIfEmpty("socket", n.Socket)
	setIfEmpty("signing_host", n.SigningHost)
	nb, err := json.Marshal(node)
	if err != nil {
		return err
	}
	doc["node"] = nb
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
