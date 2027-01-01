package setupclone

import (
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "skeinworks/shim/internal/sqlitedrv"
)

const maxReadBytes = 8 << 20

func exists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st != nil
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// readFile reads a regular file (following symlinks only when the target is a
// regular file) and records it as read. Files over the limit are skipped.
func (s *scanner) readFile(p string) ([]byte, bool) {
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxReadBytes {
		return nil, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	s.read[p] = true
	return b, true
}

func (s *scanner) readJSON(p string, out any) bool {
	b, ok := s.readFile(p)
	if !ok {
		return false
	}
	return json.Unmarshal(b, out) == nil
}

func (s *scanner) noteDir(p string) {
	if isDir(p) {
		s.read[p] = true
	}
}

func listDir(p string) []os.DirEntry {
	es, err := os.ReadDir(p)
	if err != nil {
		return nil
	}
	return es
}

// walkFiles lists regular files under root up to maxDepth.
func walkFiles(root string, maxDepth int) []string {
	var out []string
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if len(out) > 5000 {
			return
		}
		for _, e := range listDir(dir) {
			p := filepath.Join(dir, e.Name())
			if e.IsDir() {
				if depth < maxDepth && !strings.HasPrefix(e.Name(), ".") {
					walk(p, depth+1)
				}
				continue
			}
			out = append(out, p)
		}
	}
	if isDir(root) {
		walk(root, 0)
	}
	sort.Strings(out)
	return out
}

func hasExt(p string, exts ...string) bool {
	e := strings.ToLower(filepath.Ext(p))
	for _, x := range exts {
		if e == x {
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + many
}

// yamlScalar finds "key: value" at the top level or nested (first match) in a
// simple YAML file. Good enough for model names and keys in tool configs.
func yamlScalar(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v = strings.TrimSpace(v)
		if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		v = strings.Trim(v, "\"'")
		if v != "" {
			return v
		}
	}
	return ""
}

// yamlBlock returns the indented lines under "key:" joined, for prompts.
func yamlBlock(text, key string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		t := strings.TrimSpace(line)
		k, v, ok := strings.Cut(t, ":")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v = strings.TrimSpace(v)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if v != "" && v != "|" && v != ">" && v != "|-" && v != ">-" {
			return strings.Trim(v, "\"'")
		}
		var out []string
		for _, l := range lines[i+1:] {
			if strings.TrimSpace(l) == "" {
				out = append(out, "")
				continue
			}
			ind := len(l) - len(strings.TrimLeft(l, " "))
			if ind <= indent {
				break
			}
			out = append(out, strings.TrimSpace(l))
		}
		return strings.TrimSpace(strings.Join(out, "\n"))
	}
	return ""
}

// envFileKeys returns KEY=VALUE pairs from a .env file.
func envFileKeys(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		t = strings.TrimPrefix(t, "export ")
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), "\"'")
	}
	return out
}

// openSQLiteRO opens a database read-only and immutable, so SQLite never
// writes journal or WAL files next to the original app's database.
func (s *scanner) openSQLiteRO(p string) *sql.DB {
	if !exists(p) {
		return nil
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(p)}
	db, err := sql.Open("sqlite3", u.String()+"?mode=ro&immutable=1")
	if err != nil {
		return nil
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil
	}
	s.read[p] = true
	return db
}

func tableColumns(db *sql.DB, table string) map[string]bool {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt any
		if rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk) == nil {
			cols[name] = true
		}
	}
	return cols
}

// pngText reads tEXt/iTXt chunks of a PNG (character cards store JSON there).
func pngText(b []byte) map[string]string {
	out := map[string]string{}
	if len(b) < 8 || string(b[1:4]) != "PNG" {
		return out
	}
	i := 8
	for i+8 <= len(b) {
		n := int(binary.BigEndian.Uint32(b[i : i+4]))
		typ := string(b[i+4 : i+8])
		if n < 0 || i+12+n > len(b) {
			break
		}
		data := b[i+8 : i+8+n]
		switch typ {
		case "tEXt":
			if k, v, ok := strings.Cut(string(data), "\x00"); ok {
				out[k] = v
			}
		case "iTXt":
			parts := strings.SplitN(string(data), "\x00", 5)
			if len(parts) == 5 && parts[1] == "\x00" {
				out[parts[0]] = parts[4]
			}
		}
		i += 12 + n
		if typ == "IEND" {
			break
		}
	}
	return out
}

func decodeMaybeBase64JSON(s string) map[string]any {
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) == nil {
		return m
	}
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s)); err == nil {
		if json.Unmarshal(raw, &m) == nil {
			return m
		}
	}
	return nil
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func num(m map[string]any, keys ...string) *float64 {
	for _, k := range keys {
		if v, ok := m[k].(float64); ok {
			f := v
			return &f
		}
	}
	return nil
}

var _ = io.EOF
