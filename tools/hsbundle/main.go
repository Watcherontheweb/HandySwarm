package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Tiny bundler for the HandySwarm web UI. It reads TypeScript output and
// dependency modules and writes one browser script plus one stylesheet.

type bundle struct {
	root    string
	modules map[string]string
	order   []string
	css     []string
	env     map[string]string
}

func main() {
	root := flag.String("root", "frontend", "frontend directory")
	out := flag.String("out", "frontend/dist", "output directory")
	backend := flag.String("backend", "go", "VITE_SKEIN_BACKEND value")
	devnode := flag.String("devnode", "", "VITE_SKEIN_DEVNODE value")
	entryName := flag.String("entry", "src/main.tsx", "entry")
	flag.Parse()
	abs, err := filepath.Abs(*root)
	if err != nil {
		fail(err)
	}
	release, _ := os.ReadFile(filepath.Join(abs, "..", "VERSION"))
	b := &bundle{root: abs, modules: map[string]string{}, env: map[string]string{"VITE_SKEIN_BACKEND": *backend, "VITE_SKEIN_DEVNODE": *devnode, "VITE_HANDYSWARM_VERSION": strings.TrimSpace(string(release))}}
	entry := filepath.Join(abs, *entryName)
	if err := b.add(entry); err != nil {
		fail(err)
	}
	if err := os.MkdirAll(filepath.Join(*out, "assets"), 0o755); err != nil {
		fail(err)
	}
	var js strings.Builder
	js.WriteString(runtime)
	for _, id := range b.order {
		fmt.Fprintf(&js, "define(%q, function(require, module, exports) {\n%s\n});\n", id, b.modules[id])
	}
	fmt.Fprintf(&js, "require(%q);\n", entry)
	bundled := strings.ReplaceAll(js.String(), filepath.ToSlash(abs)+"/", "")
	bundled = strings.ReplaceAll(bundled, abs+"/", "")
	css := strings.Join(b.css, "\n")
	jsName := "app." + contentHash([]byte(bundled)) + ".js"
	cssName := "app." + contentHash([]byte(css)) + ".css"
	if err := os.WriteFile(filepath.Join(*out, "assets", jsName), []byte(bundled), 0o644); err != nil {
		fail(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "assets", cssName), []byte(css), 0o644); err != nil {
		fail(err)
	}
	html, err := os.ReadFile(filepath.Join(abs, "index.html"))
	if err != nil {
		fail(err)
	}
	page := string(html)
	page = strings.ReplaceAll(page, "<!--CSP-->", `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'" />`)
	page = strings.ReplaceAll(page, "%APP_NAME%", "HandySwarm")
	page = strings.ReplaceAll(page, `<script type="module" src="/src/main.tsx"></script>`, `<script type="module" src="/assets/`+jsName+`"></script>`)
	page = strings.Replace(page, "</head>", `    <link rel="stylesheet" href="/assets/`+cssName+`">
  </head>`, 1)
	if err := os.WriteFile(filepath.Join(*out, "index.html"), []byte(page), 0o644); err != nil {
		fail(err)
	}
	if err := copyPublicTree(filepath.Join(abs, "public", "overview-art"), filepath.Join(*out, "overview-art")); err != nil {
		fail(err)
	}
	for _, name := range []string{"favicon.svg", "handyswarm-icon.svg"} {
		data, err := os.ReadFile(filepath.Join(abs, "public", name))
		if err != nil {
			fail(err)
		}
		if err := os.WriteFile(filepath.Join(*out, name), data, 0o644); err != nil {
			fail(err)
		}
	}
}

func contentHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

const runtime = `const modules = {};
function define(id, fn) { modules[id] = { fn: fn, exports: {}, loaded: false, loading: false }; }
function require(id) {
  const m = modules[id];
  if (!m) throw new Error('missing module ' + id);
  if (m.loaded) return m.exports;
  if (m.loading) return m.exports;
  m.loading = true;
  const module = { exports: m.exports };
  const result = m.fn(require, module, module.exports);
  m.exports = module.exports;
  if (result !== undefined) m.exports = result;
  m.loaded = true;
  return m.exports;
}
function interop(mod) {
  if (mod && mod.__esModule) return mod;
  const out = { __esModule: true, default: mod };
  if (mod && (typeof mod === 'object' || typeof mod === 'function')) {
    for (const k of Object.keys(mod)) out[k] = mod[k];
  }
  return out;
}
`

func (b *bundle) add(file string) error {
	file = filepath.Clean(file)
	if _, ok := b.modules[file]; ok {
		return nil
	}
	if strings.HasSuffix(file, ".css") {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		b.modules[file] = ""
		b.css = append(b.css, string(data))
		return nil
	}
	src, err := os.ReadFile(file)
		if err != nil {
		return err
	}
	b.modules[file] = ""
	code := string(src)
	var transformed string
	if isCJS(code) {
		transformed, err = b.transformCJS(file, code)
	} else {
		transformed, err = b.transformESM(file, code)
	}
	if err != nil {
		return err
	}
	b.modules[file] = transformed
	b.order = append(b.order, file)
	return nil
}

func isCJS(code string) bool {
	for _, line := range strings.Split(code, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "import ") || strings.HasPrefix(t, "export ") {
			return false
		}
	}
	return strings.Contains(code, "module.exports") || strings.Contains(code, "exports.") || regexp.MustCompile(`\brequire\(`).MatchString(code)
}

func (b *bundle) resolve(from, spec string) (string, error) {
	alias := map[string]string{
		"react":                 "lib/ui/react.js",
		"react/jsx-runtime":     "lib/ui/jsx-runtime.js",
		"react/jsx-dev-runtime": "lib/ui/jsx-runtime.js",
		"react-dom":             "lib/ui/dom.js",
		"react-dom/client":      "lib/ui/client.js",
		"react-dom/server":      "lib/ui/server.js",
	}
	if rel, ok := alias[spec]; ok {
		return resolveFile(filepath.Join(b.root, ".bundle-src", rel))
	}
	if strings.HasPrefix(spec, ".") {
		base := filepath.Join(filepath.Dir(from), spec)
		return resolveFile(base)
	}
	// bare package
	dir := filepath.Dir(from)
	for {
		cand := filepath.Join(dir, "node_modules", spec)
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return resolvePackage(cand, spec)
		}
		// spec may include subpath
		parts := strings.Split(spec, "/")
		pkg := parts[0]
		rest := ""
		if len(parts) > 1 {
			rest = strings.Join(parts[1:], "/")
		}
		if strings.HasPrefix(spec, "@") && len(parts) > 1 {
			pkg = parts[0] + "/" + parts[1]
			rest = strings.Join(parts[2:], "/")
		}
		cand = filepath.Join(dir, "node_modules", pkg)
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			if rest == "" {
				return resolvePackage(cand, ".")
			}
			return resolvePackageSubpath(cand, "./"+rest)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("cannot resolve %s from %s", spec, from)
}

func resolveFile(base string) (string, error) {
	cands := []string{base, base + ".js", base + ".ts", base + ".tsx", base + ".mjs", filepath.Join(base, "index.js")}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return filepath.Clean(c), nil
		}
	}
	return "", fmt.Errorf("cannot resolve file %s", base)
}

func resolvePackage(dir, _ string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return resolveFile(filepath.Join(dir, "index.js"))
	}
	var pkg struct {
		Exports any    `json:"exports"`
		Module  string `json:"module"`
		Main    string `json:"main"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return "", err
	}
	if pkg.Exports != nil {
		if p := exportTarget(pkg.Exports, "."); p != "" {
			return resolveFile(filepath.Join(dir, p))
		}
	}
	if pkg.Module != "" {
		return resolveFile(filepath.Join(dir, pkg.Module))
	}
	if pkg.Main != "" {
		return resolveFile(filepath.Join(dir, pkg.Main))
	}
	return resolveFile(filepath.Join(dir, "index.js"))
}

func resolvePackageSubpath(dir, sub string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err == nil {
		var pkg struct {
			Exports any `json:"exports"`
		}
		if json.Unmarshal(raw, &pkg) == nil && pkg.Exports != nil {
			if p := exportTarget(pkg.Exports, sub); p != "" {
				return resolveFile(filepath.Join(dir, p))
			}
		}
	}
	return resolveFile(filepath.Join(dir, sub))
}

func exportTarget(exports any, key string) string {
	switch v := exports.(type) {
	case string:
		if key == "." {
			return v
		}
	case map[string]any:
		if item, ok := v[key]; ok {
			return exportTarget(item, ".")
		}
		if key == "." {
			if item, ok := v["require"]; ok {
				return exportTarget(item, ".")
			}
			if item, ok := v["default"]; ok {
				return exportTarget(item, ".")
			}
			if item, ok := v["import"]; ok {
				return exportTarget(item, ".")
			}
		}
		for pattern, item := range v {
			if strings.HasSuffix(pattern, "*") {
				prefix := strings.TrimSuffix(pattern, "*")
				if strings.HasPrefix(key, prefix) {
					target := exportTarget(item, ".")
					return strings.Replace(target, "*", strings.TrimPrefix(key, prefix), 1)
				}
			}
		}
	}
	return ""
}

type token struct {
	kind string
	text string
}

func scan(src string) []token {
	var out []token
	i := 0
	for i < len(src) {
		c := src[i]
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			j := i + 2
			for j < len(src) && src[j] != '\n' {
				j++
			}
			out = append(out, token{"raw", src[i:j]})
			i = j
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			j := i + 2
			for j+1 < len(src) && !(src[j] == '*' && src[j+1] == '/') {
				j++
			}
			if j+1 < len(src) {
				j += 2
			}
			out = append(out, token{"raw", src[i:j]})
			i = j
			continue
		}
		if c == '/' && regexAllowed(out) {
			j := i + 1
			cls := false
			for j < len(src) {
				if src[j] == '\\' {
					j += 2
					continue
				}
				if src[j] == '[' {
					cls = true
				}
				if src[j] == ']' {
					cls = false
				}
				if src[j] == '/' && !cls {
					j++
					for j < len(src) && isIdent(src[j]) {
						j++
					}
					break
				}
				if src[j] == '\n' {
					break
				}
				j++
			}
			out = append(out, token{"raw", src[i:j]})
			i = j
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			j := i + 1
			for j < len(src) {
				if src[j] == '\\' {
					j += 2
					continue
				}
				if src[j] == c {
					j++
					break
				}
				j++
			}
			out = append(out, token{"str", src[i:j]})
			i = j
			continue
		}
		if isIdentStart(c) {
			j := i + 1
			for j < len(src) && isIdent(src[j]) {
				j++
			}
			out = append(out, token{"id", src[i:j]})
			i = j
			continue
		}
		out = append(out, token{"raw", src[i : i+1]})
		i++
	}
	return out
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}
func isIdent(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func unquote(s string) string {
	if len(s) >= 2 {
		return s[1 : len(s)-1]
	}
	return s
}

func (b *bundle) transformCJS(file, code string) (string, error) {
	toks := scan(code)
	var out strings.Builder
	for i := 0; i < len(toks); i++ {
		if toks[i].kind == "id" && toks[i].text == "require" && i+2 < len(toks) && toks[i+1].text == "(" && toks[i+2].kind == "str" {
			spec := unquote(toks[i+2].text)
			resolved, err := b.resolve(file, spec)
			if err != nil {
				return "", err
			}
			if err := b.add(resolved); err != nil {
				return "", err
			}
			out.WriteString("require(" + quote(resolved) + ")")
			i += 2
			if i+1 < len(toks) && toks[i+1].text == ")" {
				i++
			}
			continue
		}
		if toks[i].kind == "id" && toks[i].text == "process" {
			// process.env.NODE_ENV
			if i+4 < len(toks) && toks[i+1].text == "." && toks[i+2].text == "env" && toks[i+3].text == "." && toks[i+4].text == "NODE_ENV" {
				out.WriteString(`"production"`)
				i += 4
				continue
			}
		}
		out.WriteString(toks[i].text)
	}
	return out.String(), nil
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (b *bundle) transformESM(file, code string) (string, error) {
	code = replaceImportMeta(code, b.env)
	toks := scan(code)
	var out strings.Builder
	out.WriteString("")
	exports := []string{}
	i := 0
	skipSpace := func(i int) int {
		for i < len(toks) && strings.TrimSpace(toks[i].text) == "" && toks[i].kind != "str" {
			i++
		}
		return i
	}
	for i < len(toks) {
		if toks[i].kind == "id" && toks[i].text == "import" {
			// dynamic import(
			j := skipSpace(i + 1)
			if j < len(toks) && toks[j].text == "(" {
				k := skipSpace(j + 1)
				if k < len(toks) && toks[k].kind == "str" {
					resolved, err := b.resolve(file, unquote(toks[k].text))
					if err != nil {
						return "", err
					}
					if strings.HasSuffix(resolved, ".css") {
						if err := b.add(resolved); err != nil {
							return "", err
						}
						out.WriteString("Promise.resolve({})")
					} else {
						if err := b.add(resolved); err != nil {
							return "", err
						}
						out.WriteString("Promise.resolve(interop(require(" + quote(resolved) + ")))")
					}
					i = k + 1
					if i < len(toks) && toks[i].text == ")" {
						i++
					}
					continue
				}
			}
			stmt, next, err := b.readImport(file, toks, i)
			if err != nil {
				return "", err
			}
			out.WriteString(stmt)
			i = next
			continue
		}
		if toks[i].kind == "id" && toks[i].text == "export" {
			stmt, next, names, err := b.readExport(file, toks, i)
			if err != nil {
				return "", err
			}
			out.WriteString(stmt)
			exports = append(exports, names...)
			i = next
			continue
		}
		out.WriteString(toks[i].text)
		i++
	}
	for _, name := range exports {
		if strings.HasPrefix(name, "__default__:") {
			out.WriteString("\nexports.default = " + strings.TrimPrefix(name, "__default__:") + ";")
			continue
		}
		out.WriteString("\nexports." + name + " = " + name + ";")
	}
	out.WriteString("\nexports.__esModule = true;\n")
	return out.String(), nil
}

func replaceImportMeta(code string, env map[string]string) string {
	for k, v := range env {
		code = strings.ReplaceAll(code, "import.meta.env."+k, quote(v))
	}
	code = strings.ReplaceAll(code, "import.meta.env.DEV", "false")
	code = strings.ReplaceAll(code, "import.meta.env.PROD", "true")
	return code
}

func (b *bundle) readImport(file string, toks []token, i int) (string, int, error) {
	i++
	// collect until string spec and optional semicolon
	var parts []token
	for i < len(toks) {
		if toks[i].kind == "str" {
			spec := unquote(toks[i].text)
			i++
			if i < len(toks) && toks[i].text == ";" {
				i++
			}
			stmt, err := b.importStmt(file, parts, spec)
			return stmt, i, err
		}
		parts = append(parts, toks[i])
		i++
	}
	return "", i, fmt.Errorf("unterminated import in %s", file)
}

func joinTokens(parts []token) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.text)
	}
	return strings.TrimSpace(b.String())
}

func (b *bundle) importStmt(file string, parts []token, spec string) (string, error) {
	resolved, err := b.resolve(file, spec)
		if err != nil {
		return "", err
	}
	if err := b.add(resolved); err != nil {
		return "", err
	}
	if strings.HasSuffix(resolved, ".css") {
		return "", nil
	}
	clause := joinTokens(parts)
	clause = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(clause), "from"))
	load := "interop(require(" + quote(resolved) + "))"
	if clause == "" {
		return "require(" + quote(resolved) + ");\n", nil
	}
	if strings.HasPrefix(clause, "*") {
		// * as ns
		fields := strings.Fields(clause)
		name := fields[len(fields)-1]
		return "const " + name + " = " + load + ";\n", nil
	}
	if strings.HasPrefix(clause, "{") {
		return "const " + namedToDestructure(clause) + " = " + load + ";\n", nil
	}
	if strings.Contains(clause, ",") {
		defaultName, rest, _ := strings.Cut(clause, ",")
		rest = strings.TrimSpace(rest)
		var s string
		s += "const " + strings.TrimSpace(defaultName) + " = " + load + ".default;\n"
		if strings.HasPrefix(rest, "*") {
			fields := strings.Fields(rest)
			s += "const " + fields[len(fields)-1] + " = " + load + ";\n"
		} else {
			s += "const " + namedToDestructure(rest) + " = " + load + ";\n"
		}
		return s, nil
	}
	return "const " + clause + " = " + load + ".default;\n", nil
}

func namedToDestructure(clause string) string {
	clause = strings.TrimSpace(clause)
	clause = strings.TrimPrefix(clause, "{")
	clause = strings.TrimSuffix(clause, "}")
	var bits []string
	for _, part := range strings.Split(clause, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, " as ") {
			a, b, _ := strings.Cut(part, " as ")
			bits = append(bits, strings.TrimSpace(a)+": "+strings.TrimSpace(b))
		} else {
			bits = append(bits, part)
		}
	}
	return "{" + strings.Join(bits, ", ") + "}"
}

func (b *bundle) readExport(file string, toks []token, i int) (string, int, []string, error) {
	i++
	for i < len(toks) && strings.TrimSpace(toks[i].text) == "" {
		i++
	}
	if i >= len(toks) {
		return "", i, nil, fmt.Errorf("bad export in %s", file)
	}
	if toks[i].text == "default" {
		i++
		// export default function/class keep name? handle expression
		for i < len(toks) && strings.TrimSpace(toks[i].text) == "" {
			i++
		}
		if i < len(toks) && (toks[i].text == "function" || toks[i].text == "class" || toks[i].text == "async") {
			// keep declaration and assign default if named
			start := i
			// find name
			j := i
			if toks[j].text == "async" {
				j++
				for j < len(toks) && strings.TrimSpace(toks[j].text) == "" {
					j++
				}
			}
			kind := toks[j].text
			j++
			for j < len(toks) && strings.TrimSpace(toks[j].text) == "" {
				j++
			}
			name := ""
			if j < len(toks) && toks[j].kind == "id" {
				name = toks[j].text
			}
			if name == "" {
				// anonymous: export default function ()
				return "exports.default = " + kind + " ", i + 1, nil, nil
			}
			// emit declaration then assignment by scanning to end of declaration is hard.
			// Instead prefix nothing and append assignment after declaration using a marker.
			_ = start
			return kind + " ", j, []string{"__default__:" + name}, nil
		}
		return "exports.default = ", i, nil, nil
	}
	if toks[i].text == "{" {
		// export { a, b as c } or export { a } from 'x'
		i++
		var inner []token
		for i < len(toks) && toks[i].text != "}" {
			inner = append(inner, toks[i])
			i++
		}
		if i < len(toks) {
			i++
		}
		for i < len(toks) && strings.TrimSpace(toks[i].text) == "" {
			i++
		}
		if i < len(toks) && toks[i].text == "from" {
			i++
			for i < len(toks) && toks[i].kind != "str" {
				i++
			}
			spec := unquote(toks[i].text)
			i++
			if i < len(toks) && toks[i].text == ";" {
				i++
			}
			resolved, err := b.resolve(file, spec)
			if err != nil {
				return "", i, nil, err
			}
			if err := b.add(resolved); err != nil {
				return "", i, nil, err
			}
			var lines []string
			for _, part := range strings.Split(joinTokens(inner), ",") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				local, exported := part, part
				if strings.Contains(part, " as ") {
					local, exported, _ = strings.Cut(part, " as ")
					local = strings.TrimSpace(local)
					exported = strings.TrimSpace(exported)
				}
				lines = append(lines, "exports."+exported+" = interop(require("+quote(resolved)+"))["+quote(local)+"];")
			}
			return strings.Join(lines, "\n") + "\n", i, nil, nil
		}
		if i < len(toks) && toks[i].text == ";" {
			i++
		}
		var lines []string
		for _, part := range strings.Split(joinTokens(inner), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			local, exported := part, part
			if strings.Contains(part, " as ") {
				local, exported, _ = strings.Cut(part, " as ")
				local = strings.TrimSpace(local)
				exported = strings.TrimSpace(exported)
			}
			lines = append(lines, "exports."+exported+" = "+local+";")
		}
		return strings.Join(lines, "\n") + "\n", i, nil, nil
	}
	if toks[i].text == "*" {
		// export * from
		for i < len(toks) && toks[i].kind != "str" {
			i++
		}
		spec := unquote(toks[i].text)
		i++
		if i < len(toks) && toks[i].text == ";" {
			i++
		}
		resolved, err := b.resolve(file, spec)
		if err != nil {
			return "", i, nil, err
		}
		if err := b.add(resolved); err != nil {
			return "", i, nil, err
		}
		return "Object.assign(exports, interop(require(" + quote(resolved) + ")));\n", i, nil, nil
	}
	// export const/function/class/let/var
	decl := toks[i].text
	if decl == "async" {
		// export async function name
	}
	names := []string{}
	j := i
	if toks[j].text == "async" {
		j++
		for j < len(toks) && strings.TrimSpace(toks[j].text) == "" {
			j++
		}
	}
	if j < len(toks) && (toks[j].text == "function" || toks[j].text == "class") {
		j++
		for j < len(toks) && strings.TrimSpace(toks[j].text) == "" {
			j++
		}
		if j < len(toks) && toks[j].kind == "id" {
			names = append(names, toks[j].text)
		}
	} else if j < len(toks) && (toks[j].text == "const" || toks[j].text == "let" || toks[j].text == "var") {
		j++
		for j < len(toks) && strings.TrimSpace(toks[j].text) == "" {
			j++
		}
		if j < len(toks) && toks[j].kind == "id" {
			names = append(names, toks[j].text)
		}
	}
	return "", i, names, nil
}

func regexAllowed(out []token) bool {
	for i := len(out) - 1; i >= 0; i-- {
		if strings.TrimSpace(out[i].text) == "" {
			continue
		}
		if out[i].kind == "id" {
			switch out[i].text {
			case "return", "case", "throw", "else", "do", "typeof", "void", "delete", "in", "instanceof", "new":
				return true
			}
			return false
		}
		if out[i].kind == "str" {
			return false
		}
		t := out[i].text
		if t == ")" || t == "]" || t == "}" {
			return false
		}
		return true
	}
	return true
}

func copyPublicTree(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}
