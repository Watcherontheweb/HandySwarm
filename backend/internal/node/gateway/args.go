package gateway

import "strconv"

// flagNames is the one table of llama-server flag spellings. A wrong
// spelling is a one-line fix here. FLAG: confirm on the model host with
// llama-server --help.
var flagNames = struct {
	model          string
	host           string
	parallel       string
	ctxSize        string
	noWebUI        string
	noContextShift string
	cacheReuse     string
	cacheRAM       string
	jinja          string
}{
	model:          "--model",
	host:           "--host",
	parallel:       "--parallel",
	ctxSize:        "--ctx-size",
	noWebUI:        "--no-webui",
	noContextShift: "--no-context-shift",
	cacheReuse:     "--cache-reuse",
	cacheRAM:       "--cache-ram",
	jinja:          "--jinja",
}

// ServerConfig describes the model server this node starts.
type ServerConfig struct {
	Model  string
	Socket string
	Slots  int
	Ctx    int
}

// ServerArgs builds the llama-server argument list. It always carries the
// flags that turn the browser interface off, context shift off, the host
// prompt cache off (no cache reuse, zero cache memory) and never a slot
// save path option. It also passes --jinja so the server uses the model chat
// template and can return structured tool calls.
func ServerArgs(c ServerConfig) []string {
	return []string{
		flagNames.model, c.Model,
		flagNames.host, c.Socket,
		flagNames.parallel, strconv.Itoa(c.Slots),
		flagNames.ctxSize, strconv.Itoa(c.Ctx),
		flagNames.noWebUI,
		flagNames.noContextShift,
		flagNames.cacheReuse, "0",
		flagNames.cacheRAM, "0",
		flagNames.jinja,
	}
}
