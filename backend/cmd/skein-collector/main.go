// Command skein-collector operates the SkeinWorks community benchmark collector
// and offline-signing export/verify tooling.
//
// Strict zero-IP-logging policy: the HTTP server never reads, stores, or logs
// client IP addresses or identifying headers. It never holds private signing
// keys: daily recommendations and versioned benchmark standards are exported
// unsigned for offline Ed25519 signing and verified before being served.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/recfile"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "export-unsigned":
		return runExportUnsigned(args[1:], stdout, stderr)
	case "verify-signed":
		return runVerifySigned(args[1:], stdout, stderr)
	case "query":
		return runQuery(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		if strings.HasPrefix(args[0], "-") {
			return runLegacyCollect(args, stdout, stderr)
		}
		fmt.Fprintf(stderr, "skein-collector: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  skein-collector serve -state DIR [-listen ADDR] [-pub-key FILE] [-signed-feed FILE] [-signed-standards FILE] [-tls-cert FILE -tls-key FILE]")
	fmt.Fprintln(w, "  skein-collector export-unsigned -state DIR -out DIR [-suite-version V] [-category-list-version V] [-day YYYY-MM-DD] [-options FILE]")
	fmt.Fprintln(w, "  skein-collector verify-signed -pub-key FILE -in FILE -sig FILE [-kind feed|standards|raw]")
	fmt.Fprintln(w, "  skein-collector query -state DIR (-model ID | -card MODEL [-card-count N]) [-include-low-n] [-top N]")
	fmt.Fprintln(w, "  skein-collector -in DIR -out FILE   (legacy batch directory export)")
}

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skein-collector serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8790", "listen address")
	stateDir := fs.String("state", "", "directory for de-identified aggregate bucket state")
	pubKeyPath := fs.String("pub-key", "", "path to Ed25519 public key for verifying signed feeds")
	signedFeedPath := fs.String("signed-feed", "", "path to signed daily recommendations feed JSON")
	signedFeedSig := fs.String("signed-feed-sig", "", "path to Ed25519 signature for -signed-feed (default: <signed-feed>.sig)")
	signedStdPath := fs.String("signed-standards", "", "path to signed benchmark standards manifest JSON")
	signedStdSig := fs.String("signed-standards-sig", "", "path to Ed25519 signature for -signed-standards (default: <signed-standards>.sig)")
	tlsCert := fs.String("tls-cert", "", "optional TLS certificate path for direct HTTPS")
	tlsKey := fs.String("tls-key", "", "optional TLS private key path for direct HTTPS")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*stateDir) == "" {
		fmt.Fprintln(stderr, "skein-collector serve: -state is required")
		return 2
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		fmt.Fprintln(stderr, "skein-collector serve: -tls-cert and -tls-key must be set together")
		return 2
	}

	var pubKey ed25519.PublicKey
	if *pubKeyPath != "" {
		raw, err := os.ReadFile(*pubKeyPath)
		if err != nil {
			fmt.Fprintf(stderr, "skein-collector serve: read public key: %v\n", err)
			return 2
		}
		pk, err := collector.DecodePublicKey(raw)
		if err != nil {
			fmt.Fprintf(stderr, "skein-collector serve: %v\n", err)
			return 2
		}
		pubKey = pk
	}

	store, err := collector.OpenStore(*stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "skein-collector serve: open state: %v\n", err)
		return 2
	}

	logger := log.New(stdout, "skein-collector ", log.LUTC)
	srv := collector.NewServer(store, pubKey, logger)

	if *signedFeedPath != "" {
		if len(pubKey) == 0 {
			fmt.Fprintln(stderr, "skein-collector serve: -pub-key is required when -signed-feed is set")
			return 2
		}
		sigPath := *signedFeedSig
		if sigPath == "" {
			sigPath = *signedFeedPath + ".sig"
		}
		payload, sig, err := readPayloadAndSig(*signedFeedPath, sigPath)
		if err != nil {
			fmt.Fprintf(stderr, "skein-collector serve: read signed feed: %v\n", err)
			return 2
		}
		if err := srv.LoadSignedFeed(payload, sig); err != nil {
			fmt.Fprintf(stderr, "skein-collector serve: verify signed feed: %v\n", err)
			return 2
		}
	}

	if *signedStdPath != "" {
		if len(pubKey) == 0 {
			fmt.Fprintln(stderr, "skein-collector serve: -pub-key is required when -signed-standards is set")
			return 2
		}
		sigPath := *signedStdSig
		if sigPath == "" {
			sigPath = *signedStdPath + ".sig"
		}
		payload, sig, err := readPayloadAndSig(*signedStdPath, sigPath)
		if err != nil {
			fmt.Fprintf(stderr, "skein-collector serve: read signed standards: %v\n", err)
			return 2
		}
		if err := srv.LoadSignedStandards(payload, sig); err != nil {
			fmt.Fprintf(stderr, "skein-collector serve: verify signed standards: %v\n", err)
			return 2
		}
	}

	httpSrv := collector.NewHTTPServer(*listen, srv.Handler())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			errCh <- httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()

	logger.Printf("event=listening addr=%s tls=%t", *listen, *tlsCert != "")

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "skein-collector serve: %v\n", err)
			return 1
		}
		return 0
	}
}

func runExportUnsigned(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skein-collector export-unsigned", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state", "", "directory containing collector bucket state")
	outDir := fs.String("out", "", "output directory for unsigned feed, standards, and SHA-256 manifest")
	suiteVer := fs.String("suite-version", "", "suite_version override (default: from aggregates)")
	catVer := fs.String("category-list-version", "cats-1", "category_list_version")
	day := fs.String("day", "", "UTC published day YYYY-MM-DD (default: latest bucket day)")
	optPath := fs.String("options", "", "optional JSON file containing candidate community.OptItem entries")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*stateDir) == "" || strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(stderr, "usage: skein-collector export-unsigned -state DIR -out DIR")
		return 2
	}
	store, err := collector.OpenStore(*stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "skein-collector export-unsigned: %v\n", err)
		return 2
	}
	var candidates []community.OptItem
	if *optPath != "" {
		raw, err := os.ReadFile(*optPath)
		if err != nil {
			fmt.Fprintf(stderr, "skein-collector export-unsigned: read options: %v\n", err)
			return 2
		}
		if err := json.Unmarshal(raw, &candidates); err != nil {
			fmt.Fprintf(stderr, "skein-collector export-unsigned: decode options: %v\n", err)
			return 2
		}
	}
	res, err := store.ExportUnsigned(*outDir, collector.ExportOptions{
		SuiteVersion:        *suiteVer,
		CategoryListVersion: *catVer,
		PublishedDay:        *day,
		IssueKind:           issueKind(),
		CandidateOptions:    candidates,
	})
	if err != nil {
		fmt.Fprintf(stderr, "skein-collector export-unsigned: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "exported feed=%s sha256=%s standards=%s sha256=%s items=%d options=%d dropped=%d\n",
		res.FeedPath, res.FeedSHA256, res.StandardsPath, res.StandardsSHA256,
		res.FeedItems, res.KeptOptions, res.DroppedOptions)
	return 0
}

func runVerifySigned(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skein-collector verify-signed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pubKeyPath := fs.String("pub-key", "", "path to Ed25519 public key file")
	inPath := fs.String("in", "", "path to signed JSON payload file")
	sigPath := fs.String("sig", "", "path to Ed25519 signature file")
	kind := fs.String("kind", "auto", "payload kind: auto, feed, standards, or raw")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pubKeyPath == "" || *inPath == "" || *sigPath == "" {
		fmt.Fprintln(stderr, "usage: skein-collector verify-signed -pub-key FILE -in FILE -sig FILE [-kind auto|feed|standards|raw]")
		return 2
	}
	pkRaw, err := os.ReadFile(*pubKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "skein-collector verify-signed: read public key: %v\n", err)
		return 2
	}
	pubKey, err := collector.DecodePublicKey(pkRaw)
	if err != nil {
		fmt.Fprintf(stderr, "skein-collector verify-signed: %v\n", err)
		return 2
	}
	payload, sig, err := readPayloadAndSig(*inPath, *sigPath)
	if err != nil {
		fmt.Fprintf(stderr, "skein-collector verify-signed: %v\n", err)
		return 2
	}

	resolved := strings.ToLower(strings.TrimSpace(*kind))
	if resolved == "" || resolved == "auto" {
		var probe struct {
			FormatVersion string `json:"format_version"`
		}
		if json.Unmarshal(payload, &probe) == nil {
			switch probe.FormatVersion {
			case collector.FeedFormatVersion:
				resolved = "feed"
			case collector.StandardsFormatVersion:
				resolved = "standards"
			default:
				resolved = "raw"
			}
		} else {
			resolved = "raw"
		}
	}

	switch resolved {
	case "feed":
		vf, err := collector.LoadSignedFeed(pubKey, payload, sig)
		if err != nil {
			fmt.Fprintf(stderr, "skein-collector verify-signed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "verified kind=feed day=%s sha256=%s\n", vf.Feed.PublishedDay, vf.SHA256)
		return 0
	case "standards":
		vs, err := collector.LoadSignedStandards(pubKey, payload, sig)
		if err != nil {
			fmt.Fprintf(stderr, "skein-collector verify-signed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "verified kind=standards suite=%s day=%s sha256=%s\n", vs.Manifest.SuiteVersion, vs.Manifest.PublishedDay, vs.SHA256)
		return 0
	case "raw":
		if err := collector.VerifyEd25519(pubKey, payload, sig); err != nil {
			fmt.Fprintf(stderr, "skein-collector verify-signed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "verified kind=raw sha256=%s\n", collector.SHA256Hex(payload))
		return 0
	default:
		fmt.Fprintf(stderr, "skein-collector verify-signed: unknown -kind %q\n", *kind)
		return 2
	}
}

func runQuery(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skein-collector query", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state", "", "directory containing collector bucket state")
	model := fs.String("model", "", "model_id to summarize")
	card := fs.String("card", "", "card_model to summarize")
	cardCount := fs.Int("card-count", 0, "optional card count filter for -card")
	lowN := fs.Bool("include-low-n", false, "include buckets backed by fewer than the Sybil quorum of batches")
	top := fs.Int("top", 10, "maximum ranked entries per list")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*stateDir) == "" || (*model == "") == (*card == "") {
		fmt.Fprintln(stderr, "usage: skein-collector query -state DIR (-model ID | -card MODEL [-card-count N]) [-include-low-n] [-top N]")
		return 2
	}
	store, err := collector.OpenStore(*stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "skein-collector query: %v\n", err)
		return 2
	}
	opts := collector.QueryOptions{IncludeLowN: *lowN, CardCount: *cardCount, TopN: *top}
	var res any
	if *model != "" {
		res = store.QueryModel(*model, opts)
	} else {
		res = store.QueryCard(*card, opts)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintf(stderr, "skein-collector query: %v\n", err)
		return 1
	}
	return 0
}

func readPayloadAndSig(payloadPath, sigPath string) ([]byte, []byte, error) {
	payload, err := os.ReadFile(payloadPath)
	if err != nil {
		return nil, nil, err
	}
	sigRaw, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, nil, err
	}
	sig, err := collector.DecodeSignature(sigRaw)
	if err != nil {
		return nil, nil, err
	}
	return payload, sig, nil
}

func runLegacyCollect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skein-collector", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inDir := fs.String("in", "", "directory of batch JSON files")
	outPath := fs.String("out", "", "path of the unsigned issue JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *inDir == "" || *outPath == "" {
		fmt.Fprintln(stderr, "usage: skein-collector -in DIR -out FILE")
		return 2
	}
	if _, err := Collect(*inDir, *outPath); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintln(stdout, "wrote", *outPath)
	return 0
}

// Collect ingests every batch in dir and writes the unsigned issue to out.
// A single refusal stops the run and nothing is written.
func Collect(dir, out string) (int, error) {
	paths, err := batchFiles(dir)
	if err != nil {
		return 0, err
	}
	c := collector.New()
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return 0, errors.New("collector: a batch file could not be read")
		}
		if _, err := c.IngestRaw(raw); err != nil {
			return 0, fmt.Errorf("collector: %s: %w", filepath.Base(p), err)
		}
	}
	issue, err := collector.BuildIssue(issueKind(), c.Publish())
	if err != nil {
		return 0, err
	}
	raw, err := issue.Bytes()
	if err != nil {
		return 0, err
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return 0, err
	}
	buf.WriteByte('\n')
	if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
		return 0, errors.New("collector: the issue could not be written")
	}
	return c.Len(), nil
}

func batchFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("collector: the batch directory could not be read")
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		out = append(out, filepath.Join(dir, e.Name()))
	}
	sort.Strings(out)
	return out, nil
}

func issueKind() string {
	kinds := recfile.Kinds()
	if len(kinds) == 0 {
		return ""
	}
	return kinds[0]
}
