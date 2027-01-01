# Repository check tools

Three small Python tools live in `tools/`. They run offline and need nothing beyond the Python standard library. They read the tree and write nothing, except `licence-audit.py --write-go-inventory`, which rewrites `tools/go-licences.txt`.

## tools/licence-audit.py

Lists every third-party piece of the build with its licence:

- every vendored Go module (`backend/vendor/modules.txt`, licence read from the module's own licence file), or, when `backend/vendor` is absent, the checked-in inventory `tools/go-licences.txt`;
- every npm package in `frontend/package-lock.json`, with the licence the lock file records.

Usage: `python3 tools/licence-audit.py [--root DIR] [--check] [--allowlist FILE] [--write-go-inventory]`

- Without `--check` it prints the list and exits `0`.
- With `--check` it compares the list against `tools/third-party-allowlist.txt` (or the file given by `--allowlist`). A dependency that is missing from the allowlist, or whose licence differs from the one recorded there, is a finding.
- `--write-go-inventory` regenerates `tools/go-licences.txt` from the current vendored tree. Run it after a dependency change, then read the diff.

Exit codes: `0` clean, `1` findings to review, `2` error (for example a missing input file).

Important: the third-party allowlist records what is installed. It is not an approval. A human still has to read every entry and confirm the licence before a release goes out.

## tools/sbom.py

Writes a software bill of materials in CycloneDX JSON format, one component per Go module and npm package, with name, version and licence. It reads the same inputs as the licence audit, so the two agree.

Usage: `python3 tools/sbom.py [--root DIR] [-o FILE]`. Without `-o` it writes to standard output.

## tools/privacy-audit.py

Scans the repository for anything that should not be committed: real personal details or details of a real machine. It reports one line per hit, by rule:

- home and workspace absolute paths;
- private and LAN addresses;
- tailnet host names;
- owner persona and staff names;
- machine names;
- email addresses.

Usage: `python3 tools/privacy-audit.py [--root DIR] [--json]`

- `--root DIR` scans a directory other than the repository root.
- `--json` prints the findings as JSON instead of text.
- `tools/privacy-allow.txt` exempts known-safe findings, one `path:rule` per line. Add an exemption only with a reason; an empty or missing file exempts nothing.

Exit codes: `0` clean, `1` hits found, `2` error.

## Running the tests

Run the audit test scripts from the repository root:

```
python3 tools/licence-audit.test.py
python3 tools/privacy-audit.test.py
```

They use temporary directories and synthetic data.
