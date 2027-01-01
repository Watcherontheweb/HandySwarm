package chattools

import (
	"crypto/sha256"
	"hash"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"unicode/utf8"
)

const (
	toolWriteFile  = "write_file"
	toolRunCommand = "run_command"
)

// Authorization is an opaque capability value issued by the caller's policy /
// approval layer after policy and passkey checks succeed. Its fields are
// unexported so it cannot be created accidentally by a struct literal; every
// WriteFile and RunCommand call verifies that the Authorization is valid and
// cryptographically bound to the exact bot workspace and canonical arguments.
type Authorization struct {
	tool   string
	botID  string
	digest [32]byte
	valid  bool
}

// Digest returns the hex-encoded canonical argument digest for audit logging.
// It returns an empty string for an invalid/zero Authorization.
func (a Authorization) Digest() string {
	if !a.valid {
		return ""
	}
	return hex.EncodeToString(a.digest[:])
}

// Valid reports whether the Authorization was constructed by an Authorize*
// function.
func (a Authorization) Valid() bool {
	return a.valid
}

// AuthorizeWriteFile returns an Authorization bound to the exact canonical
// write_file arguments for botID. Callers must only invoke this after policy
// and human approval checks have succeeded.
func AuthorizeWriteFile(botID string, req WriteFileRequest) (Authorization, error) {
	if err := ValidateBotID(botID); err != nil {
		return Authorization{}, err
	}
	d, err := canonicalWriteFileDigest(botID, req)
	if err != nil {
		return Authorization{}, err
	}
	return Authorization{
		tool:   toolWriteFile,
		botID:  botID,
		digest: d,
		valid:  true,
	}, nil
}

// AuthorizeRunCommand returns an Authorization bound to the exact canonical
// run_command arguments for botID. Callers must only invoke this after policy
// and human approval checks have succeeded.
func AuthorizeRunCommand(botID string, req RunCommandRequest) (Authorization, error) {
	if err := ValidateBotID(botID); err != nil {
		return Authorization{}, err
	}
	d, err := canonicalRunCommandDigest(botID, req)
	if err != nil {
		return Authorization{}, err
	}
	return Authorization{
		tool:   toolRunCommand,
		botID:  botID,
		digest: d,
		valid:  true,
	}, nil
}

func (a Authorization) verify(tool, botID string, want [32]byte) error {
	if !a.valid || a.tool != tool || a.botID != botID {
		return refuse(CodeUnauthorized, "missing or mismatched tool authorization")
	}
	if subtle.ConstantTimeCompare(a.digest[:], want[:]) != 1 {
		return refuse(CodeUnauthorized, "tool authorization does not match canonical arguments")
	}
	return nil
}

func writeLenPrefixed(h hash.Hash, s string) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
	h.Write(buf[:])
	h.Write([]byte(s))
}

func canonicalWriteFileDigest(botID string, req WriteFileRequest) ([32]byte, error) {
	var zero [32]byte
	canonPath, err := ValidateRelPath(req.Path, false)
	if err != nil {
		return zero, err
	}
	mode := req.Mode
	if mode != WriteModeOverwrite && mode != WriteModeAppend {
		return zero, refuse(CodeInvalidArgument, "write mode must be overwrite or append")
	}
	if !utf8.ValidString(req.Content) {
		return zero, refuse(CodeInvalidArgument, "write content must be valid UTF-8")
	}
	if len(req.Content) > MaxWriteBytes {
		return zero, refuse(CodeSizeExceeded, "write content exceeds maximum size")
	}
	contentHash := sha256.Sum256([]byte(req.Content))
	h := sha256.New()
	writeLenPrefixed(h, toolWriteFile)
	writeLenPrefixed(h, botID)
	writeLenPrefixed(h, canonPath)
	writeLenPrefixed(h, string(mode))
	h.Write(contentHash[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func canonicalRunCommandDigest(botID string, req RunCommandRequest) ([32]byte, error) {
	var zero [32]byte
	if err := validateArgv(req.Argv); err != nil {
		return zero, err
	}
	canonCwd := "."
	if req.Cwd != "" {
		var err error
		canonCwd, err = ValidateRelPath(req.Cwd, true)
		if err != nil {
			return zero, err
		}
	}
	h := sha256.New()
	writeLenPrefixed(h, toolRunCommand)
	writeLenPrefixed(h, botID)
	writeLenPrefixed(h, canonCwd)
	var countBuf [8]byte
	binary.BigEndian.PutUint64(countBuf[:], uint64(len(req.Argv)))
	h.Write(countBuf[:])
	for _, arg := range req.Argv {
		writeLenPrefixed(h, arg)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}
