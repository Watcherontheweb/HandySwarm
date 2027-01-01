// Package chattools implements the HandySwarm 0.1 chat bot tool primitives:
// per-bot confined workspaces, four cross-platform file tools through os.Root,
// and Linux bwrap command execution.
//
// This package returns results and typed refusals only. It never decides
// policy or approval; mutating and execution entry points require an explicit
// Authorization bound to the exact canonical arguments.
//
// Security invariant: no prompt text, token, key, argument value, or file path
// ever appears in a Refusal or error string returned by this package.
package chattools

import "errors"

// RefusalCode is a fixed machine-readable reason why a tool call was refused.
type RefusalCode string

const (
	CodeInvalidBotID        RefusalCode = "invalid_bot_id"
	CodeInvalidArgument     RefusalCode = "invalid_argument"
	CodeInvalidPath         RefusalCode = "invalid_path"
	CodePathEscape          RefusalCode = "path_escape"
	CodeSymlinkForbidden    RefusalCode = "symlink_forbidden"
	CodeHardlinkForbidden   RefusalCode = "hardlink_forbidden"
	CodeVCSMetadata         RefusalCode = "vcs_metadata_forbidden"
	CodeSpecialFile         RefusalCode = "special_file_forbidden"
	CodeBinaryFile          RefusalCode = "binary_file_forbidden"
	CodeSizeExceeded        RefusalCode = "size_exceeded"
	CodeDepthExceeded       RefusalCode = "depth_exceeded"
	CodeCountExceeded       RefusalCode = "count_exceeded"
	CodeTimeout             RefusalCode = "timeout"
	CodeUnauthorized        RefusalCode = "unauthorized"
	CodeSandboxUnavailable        RefusalCode = "sandbox_unavailable"
	CodeResourceLimitsUnavailable RefusalCode = "resource_limits_unavailable"
	CodePlatformUnsupported RefusalCode = "platform_unsupported"
	CodeNotFound            RefusalCode = "not_found"
	CodeNotDirectory        RefusalCode = "not_directory"
	CodeIsDirectory         RefusalCode = "is_directory"
	CodeDiskFull            RefusalCode = "disk_full"
	CodeWorkspaceError      RefusalCode = "workspace_error"
	CodeExecFailed          RefusalCode = "exec_failed"
)

// Refusal is a typed, path-free and secret-free refusal error.
type Refusal struct {
	Code    RefusalCode
	Message string
}

func (r *Refusal) Error() string {
	if r == nil {
		return ""
	}
	return string(r.Code) + ": " + r.Message
}

func refuse(code RefusalCode, msg string) error {
	return &Refusal{Code: code, Message: msg}
}

// AsRefusal extracts a *Refusal from err when present.
func AsRefusal(err error) (*Refusal, bool) {
	var r *Refusal
	if errors.As(err, &r) && r != nil {
		return r, true
	}
	return nil, false
}

// IsCode reports whether err is a *Refusal carrying the given code.
func IsCode(err error, code RefusalCode) bool {
	r, ok := AsRefusal(err)
	return ok && r.Code == code
}
