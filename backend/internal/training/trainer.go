package training

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// HardwareInfo captures detected local GPU/RAM headroom for preflight checks.
type HardwareInfo struct {
	VRAMGB int `json:"vram_gb"`
	RAMGB  int `json:"ram_gb"`
}

// TrainRequest describes a single LoRA training run against a frozen base GGUF.
type TrainRequest struct {
	RunID         string `json:"run_id"`
	Model         string `json:"model"`
	BaseModelPath string `json:"base_model_path,omitempty"`
	BaseQuant     string `json:"base_quant"`
	DatasetPath   string `json:"dataset_path"`
	OutputDir     string `json:"output_dir"`
	Rank          int    `json:"rank,omitempty"`
	Alpha         int    `json:"alpha,omitempty"`
	Epochs        int    `json:"epochs,omitempty"`
}

// PreflightResult reports hardware, quantization, and trainer readiness before
// launching an external trainer process.
type PreflightResult struct {
	OK               bool     `json:"ok"`
	Warnings         []string `json:"warnings,omitempty"`
	Blockers         []string `json:"blockers,omitempty"`
	Quantization     string   `json:"quantization,omitempty"`
	BaseModelSHA256  string   `json:"base_model_sha256,omitempty"`
	TrainerAvailable bool     `json:"trainer_available"`
	TrainerName      string   `json:"trainer_name,omitempty"`
}

// TrainResult is produced by an ExternalTrainer execution.
type TrainResult struct {
	AdapterPath     string `json:"adapter_path"`
	AdapterSHA256   string `json:"adapter_sha256"`
	BaseModelSHA256 string `json:"base_model_sha256"`
	TrainerName     string `json:"trainer_name"`
	TrainerVersion  string `json:"trainer_version"`
}

// RunRecord persists one training run lifecycle and preflight result.
type RunRecord struct {
	ID            string          `json:"id"`
	Model         string          `json:"model"`
	DatasetID     string          `json:"dataset_id,omitempty"`
	BaseQuant     string          `json:"base_quant,omitempty"`
	Status        string          `json:"status"`
	Preflight     PreflightResult `json:"preflight"`
	AdapterID     string          `json:"adapter_id,omitempty"`
	Error         string          `json:"error,omitempty"`
	CreatedAtMs   int64           `json:"created_at_ms"`
	CompletedAtMs int64           `json:"completed_at_ms,omitempty"`
}

// ExternalTrainer executes a user-installed Apache-2.0 local LoRA trainer
// (e.g. Unsloth core CLI). SkeinWorks never bundles weights or AGPL code.
type ExternalTrainer interface {
	Name() string
	Train(ctx context.Context, req TrainRequest, pol Policy) (TrainResult, error)
}

// IsLowBitQuant reports whether a quantization string represents a 1-bit or
// 2-bit quant that is unsuitable as a LoRA training base.
func IsLowBitQuant(quant string) bool {
	q := strings.ToUpper(strings.TrimSpace(quant))
	if q == "" {
		return false
	}
	for _, marker := range []string{"IQ1", "IQ2", "Q1_", "Q2_", "1BIT", "2BIT", "1-BIT", "2-BIT"} {
		if strings.Contains(q, marker) {
			return true
		}
	}
	return false
}

// PreflightCheck validates quantization, VRAM/RAM headroom, and external
// trainer availability before any training job starts.
func PreflightCheck(req TrainRequest, pol Policy, hw HardwareInfo) PreflightResult {
	res := PreflightResult{
		OK:           true,
		Quantization: strings.TrimSpace(req.BaseQuant),
		TrainerName:  "unsloth-apache2-cli",
	}

	if IsLowBitQuant(req.BaseQuant) {
		res.Warnings = append(res.Warnings, "1-bit and 2-bit quantized bases mostly absorb quantization rounding error during LoRA training; prefer 4-bit or higher (e.g. Q4_K_M or UD-Q4_K_XL).")
		res.Blockers = append(res.Blockers, "low_bit_quant_blocked")
	}

	if hw.VRAMGB > 0 && hw.VRAMGB < 6 {
		res.Blockers = append(res.Blockers, "insufficient_vram_under_6gb")
	} else if hw.VRAMGB > 0 && pol.MaxVRAMGB > hw.VRAMGB {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Policy max VRAM (%d GB) exceeds detected VRAM (%d GB); offload will spill to system RAM.", pol.MaxVRAMGB, hw.VRAMGB))
	}

	if hw.RAMGB > 0 && hw.RAMGB < 16 {
		res.Blockers = append(res.Blockers, "insufficient_system_ram_under_16gb")
	} else if hw.RAMGB > 0 && hw.RAMGB < 32 {
		res.Warnings = append(res.Warnings, "Less than 32 GB system RAM detected; large offloaded GGUF training runs may be slow.")
	}

	tp := strings.TrimSpace(pol.ExternalTrainerPath)
	if tp == "" {
		res.TrainerAvailable = false
		res.Blockers = append(res.Blockers, "external_trainer_not_configured")
	} else {
		fi, err := os.Lstat(tp)
		if err != nil {
			res.TrainerAvailable = false
			res.Blockers = append(res.Blockers, "external_trainer_missing")
		} else if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() {
			res.TrainerAvailable = false
			res.Blockers = append(res.Blockers, "external_trainer_invalid_file")
		} else {
			res.TrainerAvailable = true
		}
	}

	if bp := strings.TrimSpace(req.BaseModelPath); bp != "" {
		h, err := FileSHA256(bp)
		if err != nil {
			res.Blockers = append(res.Blockers, "base_model_unreadable")
		} else {
			res.BaseModelSHA256 = h
		}
	}

	if len(res.Blockers) > 0 {
		res.OK = false
	}
	return res
}

// FileSHA256 computes the SHA-256 hex digest of a regular file, refusing symlinks.
func FileSHA256(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("symlink_refused")
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("not_regular_file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// UnslothCLITrainer invokes a user-installed external Unsloth Apache-2.0 CLI
// script directly without a shell and verifies base-model SHA-256 integrity
// before and after execution.
type UnslothCLITrainer struct{}

func (UnslothCLITrainer) Name() string { return "unsloth-apache2-cli" }

func (u UnslothCLITrainer) Train(ctx context.Context, req TrainRequest, pol Policy) (TrainResult, error) {
	tp := strings.TrimSpace(pol.ExternalTrainerPath)
	if tp == "" {
		return TrainResult{}, errors.New("external_trainer_not_configured")
	}
	if !filepath.IsAbs(tp) {
		return TrainResult{}, errors.New("bad_external_trainer_path")
	}
	fi, err := os.Lstat(tp)
	if err != nil {
		return TrainResult{}, fmt.Errorf("external_trainer_missing: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() {
		return TrainResult{}, errors.New("external_trainer_invalid_file")
	}

	var baseBefore string
	if bp := strings.TrimSpace(req.BaseModelPath); bp != "" {
		baseBefore, err = FileSHA256(bp)
		if err != nil {
			return TrainResult{}, fmt.Errorf("base_model_hash_before: %w", err)
		}
	}

	if err := ensurePrivateDir(req.OutputDir); err != nil {
		return TrainResult{}, err
	}
	outAdapter := filepath.Join(req.OutputDir, "adapter.gguf")
	rank := req.Rank
	if rank <= 0 {
		rank = 16
	}
	alpha := req.Alpha
	if alpha <= 0 {
		alpha = 16
	}
	epochs := req.Epochs
	if epochs <= 0 {
		epochs = 1
	}

	args := []string{
		"--model", req.Model,
		"--dataset", req.DatasetPath,
		"--output-adapter", outAdapter,
		"--rank", strconv.Itoa(rank),
		"--alpha", strconv.Itoa(alpha),
		"--epochs", strconv.Itoa(epochs),
		"--max-vram-gb", strconv.Itoa(pol.MaxVRAMGB),
		"--offline",
	}
	if bp := strings.TrimSpace(req.BaseModelPath); bp != "" {
		args = append(args, "--base-model", bp)
	}

	cmd := exec.CommandContext(ctx, tp, args...)
	cmd.Env = append(os.Environ(),
		"HF_HUB_OFFLINE=1",
		"TRANSFORMERS_OFFLINE=1",
		"WANDB_DISABLED=true",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 240 {
			msg = msg[:240]
		}
		return TrainResult{}, fmt.Errorf("trainer_failed: %w (%s)", err, msg)
	}

	if bp := strings.TrimSpace(req.BaseModelPath); bp != "" {
		baseAfter, err := FileSHA256(bp)
		if err != nil {
			return TrainResult{}, fmt.Errorf("base_model_hash_after: %w", err)
		}
		if baseAfter != baseBefore {
			return TrainResult{}, errors.New("base_model_integrity_mismatch")
		}
	}

	adapterHash, err := FileSHA256(outAdapter)
	if err != nil {
		return TrainResult{}, fmt.Errorf("adapter_output_missing: %w", err)
	}
	return TrainResult{
		AdapterPath:     outAdapter,
		AdapterSHA256:   adapterHash,
		BaseModelSHA256: baseBefore,
		TrainerName:     u.Name(),
		TrainerVersion:  "external",
	}, nil
}
