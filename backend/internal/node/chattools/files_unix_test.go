//go:build unix

package chattools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func simulatedDiskFullErr() error {
	return syscall.ENOSPC
}

func TestS2_UnixWorkspaceMode0700(t *testing.T) {
	mgr, ws, _ := mustOpenWorkspace(t, "bot-perm")
	for _, p := range []string{mgr.BaseDir(), ws.Dir()} {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("Lstat(%q): %v", p, err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("dir %q mode = %o, want 0700", p, info.Mode().Perm())
		}
	}
}

func TestS2_UnixFIFODoesNotHang(t *testing.T) {
	_, ws, _ := mustOpenWorkspace(t, "bot-fifo")
	fifoPath := filepath.Join(ws.Dir(), "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	if _, err := ReadFile(ctx, ws, ReadFileRequest{Path: "pipe.fifo"}); !IsCode(err, CodeSpecialFile) {
		t.Fatalf("ReadFile on FIFO: got %v, want CodeSpecialFile", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("ReadFile on FIFO took too long: %v", time.Since(start))
	}

	wreq := WriteFileRequest{Path: "pipe.fifo", Content: "data", Mode: WriteModeOverwrite}
	auth, err := AuthorizeWriteFile(ws.BotID(), wreq)
	if err != nil {
		t.Fatalf("AuthorizeWriteFile: %v", err)
	}
	if _, err := WriteFile(ctx, ws, wreq, auth); !IsCode(err, CodeSpecialFile) {
		t.Fatalf("WriteFile on FIFO: got %v, want CodeSpecialFile", err)
	}

	if sres, err := SearchFiles(ctx, ws, SearchFilesRequest{Query: "anything"}); err != nil || len(sres.Matches) != 0 {
		t.Fatalf("SearchFiles with FIFO failed or hung: res=%+v err=%v", sres, err)
	}
}

func TestS2_UnixSymlinkSwapRaceNeverLeaksOutside(t *testing.T) {
	_, ws, stateDir := mustOpenWorkspace(t, "bot-race")

	outsideSecret := filepath.Join(stateDir, "race-secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("RACE_OUTSIDE_SECRET"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	target := filepath.Join(ws.Dir(), "swap.txt")
	if err := os.WriteFile(target, []byte("SAFE_INSIDE"), 0o600); err != nil {
		t.Fatalf("write inside: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Remove(target)
			if i%2 == 0 {
				_ = os.Symlink(outsideSecret, target)
			} else {
				_ = os.WriteFile(target, []byte("SAFE_INSIDE"), 0o600)
			}
		}
	}()

	for i := 0; i < 200; i++ {
		res, err := ReadFile(context.Background(), ws, ReadFileRequest{Path: "swap.txt"})
		if err == nil {
			if strings.Contains(res.Content, "RACE_OUTSIDE_SECRET") {
				close(stop)
				wg.Wait()
				t.Fatalf("CRITICAL: symlink swap race leaked outside secret!")
			}
		} else if !IsCode(err, CodeSymlinkForbidden) && !IsCode(err, CodePathEscape) && !IsCode(err, CodeNotFound) {
			close(stop)
			wg.Wait()
			t.Fatalf("unexpected error during swap race: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}
