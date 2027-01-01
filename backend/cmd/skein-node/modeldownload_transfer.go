package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"skeinworks/shim/internal/node/modelverify"
)

func (f *modelFlow) checkDownload(j *modelDownload, route string) error {
	if err := f.sourceAllowed(j.Source); err != nil {
		return err
	}
	if f.route() != route {
		return errors.New("The download connection setting changed. Resume to use the new setting.")
	}
	remaining := j.Size - j.Received
	if remaining < 0 {
		return errors.New("The saved download is larger than expected. Cancel it and start a new download.")
	}
	free, err := modelFreeDisk(f.dir)
	if err != nil {
		return errors.New("Free disk space could not be checked.")
	}
	if free < remaining+(16<<20) {
		return errors.New("There is not enough free disk space for this model. Free some space and try again.")
	}
	return nil
}

func (f *modelFlow) launchLocked(j *modelDownload) error {
	if f.closed {
		return errors.New("The app is shutting down.")
	}
	if _, ok := f.active[j.ID]; ok {
		return errors.New("This download is already running or still stopping.")
	}
	route := f.route()
	if err := f.checkDownload(j, route); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(f.dir, j.ID), 0o700); err != nil {
		return errors.New("The model storage folder could not be created.")
	}
	j.Status = "downloading"
	j.Error = ""
	j.Notice = ""
	j.Route = route
	j.Updated = time.Now().UnixMilli()
	if err := f.saveLocked(); err != nil {
		j.Status = "paused"
		return errors.New("The download state could not be saved.")
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &modelActiveDownload{cancel: cancel, done: make(chan struct{})}
	f.active[j.ID] = a
	go f.run(ctx, j, a, route)
	return nil
}

func (f *modelFlow) run(ctx context.Context, j *modelDownload, a *modelActiveDownload, route string) {
	monitorDone := make(chan struct{})
	go func() {
		timer := time.NewTimer(500 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-monitorDone:
				return
			case <-ctx.Done():
				return
			case <-timer.C:
				timer.Reset(500 * time.Millisecond)
				if f.route() != route {
					f.mu.Lock()
					if a.want == "" {
						a.want = "paused"
						a.reason = "The download connection setting changed. Resume to use the new setting."
					}
					f.mu.Unlock()
					a.cancel()
					return
				}
			}
		}
	}()

	err := f.transfer(ctx, j, route)
	close(monitorDone)

	f.mu.Lock()
	defer f.mu.Unlock()
	defer close(a.done)
	a.cancel()
	delete(f.active, j.ID)
	j.Updated = time.Now().UnixMilli()
	if j.Status != "verified" && j.Status != "quarantined" {
		switch {
		case a.want != "":
			j.Status = a.want
			j.Error = a.reason
		case err != nil:
			j.Status = "failed"
			j.Error = plainModelDownloadError(err, route)
		}
		if st, e := os.Lstat(f.partial(j)); e == nil {
			j.Received = st.Size()
		}
	}
	if e := f.saveLocked(); e != nil {
		j.Error = "The download state could not be saved. Check free disk space."
		if j.Status != "verified" {
			j.Status = "failed"
		}
	}
}

type modelPlainError string

func (e modelPlainError) Error() string { return string(e) }

func plainModelDownloadError(err error, route string) string {
	var p modelPlainError
	if errors.As(err, &p) {
		return string(p)
	}
	if errors.Is(err, syscall.ENOSPC) {
		return "The disk is full. Free some space, then resume the download."
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return "The model file could not be read or written. Check free disk space and folder permissions."
	}
	if route == "tor" {
		return "The Tor connection failed or was interrupted. Check that Tor is running, then resume. The app did not switch to a direct connection."
	}
	return "The connection to the model source failed or was interrupted. Check your network, then resume."
}

func (f *modelFlow) transfer(ctx context.Context, j *modelDownload, route string) error {
	partial, final := f.partial(j), f.final(j)
	// Recover if the app stopped after moving a fully downloaded file.
	if _, err := os.Lstat(final); err == nil {
		return f.verifyFile(ctx, j, final)
	}
	if st, err := os.Lstat(partial); err == nil {
		if !st.Mode().IsRegular() {
			return modelPlainError("The saved download is not a regular file.")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(partial, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	offset := info.Size()
	if offset > j.Size {
		return modelPlainError("The saved download is larger than expected. Cancel it and start a new download.")
	}
	if offset < j.Size {
		if f.route() != route {
			return modelPlainError("The download connection setting changed. Resume to use the new setting.")
		}
		client, err := f.client(route)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, j.URL, nil)
		if err != nil {
			return modelPlainError("The model source address is invalid.")
		}
		req.Header.Set("User-Agent", "HandySwarm/1.0")
		req.Header.Set("Accept-Encoding", "identity")
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		idle := time.AfterFunc(90*time.Second, cancel)
		defer idle.Stop()
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			if offset > 0 {
				if err := file.Truncate(0); err != nil {
					return err
				}
				offset = 0
				f.mu.Lock()
				j.Received = 0
				j.Notice = "The source does not support resuming, so this download started again from the beginning."
				f.mu.Unlock()
				if free, e := modelFreeDisk(f.dir); e != nil || free < j.Size+(16<<20) {
					return modelPlainError("There is not enough free disk space for this model. Free some space and try again.")
				}
			}
		case http.StatusPartialContent:
			want := fmt.Sprintf("bytes %d-%d/%d", offset, j.Size-1, j.Size)
			if resp.Header.Get("Content-Range") != want {
				return modelPlainError("The source returned an unexpected part of the file. The download was stopped.")
			}
		case http.StatusUnauthorized, http.StatusForbidden:
			return modelPlainError("The source refused access to this model. It may require approval or a sign-in at the publisher.")
		case http.StatusNotFound, http.StatusGone:
			return modelPlainError("The source no longer has this model file. Return to the recommendation and check the source again.")
		case http.StatusTooManyRequests:
			return modelPlainError("The source is limiting requests. Wait a while, then resume.")
		default:
			return modelPlainError(fmt.Sprintf("The source could not send the model (HTTP %d). Resume to try again.", resp.StatusCode))
		}
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			return err
		}
		buf := make([]byte, 128*1024)
		sinceCheck := 0
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				idle.Reset(90 * time.Second)
				if f.route() != route {
					return modelPlainError("The download connection setting changed. Resume to use the new setting.")
				}
				if offset+int64(n) > j.Size {
					return modelPlainError("The source sent more data than the file size you approved. Cancel this download and check the source.")
				}
				wn, werr := file.Write(buf[:n])
				offset += int64(wn)
				f.mu.Lock()
				j.Received = offset
				f.mu.Unlock()
				if werr != nil {
					return werr
				}
				sinceCheck += n
				if sinceCheck >= 8<<20 {
					sinceCheck = 0
					if free, e := modelFreeDisk(f.dir); e != nil || free < 16<<20 {
						return modelPlainError("The disk is almost full. Free some space, then resume the download.")
					}
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return rerr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if err := file.Sync(); err != nil {
			return err
		}
		if offset != j.Size {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return modelPlainError("The download ended before the whole file arrived. Resume to continue.")
		}
	}
	if err := file.Close(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return f.verifyFile(ctx, j, partial)
}

type modelContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r modelContextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

func modelScanGGUF(ctx context.Context, path, sum string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	res, err := modelverify.Verify(modelContextReader{ctx: ctx, r: file}, sum)
	if err != nil {
		return err
	}
	if !res.Loadable() || res.Format != modelverify.FormatGGUF {
		return errors.New("not a loadable GGUF model")
	}
	return nil
}

func (f *modelFlow) verifyFile(ctx context.Context, j *modelDownload, path string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.mu.Lock()
	j.Status = "verifying"
	f.mu.Unlock()
	scan := func(p string) error { return modelScanGGUF(ctx, p, j.SHA256) }
	outcome, err := modelverify.VerifyDownloadedTo(path, filepath.Join(f.dir, j.ID, "quarantine"), modelverify.PlanInfo{
		ExpectedSHA256: j.SHA256, Licence: j.License,
	}, scan)
	if ctx.Err() != nil {
		// A pause during verification interrupts the scan. Restore the retained
		// file; resuming verifies it again before it can be used.
		if outcome == modelverify.OutcomeQuarantined {
			qdir := filepath.Join(f.dir, j.ID, "quarantine")
			if e := os.Rename(filepath.Join(qdir, filepath.Base(path)), path); e != nil {
				return e
			}
		}
		return ctx.Err()
	}
	f.m.mu.Lock()
	f.m.appendVerifyLogLocked(modelVerifyLogEntry{
		Path: j.ID + "/model.gguf", SHA256: j.SHA256, Outcome: string(outcome),
		Quarantine: outcome == modelverify.OutcomeQuarantined,
	})
	f.m.mu.Unlock()
	if outcome != modelverify.OutcomeVerified || err != nil {
		if outcome == modelverify.OutcomeQuarantined {
			f.mu.Lock()
			j.Status = "quarantined"
			if errors.Is(err, modelverify.ErrDownloadMismatch) {
				j.Error = "The downloaded file does not match the publisher's checksum. It was quarantined and cannot be started."
			} else {
				j.Error = "The downloaded file is not a valid supported model. It was quarantined and cannot be started."
			}
			f.mu.Unlock()
			return nil
		}
		return modelPlainError("The downloaded file could not be verified and will not be used.")
	}
	if path != f.final(j) {
		if err := os.Rename(path, f.final(j)); err != nil {
			return err
		}
	}
	f.mu.Lock()
	j.Status = "verified"
	j.Received = j.Size
	j.Error = ""
	f.mu.Unlock()
	return nil
}

func (f *modelFlow) close() {
	f.mu.Lock()
	f.closed = true
	var waits []chan struct{}
	for _, a := range f.active {
		if a.want == "" {
			a.want = "paused"
		}
		a.cancel()
		waits = append(waits, a.done)
	}
	f.mu.Unlock()
	for _, d := range waits {
		<-d
	}
	if f.extraClose != nil {
		f.extraClose()
	}
}

func (f *modelFlow) list() []modelDownload {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]modelDownload, 0, len(f.jobs))
	for _, j := range f.jobs {
		out = append(out, *j)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Updated != out[j].Updated {
			return out[i].Updated > out[j].Updated
		}
		return out[i].ID < out[j].ID
	})
	return out
}
