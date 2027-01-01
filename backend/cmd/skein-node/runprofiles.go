package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type savedRun struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	DownloadID string             `json:"download_id"`
	Model      string             `json:"model"`
	Engine     string             `json:"engine"`
	Settings   localModelSettings `json:"settings"`
	Updated    int64              `json:"updated_ms"`
}

func (s *localModelServers) runsPath() string {
	return filepath.Join(filepath.Dir(s.path), "runs.json")
}

func (s *localModelServers) loadRuns() []savedRun {
	raw, err := os.ReadFile(s.runsPath())
	if err != nil {
		return []savedRun{}
	}
	var list []savedRun
	if json.Unmarshal(raw, &list) != nil || list == nil {
		return []savedRun{}
	}
	return list
}

func (s *localModelServers) storeRuns(list []savedRun) error {
	if err := os.MkdirAll(filepath.Dir(s.runsPath()), 0o700); err != nil {
		return err
	}
	return modelSaveJSON(s.runsPath(), list)
}

func newRunID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *localModelServers) saveRun(in savedRun) (savedRun, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 80 {
		return savedRun{}, errString("Use a run name of 1 to 80 characters.")
	}
	if in.Engine == "" {
		in.Engine = "llama.cpp"
	}
	if err := validateLocalSettings(in.Settings); err != nil {
		return savedRun{}, err
	}
	list := s.loadRuns()
	in.Updated = time.Now().UnixMilli()
	if in.ID == "" {
		in.ID = newRunID()
		list = append(list, in)
	} else {
		found := false
		for i := range list {
			if list[i].ID == in.ID {
				list[i] = in
				found = true
			}
		}
		if !found {
			list = append(list, in)
		}
	}
	return in, s.storeRuns(list)
}

func (s *localModelServers) deleteRun(id string) error {
	list := s.loadRuns()
	out := list[:0]
	for _, r := range list {
		if r.ID != id {
			out = append(out, r)
		}
	}
	return s.storeRuns(out)
}

func (s *localModelServers) duplicateRun(id string) (savedRun, error) {
	for _, r := range s.loadRuns() {
		if r.ID == id {
			r.ID = newRunID()
			r.Name = r.Name + " copy"
			r.Updated = time.Now().UnixMilli()
			list := append(s.loadRuns(), r)
			return r, s.storeRuns(list)
		}
	}
	return savedRun{}, errString("That saved run was not found.")
}
