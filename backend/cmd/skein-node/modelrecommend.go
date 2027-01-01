package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type settingRecommendation struct {
	Source      string             `json:"source"`
	SourceLabel string             `json:"source_label"`
	Detail      string             `json:"detail"`
	Settings    localModelSettings `json:"settings"`
	Temperature float64            `json:"temperature,omitempty"`
	Benchmarked bool               `json:"benchmarked,omitempty"`
}

type peerModelSetting struct {
	SHA256      string             `json:"sha256"`
	Name        string             `json:"name"`
	File        string             `json:"file"`
	Family      string             `json:"family"`
	Settings    localModelSettings `json:"settings"`
	Benchmarked bool               `json:"benchmarked"`
	Node        string             `json:"node"`
}

type communityPreset struct {
	Family      string
	Context     int
	Batch       int
	Flash       string
	Cache       string
	Temperature float64
}

var communityPresets = []communityPreset{
	{Family: "qwen", Context: 8192, Batch: 512, Flash: "on", Cache: "q8_0", Temperature: 0.7},
	{Family: "llama", Context: 8192, Batch: 512, Flash: "on", Cache: "f16", Temperature: 0.6},
	{Family: "gemma", Context: 8192, Batch: 512, Flash: "on", Cache: "f16", Temperature: 0.7},
	{Family: "mistral", Context: 8192, Batch: 512, Flash: "on", Cache: "f16", Temperature: 0.7},
	{Family: "phi", Context: 4096, Batch: 512, Flash: "on", Cache: "f16", Temperature: 0.7},
	{Family: "granite", Context: 8192, Batch: 512, Flash: "on", Cache: "f16", Temperature: 0.6},
	{Family: "deepseek", Context: 8192, Batch: 512, Flash: "on", Cache: "q8_0", Temperature: 0.6},
}

func modelFamily(name string) string {
	n := strings.ToLower(name)
	for _, f := range []string{"qwen", "llama", "gemma", "mistral", "phi", "granite", "deepseek", "mixtral"} {
		if strings.Contains(n, f) {
			if f == "mixtral" {
				return "mistral"
			}
			return f
		}
	}
	return ""
}

func (s *localModelServers) downloadInfo(id string) (modelDownload, bool) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	j, ok := s.f.jobs[id]
	if !ok || j == nil {
		return modelDownload{}, false
	}
	return *j, true
}

func estimateSettings(size int64, name string) (localModelSettings, float64, string) {
	hw := probeLocalHardware()
	st := defaultLocalModelSettings()
	sizeGB := float64(size) / (1 << 30)
	detail := "Estimated from this computer"
	if hw.GPUCount > 0 {
		detail += ": " + hw.GPUClass + ", about " + itoaSmall(hw.VRAMGB) + " GB VRAM, " + itoaSmall(hw.RAMGB) + " GB RAM."
		usable := float64(hw.VRAMGB) - 1.5
		if usable < 1 {
			usable = 1
		}
		if sizeGB+1.0 <= usable {
			st.Device = "nvidia"
			st.GPULayers = 999
			st.FlashAttention = "on"
			if sizeGB+2.5 <= usable {
				st.Context = 8192
			} else {
				st.Context = 4096
				st.CacheType = "q8_0"
			}
		} else if float64(hw.RAMGB) > sizeGB+2 {
			st.Device = "nvidia"
			// Partial offload: keep a share of layers on the GPU.
			layers := int(usable / sizeGB * 32)
			if layers < 1 {
				layers = 1
			}
			if layers > 32 {
				layers = 32
			}
			st.GPULayers = layers
			st.Context = 4096
			st.CacheType = "q8_0"
			st.FlashAttention = "auto"
		} else {
			st.Device = "cpu"
			st.GPULayers = 0
		}
	} else {
		st.Device = "cpu"
		detail += ": no NVIDIA GPU, " + itoaSmall(hw.RAMGB) + " GB RAM."
		if hw.RAMGB >= 16 {
			st.Context = 4096
		} else {
			st.Context = 2048
		}
	}
	_ = name
	return st, 0.7, detail
}

func (s *localModelServers) localSavedRecommendations(d modelDownload) []settingRecommendation {
	out := []settingRecommendation{}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.profiles {
		if p == nil {
			continue
		}
		if p.SHA256 != "" && p.SHA256 == d.SHA256 || p.DownloadID == d.ID {
			out = append(out, settingRecommendation{
				Source: "saved", SourceLabel: "Saved on this computer",
				Detail: "Saved setup for " + p.Name, Settings: p.Settings,
			})
		}
	}
	return out
}

func (m *lanPeerManager) fetchPeerModelSettings(ctx context.Context, peer lanPeerRecord) ([]peerModelSetting, error) {
	url := "http://" + strings.TrimPrefix(strings.TrimRight(peer.Addr, "/"), "http://") + "/lan/v1/model-settings"
	req, err := m.newSignedRequest(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errString("peer settings HTTP")
	}
	var payload struct {
		Settings []peerModelSetting `json:"settings"`
		Shared   bool               `json:"shared"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Settings, nil
}

func (s *localModelServers) swarmRecommendations(ctx context.Context, d modelDownload) ([]settingRecommendation, string) {
	p := s.f.p
	if p == nil || p.lanPeer == nil {
		return nil, "No swarm network connection is available on this computer."
	}
	peers := p.lanPeer.PairedPeers()
	if len(peers) == 0 {
		return nil, "No other HandySwarm computers are paired, so no swarm settings were available. There is no network-wide shared settings service beyond paired computers."
	}
	family := modelFamily(d.Name + " " + d.File + " " + d.ModelID)
	out := []settingRecommendation{}
	reached := 0
	for _, peer := range peers {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		list, err := p.lanPeer.fetchPeerModelSettings(cctx, peer)
		cancel()
		if err != nil {
			continue
		}
		reached++
		for _, item := range list {
			sameFile := d.SHA256 != "" && item.SHA256 == d.SHA256
			sameFamily := family != "" && item.Family == family
			if !sameFile && !sameFamily {
				continue
			}
			label := "Swarm node: " + peer.DisplayName
			detail := "Saved setup on " + peer.DisplayName
			if item.Benchmarked {
				detail = "Benchmarked setup on " + peer.DisplayName
			}
			if sameFile {
				detail += " for the same model file."
			} else {
				detail += " for the same model family (" + family + ")."
			}
			out = append(out, settingRecommendation{
				Source: "swarm", SourceLabel: label, Detail: detail,
				Settings: item.Settings, Benchmarked: item.Benchmarked,
			})
		}
	}
	note := ""
	if reached == 0 {
		note = "Paired computers could not be reached, or they do not share model settings."
	} else if len(out) == 0 {
		note = "Paired computers were checked, but none had saved or benchmarked settings for this model."
	}
	return out, note
}

func communityRecommendation(d modelDownload) (settingRecommendation, bool) {
	family := modelFamily(d.Name + " " + d.File + " " + d.ModelID)
	for _, p := range communityPresets {
		if p.Family == family {
			st := defaultLocalModelSettings()
			st.Context = p.Context
			st.Batch = p.Batch
			st.FlashAttention = p.Flash
			st.CacheType = p.Cache
			hw := probeLocalHardware()
			if hw.GPUCount > 0 {
				st.Device = "nvidia"
				st.GPULayers = 999
			}
			return settingRecommendation{
				Source: "community", SourceLabel: "Community preset",
				Detail:   "Bundled community preset for the " + family + " family.",
				Settings: st, Temperature: p.Temperature,
			}, true
		}
	}
	return settingRecommendation{}, false
}

func (s *localModelServers) recommend(ctx context.Context, downloadID string) (map[string]any, error) {
	d, ok := s.downloadInfo(downloadID)
	if !ok {
		return nil, errString("Choose a model first.")
	}
	recs := []settingRecommendation{}
	swarm, note := s.swarmRecommendations(ctx, d)
	recs = append(recs, swarm...)
	recs = append(recs, s.localSavedRecommendations(d)...)
	if c, ok := communityRecommendation(d); ok {
		recs = append(recs, c)
	}
	est, temp, detail := estimateSettings(d.Size, d.Name)
	recs = append(recs, settingRecommendation{
		Source: "estimate", SourceLabel: "Estimate for this computer",
		Detail: detail, Settings: est, Temperature: temp,
	})
	chosen := recs[0]
	return map[string]any{
		"recommendations": recs,
		"suggested":       chosen,
		"network_note":    note,
		"model":           d.Name,
		"sha256":          d.SHA256,
	}, nil
}

func (s *localModelServers) peerSettingsPayload() []peerModelSetting {
	out := []peerModelSetting{}
	s.mu.Lock()
	list := s.copiesLocked()
	s.mu.Unlock()
	for _, p := range list {
		d, _ := s.downloadInfo(p.DownloadID)
		bench := false
		s.mu.Lock()
		t := s.tuningLocked()
		if run := t.runs[p.ID]; run != nil && run.Applied != "" {
			bench = true
		}
		s.mu.Unlock()
		out = append(out, peerModelSetting{
			SHA256: p.SHA256, Name: p.Name, File: d.File,
			Family:   modelFamily(p.Name + " " + d.File + " " + d.ModelID),
			Settings: p.Settings, Benchmarked: bench,
		})
	}
	return out
}

var _ = os.ErrNotExist
var _ = filepath.Separator
