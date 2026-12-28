// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package serverupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"feuerwache.local/monitor/internal/updates"
)

const (
	repository = "Smart-PSA-GmbH/ArgusWacht"
	feedURL    = "https://api.github.com/repos/" + repository + "/releases?per_page=30"
	assetBase  = "https://github.com/" + repository + "/releases/download/"
)

var busy = errors.New("Es läuft bereits eine Prüfung oder ein Server-Update")

type Manager struct {
	ctx        context.Context
	cancel     context.CancelFunc
	stopServer func()
	dir        string
	web        *http.Client
	mu         sync.Mutex
	workers    sync.WaitGroup
	status     Status
	offer      Release
}

func Open(parent context.Context, root, current string, stopServer func()) (*Manager, error) {
	if !updates.ValidVersion(current) || !Supported(runtime.GOOS, runtime.GOARCH) {
		return nil, invalidRelease
	}
	dir, err := updateDir(root)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Manager{ctx: ctx, cancel: cancel, dir: dir, stopServer: stopServer,
		web: &http.Client{Timeout: 3 * time.Minute, CheckRedirect: githubRedirect, Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second, IdleConnTimeout: 30 * time.Second,
		}}, status: Status{Current: current}}
	return m, nil
}

func githubRedirect(req *http.Request, via []*http.Request) error {
	if len(via) < 4 && req.URL.Scheme == "https" && req.URL.User == nil {
		switch req.URL.Host {
		case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
			return nil
		}
	}
	return http.ErrUseLastResponse
}

func (m *Manager) Start() {
	m.workers.Go(func() {
		_ = m.Check()
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-m.ctx.Done():
				return
			case <-ticker.C:
				_ = m.Check()
			}
		}
	})
}

// Close waits for in-flight checks and the staged file writer before switching.
func (m *Manager) Close() {
	m.mu.Lock()
	m.cancel()
	m.mu.Unlock()
	m.workers.Wait()
	m.web.CloseIdleConnections()
}

func (m *Manager) View() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := m.status
	if data, err := readSmall(filepath.Join(m.dir, "result.txt"), 1024); err == nil {
		status.Result = strings.TrimSpace(string(data))
	}
	return status
}

func (m *Manager) Check() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil || m.status.Checking || m.status.Pending {
		return busy
	}
	m.status.Checking = true
	m.status.Error = ""
	current := m.status.Current
	m.workers.Go(func() {
		ctx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
		defer cancel()
		offer, err := m.lookup(ctx, current)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.status.Checking = false
		m.status.Available = ""
		m.offer = Release{}
		if err != nil {
			m.status.Error = "Server-Updateprüfung fehlgeschlagen. GitHub-Verbindung und Release-Signatur prüfen."
			return
		}
		m.offer = offer
		m.status.Available = offer.Version
		m.status.Checked = time.Now().UTC().Format(time.RFC3339)
	})
	return nil
}

func (m *Manager) Approve(version string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil || m.status.Checking || m.status.Pending {
		return busy
	}
	if version != m.offer.Version || !newer(m.status.Current, version) {
		return errors.New("Diese Version steht nicht zur Freigabe bereit. Bitte erneut prüfen.")
	}
	m.status.Pending = true
	m.status.Error = ""
	offer := m.offer
	m.workers.Go(func() {
		if err := m.stage(offer); err != nil {
			m.mu.Lock()
			m.status.Pending = false
			m.status.Error = "Server-Update nicht übernommen. Download, Signatur und freien Speicher prüfen."
			m.mu.Unlock()
			return
		}
		m.stopServer()
	})
	return nil
}

func assetName() string { return "arguswacht-server-" + runtime.GOOS + "-" + runtime.GOARCH }

func (m *Manager) get(ctx context.Context, url string, limit int64) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ArgusWacht-Server-Update")
	resp, err := m.web.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit {
		resp.Body.Close()
		return nil, invalidRelease
	}
	return resp.Body, nil
}

func (m *Manager) metadata(ctx context.Context, url string, limit int64) ([]byte, error) {
	body, err := m.get(ctx, url, limit)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, invalidRelease
	}
	return data, nil
}

// Select by version rather than GitHub publication time. Stable installations
// stay on the stable channel. Only fixed GitHub URLs are ever requested.
func (m *Manager) lookup(ctx context.Context, current string) (Release, error) {
	data, err := m.metadata(ctx, feedURL, 4<<20)
	if err != nil {
		return Release{}, err
	}
	var releases []struct {
		Tag   string `json:"tag_name"`
		Draft bool   `json:"draft"`
		Pre   bool   `json:"prerelease"`
	}
	if json.Unmarshal(data, &releases) != nil || releases == nil {
		return Release{}, invalidRelease
	}
	best := current
	for _, item := range releases {
		if item.Draft || !newer(best, item.Tag) {
			continue
		}
		if (item.Pre || strings.Contains(item.Tag, "-rc.")) && !strings.Contains(current, "-rc.") {
			continue
		}
		best = item.Tag
	}
	if best == current {
		return Release{}, nil
	}
	return m.manifest(ctx, best)
}

func (m *Manager) manifest(ctx context.Context, version string) (Release, error) {
	data, err := m.metadata(ctx, assetBase+version+"/"+assetName()+".json", 4096)
	if err != nil {
		return Release{}, err
	}
	r, err := decodeRelease(data)
	if err != nil || r.Version != version {
		return Release{}, invalidRelease
	}
	return r, nil
}

func (m *Manager) stage(r Release) error {
	if Verify(r, runtime.GOOS, runtime.GOARCH) != nil {
		return invalidRelease
	}
	ctx, cancel := context.WithTimeout(m.ctx, 4*time.Minute)
	defer cancel()
	confirmed, err := m.manifest(ctx, r.Version)
	if err != nil || !bytes.Equal(confirmed.Signature, r.Signature) {
		return invalidRelease
	}
	body, err := m.get(ctx, assetBase+r.Version+"/"+assetName(), r.Size)
	if err != nil {
		return err
	}
	defer body.Close()
	f, err := os.CreateTemp(m.dir, ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	n, err := io.Copy(f, io.LimitReader(body, r.Size+1))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if n != r.Size || verifyBinary(f.Name(), r) != nil {
		return invalidRelease
	}
	if err = os.Chmod(f.Name(), 0700); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	path := binaryPath(m.dir, r.Version)
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err == nil {
		err = writeAtomic(filepath.Join(m.dir, "pending.json"), data)
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
