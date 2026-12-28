// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package updates

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"feuerwache.local/monitor/internal/policy"
	"feuerwache.local/monitor/internal/releasefeed"
)

//go:embed client.pub
var publisherHex string

func OfficialPublisher() []byte {
	key, err := hex.DecodeString(strings.TrimSpace(publisherHex))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}
	return key
}

// Restrict the catalog to the release the operator installed on the server.
// A site with an existing (even unreadable) local catalog never changes keys.
type officialCatalog struct {
	version string
	web     *releasefeed.Client
	wake    chan struct{}
	status  map[string]string // guarded by Hub.mu
}

func (h *Hub) StartOfficial(ctx context.Context, version string) {
	h.startCatalog(ctx, version, OfficialPublisher(), releasefeed.NewClient())
}

func (h *Hub) startCatalog(ctx context.Context, version string, pub []byte, web *releasefeed.Client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.catalog != "official" || h.official != nil {
		return
	}
	if !ValidVersion(version) || len(pub) != ed25519.PublicKeySize {
		h.catalog = "invalid"
		return
	}
	o := &officialCatalog{version: version, web: web, wake: make(chan struct{}, 1), status: make(map[string]string)}
	h.official = o
	h.publisher = pub
	go func() {
		defer web.CloseIdleConnections()
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.mu.Lock()
				o.retry()
				h.mu.Unlock()
			case <-o.wake:
				for ctx.Err() == nil {
					platform, arch, ok := h.nextPackage()
					if !ok {
						break
					}
					r, err := o.load(ctx, h.dir, platform, arch, pub)
					target := platform + "/" + arch
					h.mu.Lock()
					if err != nil {
						o.status[target] = "failed"
					} else {
						h.releases[target] = &r
						delete(o.status, target)
					}
					h.mu.Unlock()
				}
			}
		}
	}()
	o.signal()
}

func (o *officialCatalog) signal() {
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

func (o *officialCatalog) retry() {
	for target, status := range o.status {
		if status == "failed" {
			delete(o.status, target)
		}
	}
	o.signal()
}

func (h *Hub) packageStatus(target string) string {
	if h.releases[target] != nil {
		return "verified"
	}
	if h.catalog != "official" {
		return "local_missing"
	}
	if h.official != nil && h.official.status[target] != "" {
		return h.official.status[target]
	}
	return "waiting"
}

func (h *Hub) nextPackage() (string, string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.prune()
	for _, c := range h.clients {
		target := c.Platform + "/" + c.Arch
		if h.packageStatus(target) == "waiting" {
			h.official.status[target] = "loading"
			return c.Platform, c.Arch, true
		}
	}
	return "", "", false
}

func (o *officialCatalog) load(ctx context.Context, dir, platform, arch string, pub []byte) (Release, error) {
	if !ValidTarget(platform, arch) || !ValidVersion(o.version) {
		return Release{}, invalid
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return Release{}, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return Release{}, invalid
	}
	path := BinaryPath(dir, platform, arch)
	if cached, err := LoadRelease(dir, platform, arch, pub); err == nil && cached.Version == o.version && VerifyBinary(path, cached) == nil {
		return cached, nil
	}
	url := releasefeed.AssetBase + o.version + "/arguswacht-client-" + platform + "-" + arch
	if platform == "windows" {
		url += ".exe"
	}
	raw, err := o.web.Metadata(ctx, url+".json", 4096)
	if err != nil {
		return Release{}, err
	}
	var r Release
	if policy.DecodeJSON(raw, &r) != nil || r.Version != o.version || VerifyRelease(r, platform, arch, pub) != nil {
		return Release{}, invalid
	}
	body, err := o.web.Get(ctx, url, r.Size)
	if err != nil {
		return Release{}, err
	}
	defer body.Close()
	f, err := os.CreateTemp(dir, ".client-*")
	if err != nil {
		return Release{}, err
	}
	defer os.Remove(f.Name())
	n, err := io.Copy(f, io.LimitReader(body, r.Size+1))
	if errors.Join(err, f.Close()) != nil || n != r.Size || VerifyBinary(f.Name(), r) != nil {
		return Release{}, invalid
	}
	meta, err := os.CreateTemp(dir, ".manifest-*")
	if err != nil {
		return Release{}, err
	}
	defer os.Remove(meta.Name())
	_, err = meta.Write(raw)
	if err = errors.Join(err, meta.Close()); err != nil {
		return Release{}, err
	}
	// Publish the manifest last. Both files are revalidated on every startup.
	if err = os.Rename(f.Name(), path); err != nil {
		return Release{}, err
	}
	if err = os.Rename(meta.Name(), path+".json"); err != nil {
		return Release{}, err
	}
	return r, nil
}
