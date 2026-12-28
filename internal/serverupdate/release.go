// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package serverupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"feuerwache.local/monitor/internal/policy"
	"feuerwache.local/monitor/internal/updates"
)

//go:embed server.pub
var publicKey string

var invalidRelease = errors.New("Signatur, Zielplattform oder Inhalt des Server-Updates ungültig")

type Release struct {
	Version   string `json:"version"`
	Platform  string `json:"platform"`
	Arch      string `json:"arch"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Signature []byte `json:"signature,omitempty"`
}

func Supported(platform, arch string) bool {
	return updates.ValidTarget(platform, arch) || platform == "darwin" && (arch == "amd64" || arch == "arm64")
}

func newer(current, candidate string) bool {
	return current != candidate && updates.CanUpgrade(current, candidate)
}

func (r Release) payload() ([]byte, error) {
	sum, err := hex.DecodeString(r.SHA256)
	if err != nil || len(sum) != sha256.Size || hex.EncodeToString(sum) != r.SHA256 ||
		!Supported(r.Platform, r.Arch) || !updates.ValidVersion(r.Version) || r.Size < 1 || r.Size > updates.MaxSize {
		return nil, invalidRelease
	}
	r.Signature = nil
	b, err := json.Marshal(r)
	return append([]byte("ArgusWacht server release v1\n"), b...), err
}

func Sign(path, platform, arch, version string, key ed25519.PrivateKey) (Release, error) {
	sum, size, err := digest(path)
	if err != nil {
		return Release{}, err
	}
	r := Release{Version: version, Platform: platform, Arch: arch, SHA256: sum, Size: size}
	data, err := r.payload()
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return Release{}, invalidRelease
	}
	r.Signature = ed25519.Sign(key, data)
	return r, nil
}

// Verify also runs on the publisher, before uploading any release assets.
func Verify(r Release, platform, arch string) error {
	key, err := hex.DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return invalidRelease
	}
	data, err := r.payload()
	if err != nil || r.Platform != platform || r.Arch != arch || !ed25519.Verify(key, data, r.Signature) {
		return invalidRelease
	}
	return nil
}

func decodeRelease(data []byte) (Release, error) {
	var r Release
	if len(data) > 4096 || policy.DecodeJSON(data, &r) != nil || Verify(r, runtime.GOOS, runtime.GOARCH) != nil {
		return Release{}, invalidRelease
	}
	return r, nil
}

func readRelease(path string) (Release, error) {
	raw, err := readSmall(path, 4096)
	if err != nil {
		return Release{}, err
	}
	return decodeRelease(raw)
}

func readSmall(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, invalidRelease
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, invalidRelease
	}
	return data, nil
}

func digest(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > updates.MaxSize {
		return "", 0, invalidRelease
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(f, updates.MaxSize+1))
	if err != nil || n != info.Size() {
		return "", 0, invalidRelease
	}
	return hex.EncodeToString(sum.Sum(nil)), n, nil
}

func verifyBinary(path string, r Release) error {
	sum, size, err := digest(path)
	if err != nil || sum != r.SHA256 || size != r.Size {
		return invalidRelease
	}
	return nil
}

func binaryPath(dir, version string) string {
	if !updates.ValidVersion(version) {
		return ""
	}
	name := "monitor-" + version
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(dir, name)
}

func updateDir(root string) (string, error) {
	if !filepath.IsAbs(root) {
		return "", invalidRelease
	}
	state := filepath.Join(root, "state")
	dir := filepath.Join(state, "server-updates")
	for _, path := range []string{root, state, dir} {
		if path == dir {
			if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return "", err
			}
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || path == dir && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return "", invalidRelease
		}
	}
	return dir, nil
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
