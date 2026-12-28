// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"feuerwache.local/monitor/internal/serverupdate"
)

const signingSeed = "ARGUSWACHT_SERVER_SIGNING_SEED"

func serverName(target string) string { return "arguswacht-server-" + target }

func signingKey() (ed25519.PrivateKey, error) {
	raw := os.Getenv(signingSeed)
	if err := os.Unsetenv(signingSeed); err != nil {
		return nil, err
	}
	var seed [ed25519.SeedSize]byte
	defer clear(seed[:])
	if len(raw) == hex.EncodedLen(len(seed)) {
		if _, err := hex.Decode(seed[:], []byte(raw)); err == nil {
			return ed25519.NewKeyFromSeed(seed[:]), nil
		}
	}
	return nil, errors.New(signingSeed + " must contain exactly 64 hexadecimal characters")
}

func readMetadata(dir, name string) ([]byte, error) {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, fmt.Errorf("missing or invalid %s", name)
	}
	return os.ReadFile(path)
}

// Recreate both metadata files from the actual unsigned artifacts. The signing
// process never invokes Git, Go, Docker or any of the binaries being signed.
func unsignedManifest(dir, v string) (manifest, error) {
	var info manifest
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return info, errors.New("missing or invalid release directory")
	}
	raw, err := readMetadata(dir, "manifest.json")
	if err != nil {
		return info, err
	}
	sums, err := readMetadata(dir, "SHA256SUMS")
	if err != nil {
		return info, err
	}
	if err := json.Unmarshal(raw, &info); err != nil || info.Version != v ||
		info.Go != runtime.Version() || len(info.Modules) == 0 {
		return info, errors.New("invalid or mismatched release manifest")
	}
	revision, err := hex.DecodeString(info.Revision)
	if err != nil || len(revision) != 20 && len(revision) != 32 {
		return info, errors.New("expected a clean source revision")
	}
	if sha := os.Getenv("GITHUB_SHA"); sha != "" && sha != info.Revision {
		return info, errors.New("release revision differs from GITHUB_SHA")
	}
	base := "arguswacht-" + v + "-"
	required := []string{base + "compose.zip"}
	for _, target := range targets {
		_, ext := nativeNames(target)
		required = append(required, base+target+ext, serverName(target))
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if name := base + "docker-" + arch + ".tar"; info.Artifacts[name] != "" {
			required = append(required, name)
		}
	}
	if len(info.Artifacts) != len(required) {
		return info, errors.New("expected an unsigned release built with -server-assets")
	}
	for _, name := range required {
		if info.Artifacts[name] == "" {
			return info, fmt.Errorf("missing artifact %s", name)
		}
	}
	if err := info.hashArtifacts(dir); err != nil {
		return info, err
	}
	expected, checksums, err := info.metadata()
	if err != nil || !bytes.Equal(raw, expected) || !bytes.Equal(sums, checksums) {
		return info, errors.New("release artifacts, manifest and checksums disagree")
	}
	return info, nil
}

func signServer(root string, verify func(serverupdate.Release, string, string) error) error {
	key, err := signingKey()
	if err != nil {
		return err
	}
	defer clear(key)
	v, err := version()
	if err != nil {
		return err
	}
	dir := filepath.Join(root, v)
	info, err := unsignedManifest(dir, v)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(root, ".sign-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	var names []string
	for _, target := range targets {
		platform, arch, _ := strings.Cut(target, "-")
		name := serverName(target)
		r, err := serverupdate.Sign(filepath.Join(dir, name), platform, arch, v, key)
		if err != nil {
			return err
		}
		if err := verify(r, platform, arch); err != nil {
			return fmt.Errorf("verify %s with server update public key: %w", target, err)
		}
		if r.SHA256 != info.Artifacts[name] {
			return fmt.Errorf("binary changed while signing %s", target)
		}
		raw, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		name += ".json"
		if err := os.WriteFile(filepath.Join(stage, name), raw, 0644); err != nil {
			return err
		}
		info.Artifacts[name] = fmt.Sprintf("%x", sha256.Sum256(raw))
		names = append(names, name)
	}
	if err := info.writeMetadata(stage); err != nil {
		return err
	}
	for _, name := range append(names, "manifest.json", "SHA256SUMS") {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}
