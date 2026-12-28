// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDockerProvisionRequiresBothGrants(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	d := newDockerProvision(root, false)
	var local, engine, active, readable bool
	d.granted = func() bool { return local }
	d.engine = func() bool { return engine }
	d.active = func(context.Context) bool { return active }
	d.readable = func() bool { return readable }
	now := time.Now()
	request := filepath.Join(state, "docker.request")
	check := func(want bool, seconds int, expected string, read, signal bool) {
		t.Helper()
		ready := d.apply(t.Context(), want, now.Add(time.Duration(seconds)*time.Second))
		if d.status != expected || ready != read {
			t.Fatalf("after %d seconds: got %q read=%t", seconds, d.status, ready)
		}
		data, err := os.ReadFile(request)
		if signal {
			if err != nil || len(data) != 0 {
				t.Fatal("missing or nonempty trigger", err)
			}
			if err = os.Remove(request); err != nil {
				t.Fatal(err)
			}
		} else if !os.IsNotExist(err) {
			t.Fatal("unexpected trigger", err)
		}
	}
	check(true, 0, "missing_engine", false, false)
	engine = true
	check(true, 1, "needs_permission", false, false)
	local = true
	check(false, 2, "waiting", false, false)
	check(true, 3, "starting", false, true)
	check(true, 13, "starting", false, false)
	check(true, 33, "error", false, false)
	check(true, 63, "starting", false, true)
	active = true
	check(true, 73, "error", false, false)
	readable = true
	check(true, 83, "ready", true, false)
	local = false
	check(true, 93, "needs_permission", false, false)
	d.explicit = true
	check(true, 103, "ready", true, false)
	check(false, 113, "waiting", false, false)
}

func TestDockerRequestReplacesLink(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "other")
	if err := os.WriteFile(target, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	req := filepath.Join(dir, "docker.request")
	if err := os.Symlink(target, req); err != nil {
		t.Skip(err)
	}
	if err := requestDocker(root); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "existing" {
		t.Fatal("overwrote symlink target")
	}
	if fi, err := os.Lstat(req); err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
		t.Fatal("invalid trigger", err)
	}
}
