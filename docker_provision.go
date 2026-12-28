// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"feuerwache.local/monitor/internal/source"
)

// A client installed with Docker in its local allowlist can keep using its
// own export. Only the root-provisioned path unit supports on-demand starts.
type dockerProvision struct {
	root, status              string
	explicit                  bool
	requested, checked        time.Time
	granted, engine, readable func() bool
	active                    func(context.Context) bool
}

func newDockerProvision(root string, explicit bool) *dockerProvision {
	return &dockerProvision{
		root: root, explicit: explicit, status: "waiting",
		granted: func() bool { return dockerGrant(root) },
		engine: func() bool {
			fi, err := os.Stat("/var/run/docker.sock")
			return err == nil && fi.Mode()&os.ModeSocket != 0
		},
		readable: func() bool {
			path, err := source.ResolveLocalServicePath("linux", "docker")
			if err != nil {
				return false
			}
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				return false
			}
			f, err := os.Open(path)
			if err != nil {
				return false
			}
			f.Close()
			return true
		},
		active: func(parent context.Context) bool {
			ctx, cancel := context.WithTimeout(parent, 2*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, "/usr/bin/systemctl", "is-active", "--quiet", "arguswacht-docker-events.service", "smart-psa-docker-events.service").Run() == nil
		},
	}
}

// apply runs after each authenticated source poll. The signal is an empty
// file, replaced atomically so a pre-existing link is never followed.
func (d *dockerProvision) apply(ctx context.Context, want bool, now time.Time) bool {
	if !want {
		d.requested, d.checked = time.Time{}, time.Time{}
		d.status = "waiting"
		return false
	}
	granted := d.granted()
	switch {
	case !granted && d.explicit && d.readable():
		d.status = "ready"
		return true
	case !d.engine():
		d.status = "missing_engine"
	case !granted:
		d.status = "needs_permission"
	default:
		if now.Sub(d.checked) < time.Minute && d.status == "ready" {
			return true
		}
		if d.active(ctx) {
			if d.readable() {
				d.checked, d.status = now, "ready"
				return true
			}
			d.status = "error"
		} else if now.Sub(d.requested) >= time.Minute {
			d.requested = now
			d.status = "starting"
			if err := requestDocker(d.root); err != nil {
				d.status = "error"
			}
		} else if now.Sub(d.requested) >= 20*time.Second {
			d.status = "error"
		}
	}
	return d.explicit
}

func requestDocker(root string) error {
	state := filepath.Join(root, "state")
	f, err := os.CreateTemp(state, ".docker-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(state, "docker.request"))
}
