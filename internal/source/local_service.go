// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package source

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"time"

	"feuerwache.local/monitor/internal/event"
)

func LocalServicePath(platform, kind string) string {
	if kind == "json" {
		switch platform {
		case "linux":
			return "/var/log/arguswacht/applications.jsonl"
		case "windows":
			return `C:\ProgramData\ArgusWacht\applications.jsonl`
		}
	}
	return RemoteLogPath(platform, kind)
}

// LegacyServicePath only maps sources already on the fixed allowlist.
func LegacyServicePath(platform, kind string) string {
	path := LocalServicePath(platform, kind)
	if file, ok := strings.CutPrefix(path, "/var/log/arguswacht/"); ok {
		return "/var/log/smart-psa/" + file
	}
	if file, ok := strings.CutPrefix(path, `C:\ProgramData\ArgusWacht\`); ok {
		return `C:\ProgramData\SmartPSA\` + file
	}
	return ""
}

// ResolveLocalServicePath selects an existing regular file. Only a missing
// primary file allows fallback. The caller still needs to open it for reading.
func ResolveLocalServicePath(platform, kind string) (string, error) {
	return resolveLocalPath(LocalServicePath(platform, kind), LegacyServicePath(platform, kind))
}

func resolveLocalPath(path, legacy string) (string, error) {
	if path == "" {
		return "", ErrRemoteLogSource
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && legacy != "" {
		path = legacy
		info, err = os.Lstat(path)
	}
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrRemoteLogMissing
	}
	if err != nil || !info.Mode().IsRegular() {
		return "", ErrRemoteLogRead
	}
	return path, nil
}

// LocalService follows one known log source. Docker uses the same JSONL
// reader as other exports and needs no access to the Docker socket.
func LocalService(kind string) func(context.Context, string, func(string, *event.Record) error) error {
	return followLocal(kind, LocalServicePath(runtime.GOOS, kind), LegacyServicePath(runtime.GOOS, kind))
}

// MountedService pins the reader to the explicitly authorized container mount.
func MountedService(kind string, legacy bool) func(context.Context, string, func(string, *event.Record) error) error {
	path := LocalServicePath("linux", kind)
	if legacy {
		path = LegacyServicePath("linux", kind)
	}
	return followLocal(kind, path, "")
}

func followLocal(kind, primary, legacy string) func(context.Context, string, func(string, *event.Record) error) error {
	return func(ctx context.Context, cursor string, emit func(string, *event.Record) error) error {
		if primary == "" {
			return ErrRemoteLogSource
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Keep both web logs and any rotated files under the selected root.
		path, err := resolveLocalPath(primary, legacy)
		if err != nil {
			return err
		}
		var reader RemoteLog
		for ctx.Err() == nil {
			more, err := reader.pollLocal(ctx, kind, path, cursor, func(next string, rec *event.Record) error {
				if err := emit(next, rec); err != nil {
					return err
				}
				cursor = next
				return nil
			})
			if err != nil {
				return err
			}
			if !more {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(2 * time.Second):
				}
			}
		}
		return ctx.Err()
	}
}

func (r *RemoteLog) pollLocal(ctx context.Context, kind, path, cursor string, emit func(string, *event.Record) error) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if event.IsWeb(kind) {
		return pollWeb(ctx, kind, cursor, func(pos string, errorLog, archive bool) (banPage, bool, error) {
			file, name := path, kind
			if errorLog {
				file = strings.TrimSuffix(path, "access.log") + "error.log"
				name += "-error"
			}
			if archive {
				file += ".1"
			}
			return readLocalPage(name, file, pos)
		}, emit)
	}
	p, more, err := readLocalPage(kind, path, cursor)
	archive := err == ErrRemoteLogGap
	if archive {
		p, more, err = readLocalPage(kind, banArchive(kind, path), cursor)
		if err != nil {
			return false, ErrRemoteLogGap
		}
	}
	if err != nil {
		return false, err
	}
	return r.consumePage(ctx, kind, cursor, p, more, archive, emit)
}

func readLocalPage(kind, path, cursor string) (banPage, bool, error) {
	limit := servicePageLimit(kind, cursor)
	p, err := readBanPage(path, kind, cursor, limit)
	switch err {
	case errBanGap:
		return p, false, ErrRemoteLogGap
	case errBanRead:
		return p, false, ErrRemoteLogRead
	}
	more := limit > 0 && len(p.data)-p.start == int(limit)
	return p, more, err
}
