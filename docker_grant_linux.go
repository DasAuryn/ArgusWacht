// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

func dockerGrant(root string) bool {
	for _, path := range []string{root, filepath.Join(root, "docker-provision")} {
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode().Perm()&0022 != 0 || (path == root && !fi.IsDir()) || (path != root && (!fi.Mode().IsRegular() || fi.Size() != 2)) {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || (path != root && st.Nlink != 1) {
			return false
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "docker-provision"))
	return err == nil && string(data) == "1\n"
}
