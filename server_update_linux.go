// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func systemdProperty(unit, name string) (string, error) {
	data, err := exec.Command("/usr/bin/systemctl", "show", "--value", "-p", name, unit).Output()
	return strings.TrimSpace(string(data)), err
}

func waitingForRestart(unit string) bool {
	state, _ := systemdProperty(unit, "SubState")
	return state == "auto-restart" || state == "auto-restart-queued"
}

func serverUpdateTarget() (string, string, error) {
	const units = "/etc/systemd/system"
	root, unit, err := serverPaths("/opt", units)
	if err != nil {
		return "", "", err
	}
	file := filepath.Join(units, unit)
	for _, path := range []string{"/opt", root, filepath.Join(root, "private"), filepath.Join(root, "monitor"), file} {
		info, err := os.Lstat(path)
		dir := path == "/opt" || path == root || path == filepath.Join(root, "private")
		if err != nil || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 || dir && !info.IsDir() || !dir && !info.Mode().IsRegular() {
			return "", "", errors.New("Eigentümer und Schreibrechte der Installation und Dienstdatei prüfen")
		}
	}
	fragment, err := systemdProperty(unit, "FragmentPath")
	overrides, overrideErr := systemdProperty(unit, "DropInPaths")
	if err != nil || overrideErr != nil || fragment != file || overrides != "" {
		return "", "", errors.New("Abweichende systemd-Konfiguration. Dienst vor dem Update manuell prüfen")
	}
	return root, unit, nil
}

func matchConfigOwner(tmp, config string) error {
	info, err := os.Lstat(config)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("Eigentümer der Konfiguration prüfen")
	}
	if err := os.Chmod(tmp, 0400); err != nil {
		return err
	}
	return os.Chown(tmp, int(info.Sys().(*syscall.Stat_t).Uid), -1)
}
