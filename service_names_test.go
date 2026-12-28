// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsRegistrationNames(t *testing.T) {
	programs := t.TempDir()
	t.Setenv("ProgramFiles", programs)
	for role, suffix := range map[string]string{"server": "Server", "client": "Collector"} {
		if got := serviceDir("windows", role); got != filepath.Join(programs, "ArgusWacht-"+role) {
			t.Errorf("unexpected %s program directory: %s", role, got)
		}
		for _, line := range []string{
			"$name = 'ArgusWacht" + suffix + "'",
			"$legacyName = 'SmartPSA" + suffix + "'",
			"$display = 'ArgusWacht " + suffix + "'",
			"foreach ($existing in $name, $legacyName)",
			"Get-Service -Name $existing",
		} {
			if !strings.Contains(string(registerWindows), line) {
				t.Errorf("Windows registration missing %q", line)
			}
		}
	}
	manual, err := os.ReadFile(filepath.Join("examples", "install-collector.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []string{
		"$name = 'ArgusWachtCollector'",
		"foreach ($existing in $name, 'SmartPSACollector')",
		`'ArgusWacht\monitor.exe'`, `'ArgusWacht\identity'`, `'ArgusWacht\state\group'`,
	} {
		if !strings.Contains(string(manual), item) {
			t.Errorf("manual installation missing %q", item)
		}
	}
}
