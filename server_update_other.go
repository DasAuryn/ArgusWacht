// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

//go:build !linux

package main

import "errors"

func serverUpdateTarget() (string, string, error) {
	return "", "", errors.New("Nur für Linux-Dienste")
}
func waitingForRestart(string) bool         { return false }
func matchConfigOwner(string, string) error { return nil }
