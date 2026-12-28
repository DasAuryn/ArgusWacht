// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

//go:build cpuonly || !((((linux && !android) || (darwin && !ios)) && (amd64 || arm64)) || (windows && amd64))

package meshstick

import "errors"

func load() (*usbAPI, error) {
	return nil, errors.New("Dieser Build unterstützt keine USB-Meshsticks.")
}
