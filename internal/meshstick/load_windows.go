// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

//go:build !cpuonly && windows && amd64

package meshstick

import (
	"github.com/ebitengine/purego"
	"golang.org/x/sys/windows"
)

func load() (*usbAPI, error) {
	lib, err := windows.LoadLibraryEx("libusb-1.0.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, errUnavailable
	}
	api, err := bind(func(name string) (uintptr, error) { return windows.GetProcAddress(lib, name) }, purego.RegisterFunc)
	if err != nil {
		_ = windows.FreeLibrary(lib)
	}
	return api, err
}
