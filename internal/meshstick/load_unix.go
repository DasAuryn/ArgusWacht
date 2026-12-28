// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

//go:build !cpuonly && ((linux && !android) || (darwin && !ios)) && (amd64 || arm64)

package meshstick

import (
	"runtime"

	"github.com/ebitengine/purego"
)

func load() (*usbAPI, error) {
	paths := []string{"libusb-1.0.so.0"}
	if runtime.GOOS == "darwin" {
		paths = []string{"/opt/homebrew/opt/libusb/lib/libusb-1.0.0.dylib", "/usr/local/opt/libusb/lib/libusb-1.0.0.dylib", "/usr/local/lib/libusb-1.0.0.dylib"}
	}
	for _, path := range paths {
		lib, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
		if err != nil {
			continue
		}
		api, err := bind(func(name string) (uintptr, error) { return purego.Dlsym(lib, name) }, purego.RegisterFunc)
		if err == nil {
			return api, nil
		}
		_ = purego.Dlclose(lib)
	}
	return nil, errUnavailable
}
