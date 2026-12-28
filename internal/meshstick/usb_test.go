// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package meshstick

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

func TestEnumerateUSB(t *testing.T) {
	if os.Getenv("MESHSTICK_ENUMERATE") != "1" {
		t.Skip("opt-in libusb enumeration")
	}
	ports, err := Devices()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("CH341 ports: %v", ports)
	for _, p := range ports {
		if !ValidPort(p) {
			t.Fatalf("invalid port: %q", p)
		}
	}
}

func TestValidPort(t *testing.T) {
	for _, id := range []string{"usb-0-1", "usb-12-3.1", "usb-255-255.254.1.1.3.8.9"} {
		if !ValidPort(id) {
			t.Errorf("rejected %q", id)
		}
	}
	for _, id := range []string{"", "usb-1", "usb-1-", "usb-1-0", "usb-1-01", "usb-1-+2", "usb--2", "usb-01-2", "usb-1-1..1", "usb-1-2.", "usb-1-2.0", "usb-1-2.3.4.5.6.7.8.9", "usb-1-256", "usb-256-1", "usb-1-2/3", "USB-1-2", "usb-1-1\x00"} {
		if ValidPort(id) {
			t.Errorf("accepted %q", id)
		}
	}
}

func TestPhysicalSelectionNeverClaimsAnUnrequestedDevice(t *testing.T) {
	if unsafe.Sizeof(descriptor{}) != 18 || unsafe.Offsetof(descriptor{}.vendor) != 8 {
		t.Fatal("descriptor layout")
	}
	devs := []uintptr{1, 2, 3, 4}
	paths := map[uintptr][]byte{1: {2, 4}, 2: {4}, 3: {1}}
	var trace []string
	a := &usbAPI{
		init: func(c *uintptr) int32 { *c = 42; return 0 },
		exit: func(c uintptr) { trace = append(trace, "exit") },
		list: func(c uintptr, out **uintptr) int { *out = &devs[0]; return len(devs) },
		free: func(list *uintptr, unref int32) {
			if list != &devs[0] || unref != 1 {
				t.Fatal("wrong list lifetime")
			}
			trace = append(trace, "free")
		},
		descriptor: func(dev uintptr, d *descriptor) int32 {
			if dev != 3 {
				d.vendor, d.product = 0x1a86, 0x5512
			}
			return 0
		},
		bus: func(dev uintptr) byte { return 2 },
		ports: func(dev uintptr, first *byte, n int32) int32 {
			return int32(copy(unsafe.Slice(first, n), paths[dev]))
		},
		open: func(dev uintptr, h *uintptr) int32 {
			if dev != 2 {
				t.Fatalf("wrong port opened: %v", dev)
			}
			trace = append(trace, "open")
			*h = 123
			return 0
		},
		close: func(h uintptr) { trace = append(trace, "close") },
		claim: func(h uintptr, index int32) int32 {
			if h != 123 || index != 0 {
				t.Fatal("wrong interface")
			}
			trace = append(trace, "claim")
			return -6
		},
	}
	for range 2 {
		trace = nil
		got, h, err := a.discover(42, "")
		if err != nil || !slices.Equal(got, []string{"usb-2-2.4", "usb-2-4"}) || h != 0 || !slices.Equal(trace, []string{"free"}) {
			t.Fatalf("enumeration: %v %v %v", got, trace, err)
		}
		slices.Reverse(devs)
	}
	trace = nil
	if _, _, err := a.discover(42, "usb-2-1"); err == nil || !slices.Equal(trace, []string{"free"}) {
		t.Fatal("fell back to a different device")
	}
	trace = nil
	err := a.scan(t.Context(), "usb-2-4", []int64{868000000}, false, nil, nil)
	if !errors.Is(err, errBusy) || !slices.Equal(trace, []string{"open", "free", "claim", "close", "exit"}) {
		t.Fatalf("claim: %v %v", trace, err)
	}
	trace = nil
	a.claim = func(uintptr, int32) int32 {
		trace = append(trace, "claim")
		return 0
	}
	a.release = func(h uintptr, index int32) int32 {
		if h != 123 || index != 0 {
			t.Fatal("released wrong interface")
		}
		trace = append(trace, "release")
		return 0
	}
	a.bulk = func(uintptr, byte, *byte, int32, *int32, uint32) int32 {
		trace = append(trace, "bulk")
		return -4 // Unplugged during setup and still gone at shutdown.
	}
	err = a.scan(t.Context(), "usb-2-4", []int64{868000000}, false, nil, nil)
	if err == nil || !slices.Equal(trace, []string{"open", "free", "claim", "bulk", "bulk", "release", "close", "exit"}) {
		t.Fatalf("disconnect: %v %v", trace, err)
	}
	trace = nil
	paths[4] = []byte{4}
	if _, _, err := a.discover(42, "usb-2-4"); err == nil || !slices.Equal(trace, []string{"free"}) {
		t.Fatal("ambiguous device opened")
	}
	trace = nil
	clear(paths)
	if _, _, err := a.discover(42, ""); err == nil || !slices.Equal(trace, []string{"free"}) {
		t.Fatal("accepted unknown port topology")
	}
}

func TestScanValidatesBeforeOpening(t *testing.T) {
	const port = "usb-250-254.253"
	inUse.Store(port, struct{}{})
	defer inUse.Delete(port)
	emit := func([]float64) error { return nil }
	for _, tc := range []struct {
		hz     []int64
		narrow bool
		valid  bool
	}{
		{[]int64{150000000, 960000000}, false, true},
		{[]int64{149999999}, false, false},
		{[]int64{960000001}, false, false},
		{[]int64{380012500, 384987500, 390012500, 394987500}, true, true},
		{[]int64{380000000}, true, false},
		{[]int64{380012500, 385012500}, true, false},
		{[]int64{467000000}, true, false},
		{[]int64{868000000}, true, false},
		{nil, false, false},
		{make([]int64, 401), false, false},
	} {
		err := Scan(t.Context(), port, tc.hz, tc.narrow, emit)
		if err == nil || errors.Is(err, errBusy) != tc.valid {
			t.Errorf("%+v => %v", tc, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(Scan(ctx, port, []int64{868000000}, false, emit), context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	if err := Scan(t.Context(), "", []int64{868000000}, false, emit); err == nil || !strings.Contains(err.Error(), "Anschluss") {
		t.Fatal(err)
	}
}
