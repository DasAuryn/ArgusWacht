// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package meshstick

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"
	"testing/synctest"
)

// Count actual tuning commands. Three RSSI reads at one tuning are one
// observation, even when all three reads report a strong signal.
type recheckBus struct {
	*simulatedRadio
	bins   map[uint32]int
	visits [][]int
	bin    int
	rssi   func(bin, visit int) (byte, error)
}

func newRecheckBus(t *testing.T) (*recheckBus, []int64) {
	hz := make([]int64, 400)
	b := &recheckBus{
		simulatedRadio: &simulatedRadio{t: t},
		bins:           make(map[uint32]int, len(hz)),
		visits:         make([][]int, len(hz)),
	}
	for i := range hz {
		hz[i] = 380_012_500 + int64(i)*25_000 + int64(i/200)*5_000_000
		b.bins[uint32((hz[i]<<25)/32_000_000)] = i
	}
	return b, hz
}

func (b *recheckBus) exchange(frame []byte) ([]byte, error) {
	reply, err := b.simulatedRadio.exchange(frame)
	if err != nil {
		return nil, err
	}
	switch frame[0] {
	case 0x86:
		i, ok := b.bins[binary.BigEndian.Uint32(frame[1:])]
		if !ok {
			b.t.Fatalf("tuned outside the test grid: %x", frame)
		}
		b.bin = i
		b.visits[i] = append(b.visits[i], b.replies/3)
	case 0x15:
		if b.rssi != nil {
			reply[2], err = b.rssi(b.bin, len(b.visits[b.bin]))
		}
	}
	return reply, err
}

func TestRecheckConfirmedLevelsAndFreshSweeps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, hz := newRecheckBus(t)
		r := radio{bus: b, narrow: true}
		focus := []int{0, 1, 2}
		var sweeps [][]float64
		b.rssi = func(bin, visit int) (byte, error) {
			if len(sweeps) == 0 {
				switch {
				case bin == 0 && visit == 4:
					return 100, nil // -50 dBm
				case bin == 0 && visit == 10:
					return 136, nil // -68 dBm confirms the rise
				case bin == 1 && visit == 6:
					return 80, nil // a lone extra hit
				case bin == 2 && visit == 1:
					return 120, nil // retain the regular -60 dBm reading
				}
			}
			return byte(200 + bin%50), nil
		}
		stop := errors.New("stop")
		err := r.scanFocused(t.Context(), hz, func() []int { return focus }, func(v []float64) error {
			sweeps = append(sweeps, v)
			if len(sweeps) == 2 {
				return stop
			}
			return nil
		})
		if !errors.Is(err, stop) || len(sweeps) != 2 {
			t.Fatalf("sweeps=%d err=%v", len(sweeps), err)
		}
		for n, sweep := range sweeps {
			if len(sweep) != len(hz) {
				t.Fatalf("sweep %d has %d points", n, len(sweep))
			}
			for i, got := range sweep {
				want := -float64(200+i%50) / 2
				if n == 0 && i == 0 {
					want = -68
				}
				if n == 0 && i == 2 {
					want = -60
				}
				if math.IsNaN(got) || math.Abs(got-want) > 1e-10 {
					t.Fatalf("sweep %d bin %d: got %f, want %f", n, i, got, want)
				}
			}
		}
		for i, positions := range b.visits {
			if !slices.Contains(focus, i) {
				if len(positions) != 2 {
					t.Fatalf("unexpected visits to bin %d: %v", i, positions)
				}
				continue
			}
			if len(positions) != 2*(1+12) || positions[12]-positions[1] < len(hz)/2 {
				t.Fatalf("expected distributed rechecks of bin %d: %v", i, positions)
			}
		}
	})
}

func TestRecheckFocusStartsMidSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, hz := newRecheckBus(t)
		r := radio{bus: b, narrow: true}
		round := 0
		focus := func() []int {
			round++
			if b.replies < 3*len(hz)/2 {
				return nil
			}
			if round == recheckRounds {
				return []int{0, len(hz) - 1, 1}
			}
			// One regular measurement has already happened, the other is
			// still ahead. Both bins must retain confirmed extra readings.
			return []int{0, len(hz) - 1}
		}
		b.rssi = func(bin, visit int) (byte, error) {
			if visit == 2 || visit == 3 {
				return 140, nil
			}
			return 200, nil
		}
		stop := errors.New("stop")
		err := r.scanFocused(t.Context(), hz, focus, func(v []float64) error {
			if len(v) != len(hz) {
				t.Fatalf("partial sweep: %d", len(v))
			}
			if len(b.visits[1]) != 2 || math.IsNaN(v[1]) || math.Abs(v[1]+100) > 1e-10 {
				t.Fatalf("single late recheck: visits %v, got %f, want -100", b.visits[1], v[1])
			}
			for _, i := range []int{0, len(hz) - 1} {
				extra := len(b.visits[i]) - 1
				if extra < 2 || extra >= recheckRounds || math.IsNaN(v[i]) || math.Abs(v[i]+70) > 1e-10 {
					t.Fatalf("bin %d: visits %v, got %f, want -70", i, b.visits[i], v[i])
				}
			}
			return stop
		})
		if !errors.Is(err, stop) {
			t.Fatal(err)
		}
	})
}

func TestRecheckInterrupted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, cause := range []error{context.Canceled, errors.New("injected RSSI failure")} {
			b, hz := newRecheckBus(t)
			r := radio{bus: b, narrow: true}
			ctx, cancel := context.WithCancel(t.Context())
			b.rssi = func(bin, visit int) (byte, error) {
				if bin == 0 && visit == 2 {
					if cause != context.Canceled {
						return 0, cause
					}
					cancel()
				}
				return 200, nil
			}
			err := r.scanFocused(ctx, hz, func() []int { return []int{0} }, func([]float64) error {
				t.Fatal("emitted partial sweep")
				return nil
			})
			cancel()
			if !errors.Is(err, cause) || len(b.visits[0]) != 2 {
				t.Fatalf("expected %v on first recheck, got %v at %v", cause, err, b.visits[0])
			}
			if b.pins[len(b.pins)-1] != [2]byte{pinReset, 1} {
				t.Fatal("missing reset after interrupted recheck")
			}
		}
	})
}

func TestRecheckFocusValidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, indices := range [][]int{{-1}, {400}, {1, 1}, {0, 1, 2, 3}} {
			b, hz := newRecheckBus(t)
			r := radio{bus: b, narrow: true}
			err := r.scanFocused(t.Context(), hz, func() []int { return indices }, func([]float64) error {
				t.Fatalf("emitted sweep for invalid focus %v", indices)
				return nil
			})
			if err == nil {
				t.Fatalf("accepted invalid focus %v", indices)
			}
		}
	})
}

func TestRecheckDisabledOutsideNarrowMode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, hz := newRecheckBus(t)
		r := radio{bus: b}
		stop := errors.New("stop")
		err := r.scanFocused(t.Context(), hz, func() []int { return []int{0} }, func([]float64) error { return stop })
		if !errors.Is(err, stop) || b.replies != 3*len(hz) {
			t.Fatalf("wide scan RSSI reads=%d err=%v", b.replies, err)
		}
	})
}
