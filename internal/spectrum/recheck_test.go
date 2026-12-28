// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestRecheckTETRASelection(t *testing.T) {
	b := detectorBand("adaptive")
	b.Profile, b.StartHz, b.EndHz = "tetra", 380_012_500, 394_987_500
	var d Detector
	normal := slices.Repeat([]float64{-120}, 400)
	normal[250] = -60
	for sec := range referenceScans {
		sweepAt(t, &d, b, sec, normal, "")
		if len(d.recheckIndices(normal)) != 0 {
			t.Fatal("focused while learning")
		}
	}
	first := slices.Clone(normal)
	first[173], first[250] = -104, -120
	sweepAt(t, &d, b, 30, first, "")
	if selected := d.recheckIndices(first); !slices.Equal(selected, Indices{173}) {
		t.Fatal("missing carrier should not be targeted", selected)
	}
	second := slices.Clone(first)
	second[198], second[200], second[399] = -80, -70, -75
	sweepAt(t, &d, b, 33, second, "")
	if selected := d.recheckIndices(second); !slices.Equal(selected, Indices{173, 200, 399}) {
		t.Fatal("expected ongoing rise before stronger new ones", selected)
	}
	d.Interrupt()
	if len(d.recheckIndices(second)) != 0 {
		t.Fatal("selection survived interruption")
	}
}

func TestRecheckPlanLifetimeAndTiming(t *testing.T) {
	m := openRF(t, t.TempDir(), nil)
	wide := applyBand(t, m, testBand())
	b := testBand()
	b.Port, b.Profile, b.StartHz, b.EndHz = "usb-2-2", "uplink", 380012500, 380037500
	b.AlarmSeconds = 300
	b = applyBand(t, m, b)
	start := time.Now()
	ports := []string{wide.Port, b.Port}
	p, err := m.exchange(Central, 0, Report{Ports: ports}, start)
	if err != nil || len(p.Jobs) != 2 || len(p.Rechecks) != 0 {
		t.Fatal(p, err)
	}
	key := p.Jobs[1].Key
	report := func(sec int, want bool, samples ...Sample) {
		t.Helper()
		p, err = m.exchange(Central, 0, Report{Token: p.Token, Ports: ports, Samples: samples}, start.Add(time.Duration(sec)*time.Second))
		if err != nil || !p.Valid() || p.Jobs[1].Key != key ||
			!want && len(p.Rechecks) != 0 || want && (len(p.Rechecks) != 1 ||
			p.Rechecks[0].Key != key || !slices.Equal(p.Rechecks[0].Indices, Indices{1})) {
			t.Fatal(sec, p, err)
		}
	}
	raised := Sample{Key: key, Levels: Powers{-121, -74}}
	report(1, true, raised, Sample{Key: p.Jobs[0].Key, Levels: raised.Levels})
	report(2, true) // A heartbeat carries the selection but is not a measurement.
	report(3, false, Sample{Key: key, Failed: true})
	report(4, true, raised)
	report(7, true, raised)
	report(8, true)
	if len(m.notices) != 0 {
		t.Fatal("failed sweep or heartbeat counted as confirmation")
	}
	report(9, true, raised)
	if len(m.notices) != 1 || (<-m.notices).Stage != "warning" {
		t.Fatal("expected one warning after five seconds")
	}
	for sec := 12; sec < 304; sec += 3 {
		report(sec, true, raised)
	}
	if len(m.notices) != 0 {
		t.Fatal("duplicate warning or early alarm")
	}
	report(304, true, raised)
	if len(m.notices) != 1 || (<-m.notices).Stage != "escalated" {
		t.Fatal("expected one alarm after 300 seconds")
	}
	report(305, false, Sample{Key: key, Levels: Powers{-120, -120}})
	report(306, true, raised)
	report(345, true)
	report(352, false) // Still connected, but the last measurement has expired.
}

func TestRecheckReceiverUpdatesWithoutReopening(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := openRF(t, t.TempDir(), nil)
		b := testBand()
		b.Profile, b.StartHz, b.EndHz = "downlink", 390012500, 390037500
		b = applyBand(t, m, b)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		opened := 0
		r := receiver{devices: func() ([]string, error) { return []string{b.Port}, nil }, poll: time.Second, idle: time.Second, retry: time.Second}
		r.scan = func(ctx context.Context, port string, hz []int64, narrow bool, focus func() []int, emit func([]float64) error) error {
			opened++
			if !narrow || len(focus()) != 0 {
				t.Error("unexpected initial selection")
			}
			for i, level := range []float64{-70, -120} {
				if err := emit([]float64{-110, level}); err != nil {
					return err
				}
				time.Sleep(500 * time.Millisecond)
				if i == 0 && !slices.Equal(focus(), []int{1}) || i == 1 && len(focus()) != 0 {
					t.Errorf("selection for sweep %d: %v", i, focus())
				}
			}
			cancel()
			return ctx.Err()
		}
		r.run(ctx, func(_ context.Context, report Report) (Plan, error) {
			return m.Exchange(Central, 0, report)
		}, m.log)
		if opened != 1 || ctx.Err() != context.Canceled {
			t.Fatal(opened, ctx.Err())
		}
	})
}
