// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestPatternsIdentifyUnusualCombinationsWithinIndividualLimits(t *testing.T) {
	b := detectorBand("adaptive")
	b.EndHz = b.StartHz + 7*b.StepHz
	var d Detector
	a := []float64{-62, -62, -62, -62, -110, -110, -110, -110}
	c := []float64{-110, -110, -110, -110, -62, -62, -62, -62}
	for i := range 30 {
		sweepAt(t, &d, b, i, [][]float64{a, c}[i%2], "")
		if i == 14 {
			restoreDetector(t, &d)
		}
	}
	restoreDetector(t, &d)
	if profiles := d.state.Patterns[0]; len(profiles) != 2 || profiles[0].Count != 15 || profiles[1].Count != 15 {
		t.Fatal("distinct operating states lost", profiles)
	}
	// All combinations below use only previously seen values at every bin.
	// Per-bin rules are deliberately unchanged, even after 12 seconds.
	for i, tc := range []struct {
		x    []float64
		want string
	}{
		{a, "Muster 1, unauffällig"},
		{c, "Muster 2, unauffällig"},
		{[]float64{-62, -62, -62, -62, -62, -110, -110, -110}, "Muster 1, punktuell erhöht (1/8)"},
		{[]float64{-62, -62, -62, -62, -62, -62, -62, -110}, "Muster 1, viele Pegel erhöht (3/8)"},
		{[]float64{-110, -110, -110, -110, -62, -62, -62, -110}, "Muster 2, ein starkes Signal fehlt"},
		{[]float64{-110, -110, -110, -110, -62, -62, -110, -110}, "Muster 2, 2 starke Signale fehlen"},
	} {
		for j := range 15 {
			r := sweepAt(t, &d, b, 30+i*15+j, tc.x, "")
			if r.Status != "clear" || r.Kind != "" || !strings.Contains(r.Reason, tc.want) {
				t.Fatalf("expected %q, got %+v", tc.want, r)
			}
		}
	}
}

func TestPatternsSeparateTETRADirectionsAndFreezeDuringWarning(t *testing.T) {
	b := detectorBand("adaptive")
	b.Profile, b.StartHz, b.EndHz = "tetra", 380_012_500, 394_987_500
	var d Detector
	x := slices.Repeat([]float64{-110}, 400)
	for i := range 30 {
		x[0], x[200] = -56, -110
		if i%2 != 0 {
			x[0], x[200] = -110, -56
		}
		sweepAt(t, &d, b, i, x, "")
	}
	restoreDetector(t, &d)
	initial, _ := json.Marshal(d.state.Patterns)
	x[0], x[200] = -56, -56
	r := sweepAt(t, &d, b, 30, x, "")
	if r.Status != "clear" || !strings.Contains(r.Reason, "Uplink Muster 1, unauffällig") || !strings.Contains(r.Reason, "Downlink Muster 2, unauffällig") {
		t.Fatal("paired the two directions", r)
	}
	for i := 1; i <= 50; i++ {
		x[i] = -95
	}
	x[203] = -96
	for i := range 30 {
		want := ""
		switch i {
		case 5:
			want = "warning"
		case 12:
			want = "escalated"
		}
		r = sweepAt(t, &d, b, 31+i, x, want)
		if r.Kind != "rise" || !strings.Contains(r.Reason, "Uplink Muster 1, viele Pegel erhöht (50/200)") ||
			!strings.Contains(r.Reason, "Downlink Muster 2, punktuell erhöht (1/200)") {
			t.Fatal(r)
		}
	}
	after, _ := json.Marshal(d.state.Patterns)
	if !bytes.Equal(initial, after) {
		t.Fatal("an incident changed the stored patterns")
	}
}

func TestPatternsOnlyLearnEligibleScans(t *testing.T) {
	b := detectorBand("busy")
	var d Detector
	sweepAt(t, &d, b, 0, []float64{-60, -112, -98}, "")
	if len(d.state.Patterns) != 0 {
		t.Fatal("busy sweep used to seed a center")
	}
	normal := []float64{-96, -112, -98}
	sweepAt(t, &d, b, 1, normal, "")
	raw, err := json.Marshal(d)
	if err != nil || bytes.Contains(raw, []byte("patterns")) || bytes.Contains(raw, []byte("histogram")) {
		t.Fatal("single commissioning sweep retained", err)
	}
	restoreDetector(t, &d)
	for i := range 30 {
		row := normal
		if i == 0 {
			row = []float64{-82, -85, -83}
		}
		sweepAt(t, &d, b, 2+i, row, "")
	}
	restoreDetector(t, &d)
	// A single unusual commissioning sweep must not become its own normal mode.
	r := sweepAt(t, &d, b, 32, []float64{-82, -85, -83}, "")
	if r.Status != "clear" || !strings.Contains(r.Reason, "viele Pegel erhöht (3/3)") {
		t.Fatal(r)
	}
}

func TestPatternsCheckPersistenceAndSize(t *testing.T) {
	b := detectorBand("adaptive")
	b.Profile, b.StartHz, b.EndHz = "tetra", 380_012_500, 394_987_500
	var d Detector
	for i := range 30 {
		// 29 distinct classes at each point before the final sweep.
		x := slices.Repeat([]float64{-30 - 30*float64(i%3) - float64(i/3)*.5}, 400)
		sweepAt(t, &d, b, i, x, "")
		if i == 28 || i == 29 {
			raw, err := json.Marshal(d)
			if err != nil || len(raw)*64 > 4<<20 {
				t.Fatal("unexpected snapshot size", len(raw), err)
			}
			t.Logf("%d scans, 3 centers per direction, 64 receivers with 400 bins: %d bytes", i+1, len(raw)*64)
			restoreDetector(t, &d)
		}
	}
	for _, mutate := range []func(*detectorState){
		func(s *detectorState) { s.Patterns = nil },
		func(s *detectorState) { s.Patterns[0] = nil },
		func(s *detectorState) { s.Patterns[0] = append(s.Patterns[0], s.Patterns[0][0]) },
		func(s *detectorState) { s.Patterns[0][0].Count = 0 },
		func(s *detectorState) { s.Patterns[0][0].Count-- },
		func(s *detectorState) { s.Patterns[0][0].Power = nil },
		func(s *detectorState) { s.Patterns[0][0].Power[0] = 65535 },
		func(s *detectorState) { s.Patterns[0][0].Strong[0] = 0 },
		func(s *detectorState) { s.Patterns[0][0].Strong[0] = 255 },
		func(s *detectorState) { s.Patterns[1][0].Strong = nil },
		func(s *detectorState) {
			for _, c := range s.Patterns[0] {
				c.Power[0] = 0
			}
		},
	} {
		raw, _ := json.Marshal(d)
		var s detectorState
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		mutate(&s)
		raw, _ = json.Marshal(s)
		var invalid Detector
		if json.Unmarshal(raw, &invalid) == nil {
			t.Fatal("accepted inconsistent pattern")
		}
	}
}
