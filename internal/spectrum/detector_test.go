// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

func detectorBand(mode string) Band {
	return Band{ID: "first", Node: "central", Port: "usb-1-2.4", Profile: "custom", Mode: mode, Enabled: true,
		StartHz: 868_500_000, EndHz: 868_550_000, StepHz: 25_000,
		ThresholdDBM: -80, DeltaDB: 10, WarnSeconds: 5, AlarmSeconds: 12}
}

func sweepAt(t *testing.T, d *Detector, b Band, sec int, levels []float64, want string) Reading {
	t.Helper()
	r, change := d.Observe(b, time.Unix(1_750_000_000+int64(sec), 0), levels)
	if change != want || (change == "online" && r.Status != "clear") || (change != "" && change != "online" && r.Status != change) {
		t.Fatalf("scan %d: change=%q, want %q, reading=%+v", sec, change, want, r)
	}
	return r
}

func restoreDetector(t *testing.T, d *Detector) {
	t.Helper()
	raw, err := json.Marshal(*d)
	if err != nil || bytes.Contains(raw, []byte("usb-")) || bytes.Contains(raw, []byte("2025-")) || bytes.Contains(raw, []byte("reason")) {
		t.Fatal("snapshot contains data outside the profile", err)
	}
	if err = json.Unmarshal(raw, d); err != nil {
		t.Fatal(err)
	}
}

func TestDetectorBusyContinuityAndRecovery(t *testing.T) {
	b := detectorBand("busy")
	var d Detector
	busy := []float64{-110, -80, -100}
	clear := []float64{-109, -93, -110}
	for i := range 20 {
		x := slices.Clone(clear)
		x[(i+1)%len(x)] = -60
		r := sweepAt(t, &d, b, i, x, "")
		if r.Seconds != 0 || r.Learned != 0 || r.Status != "pending" || r.Kind != "busy" {
			t.Fatal("moving peaks combined", r)
		}
	}
	sweepAt(t, &d, b, 20, busy, "")
	sweepAt(t, &d, b, 21, busy, "")
	// A moving stronger peak must not mask a persistent weaker one.
	r := sweepAt(t, &d, b, 25, []float64{-60, -80, -100}, "warning")
	if r.FrequencyHz != b.StartHz+b.StepHz || r.PeakDBM != -80 || r.Seconds != 5 || math.Abs(r.Occupancy-200.0/3) > 1e-10 {
		t.Fatal(r)
	}
	sweepAt(t, &d, b, 26, clear, "")
	sweepAt(t, &d, b, 29, clear, "")
	sweepAt(t, &d, b, 30, busy, "")
	sweepAt(t, &d, b, 35, busy, "")
	sweepAt(t, &d, b, 41, busy, "")
	sweepAt(t, &d, b, 42, busy, "escalated")
	sweepAt(t, &d, b, 43, busy, "")
	sweepAt(t, &d, b, 44, clear, "")
	sweepAt(t, &d, b, 45, clear, "")
	d.Interrupt()
	sweepAt(t, &d, b, 51, clear, "")
	sweepAt(t, &d, b, 53, clear, "")
	sweepAt(t, &d, b, 56, clear, "online")
	r = sweepAt(t, &d, b, 57, clear, "")
	if r.Learned != 1 {
		t.Fatal("learned during incident or recovery", r)
	}
}

func TestDetectorTimingAndRestart(t *testing.T) {
	b := detectorBand("busy")
	x := []float64{-75, -100, -105}
	var d Detector
	sweepAt(t, &d, b, 0, x, "")
	sweepAt(t, &d, b, 12, x, "")
	sweepAt(t, &d, b, 12, x, "")
	sweepAt(t, &d, b, 11, x, "")
	sweepAt(t, &d, b, 13, x, "warning")
	restoreDetector(t, &d)
	if r := sweepAt(t, &d, b, 14, x, ""); r.Seconds != 0 || r.Status != "warning" {
		t.Fatal(r)
	}
	sweepAt(t, &d, b, 20, x, "")
	sweepAt(t, &d, b, 66, x, "")
	sweepAt(t, &d, b, 70, x, "")
	sweepAt(t, &d, b, 76, x, "")
	d.Interrupt()
	sweepAt(t, &d, b, 78, x, "")
	sweepAt(t, &d, b, 80, x, "")
	sweepAt(t, &d, b, 89, x, "")
	sweepAt(t, &d, b, 90, x, "escalated")
	restoreDetector(t, &d)
	for i := 91; i < 110; i++ {
		r := sweepAt(t, &d, b, i, x, "")
		if r.Status != "escalated" {
			t.Fatal("escalation forgotten", r)
		}
	}
	for i := 110; i < 116; i++ {
		y := []float64{-101, -103, -104}
		y[1+i%2] = -50
		change := ""
		if i == 115 {
			change = "online"
		}
		sweepAt(t, &d, b, i, y, change)
	}
}

func TestDetectorAdaptiveTETRA(t *testing.T) {
	b := detectorBand("adaptive")
	b.Profile, b.StartHz, b.EndHz = "tetra", 380_012_500, 394_987_500
	var d Detector
	normal := slices.Repeat([]float64{-112}, 400)
	normal[200], normal[399] = -62, -55
	for i := range 30 {
		sample := slices.Clone(normal)
		if i == 0 {
			sample[0], sample[200] = 0, -127.5
		}
		r := sweepAt(t, &d, b, i, sample, "")
		if r.Learned != i+1 || i < 29 && r.Status != "learning" {
			t.Fatal(r)
		}
		if i == 14 {
			restoreDetector(t, &d)
		}
	}
	restoreDetector(t, &d)
	for i := 30; i < 50; i++ {
		r := sweepAt(t, &d, b, i, normal, "")
		if r.Status != "clear" || r.Occupancy != .5 || r.FrequencyHz != 394_987_500 || r.Learned != 30 {
			t.Fatal(r)
		}
	}
	loss := slices.Clone(normal)
	loss[200] = -112
	sweepAt(t, &d, b, 50, loss, "")
	sweepAt(t, &d, b, 52, loss, "")
	r := sweepAt(t, &d, b, 55, loss, "warning")
	if r.Kind != "loss" || r.FrequencyHz != 390_012_500 || r.PeakDBM != -112 || !strings.Contains(r.Reason, "Referenzsignal fehlt") {
		t.Fatal("missing carrier", r)
	}
	sweepAt(t, &d, b, 62, loss, "escalated")
	sweepAt(t, &d, b, 65, normal, "")
	sweepAt(t, &d, b, 67, normal, "")
	sweepAt(t, &d, b, 70, normal, "online")
	higher := slices.Clone(normal)
	for i := range 200 {
		higher[i] += b.DeltaDB
	}
	sweepAt(t, &d, b, 71, higher, "")
	sweepAt(t, &d, b, 73, higher, "")
	r = sweepAt(t, &d, b, 76, higher, "warning")
	if r.Kind != "rise" || r.FrequencyHz != b.StartHz || r.PeakDBM != -102 || !strings.Contains(r.Reason, "200 von 400") {
		t.Fatal("elevated floor", r)
	}
	sweepAt(t, &d, b, 83, higher, "escalated")
	for i := 84; i < 160; i++ {
		if r := sweepAt(t, &d, b, i, higher, ""); r.Status != "escalated" {
			t.Fatal("learned incident", r)
		}
	}
}

func TestDetectorBusyProfileIsAdvisory(t *testing.T) {
	b := detectorBand("busy")
	var d Detector
	for i := range 30 {
		sweepAt(t, &d, b, i, []float64{-110, -112, -108}, "")
	}
	for i := 30; i < 50; i++ {
		r := sweepAt(t, &d, b, i, []float64{-92, -112, -108}, "")
		if r.Status != "clear" || r.Kind != "" || !strings.Contains(r.Reason, "18,0 dB") {
			t.Fatal(r)
		}
	}
}

func TestDetectorIncompleteAndInvalidSweeps(t *testing.T) {
	b := detectorBand("busy")
	var d Detector
	x := []float64{0, -100, -127.5}
	sweepAt(t, &d, b, 0, x, "")
	sweepAt(t, &d, b, 2, x, "")
	for i, bad := range [][]float64{nil, {}, x[:1], {0, -90, -110, -110}, {0, math.NaN(), -106}, {1, -90, -120}, {-128, -100, -110}} {
		r := sweepAt(t, &d, b, 3+i, bad, "")
		if r.Learned != 0 {
			t.Fatal("bad scan learned", r)
		}
	}
	r := sweepAt(t, &d, b, 12, x, "")
	if r.Seconds != 0 {
		t.Fatal("gap counted", r)
	}
	sweepAt(t, &d, b, 14, x, "")
	sweepAt(t, &d, b, 17, x, "warning")
}

func TestDetectorDistinctReceiversAndConfiguration(t *testing.T) {
	const receivers = 16
	var models [receivers]Detector
	b := detectorBand("adaptive")
	for i := range 30 {
		for j := range models {
			b.Port = string(rune('a' + j))
			x := []float64{float64(-103 + j), -100, -100}
			sweepAt(t, &models[j], b, i, x, "")
			sweepAt(t, &models[j], b, i, x, "")
		}
	}
	for j := range models {
		b.Port = string(rune('a' + j))
		restoreDetector(t, &models[j])
		b.Name = "Umbenannt"
		b.WarnSeconds = 6
		r := sweepAt(t, &models[j], b, 31, []float64{float64(-103 + j), -100, -100}, "")
		if r.Status != "clear" || r.Learned != 30 {
			t.Fatal("lost profile or mixed measurements", r)
		}
		b.Node = "client:other"
		r = sweepAt(t, &models[j], b, 32, []float64{-50, -50, -50}, "")
		if r.Status != "learning" || r.Learned != 1 {
			t.Fatal("reused a profile", r)
		}
		b.Node = "central"
	}
}

func TestDetectorRejectInvalidSnapshots(t *testing.T) {
	var d Detector
	restoreDetector(t, &d)
	for _, raw := range []string{
		`{"learned":31}`, `{"learned":-1}`, `{"bins":[{"occupied":2}]}`, `{"alert":{"bin":4,"stage":"warning","kind":"busy"}}`, `{"unexpected":"data"}`,
	} {
		if json.Unmarshal([]byte(raw), &d) == nil {
			t.Fatal("accepted invalid profile", raw)
		}
	}
}

func TestDetectorSecondSustainedFrequencyGetsOwnAlert(t *testing.T) {
	for _, previouslyEscalated := range []bool{false, true} {
		b := detectorBand("busy")
		var d Detector
		first := []float64{-70, -120, -100}
		second := []float64{-112, -60, -100}
		sweepAt(t, &d, b, 0, first, "")
		sweepAt(t, &d, b, 2, first, "")
		sweepAt(t, &d, b, 5, first, "warning")
		start := 6
		if previouslyEscalated {
			sweepAt(t, &d, b, 12, first, "escalated")
			start = 13
		}
		for sec := 0; sec <= 15; sec++ {
			want := ""
			switch sec {
			case 5:
				want = "warning"
			case 12:
				want = "escalated"
			}
			r := sweepAt(t, &d, b, start+sec, second, want)
			if want != "" && (r.FrequencyHz != b.StartHz+b.StepHz || r.Seconds != sec) {
				t.Fatal("mixed radio events", r)
			}
		}
	}
}

func TestDetectorLearnedSpreadAndReliableCarrier(t *testing.T) {
	b := detectorBand("adaptive")
	var d Detector
	// Normal fluctuation at one point, occasional weak readings on two carriers.
	for i := range 30 {
		x := []float64{-115, -68, -68}
		if i%2 == 0 {
			x[0] = -96
		}
		if i < 4 {
			x[1] = -104
		}
		if i < 3 {
			x[2] = -104
		}
		sweepAt(t, &d, b, i, x, "")
	}
	// The intermittent reference was present only in 26 of the first 30 sweeps.
	for i := 30; i < 45; i++ {
		r := sweepAt(t, &d, b, i, []float64{-87, -110, -72}, "")
		if r.Status != "clear" {
			t.Fatal("normal variations treated as anomalies", r)
		}
	}
	fall := []float64{-87, -110, -111}
	sweepAt(t, &d, b, 45, fall, "")
	sweepAt(t, &d, b, 48, fall, "")
	r := sweepAt(t, &d, b, 50, fall, "warning")
	if r.Kind != "loss" || r.FrequencyHz != b.EndHz || !strings.Contains(r.Reason, "43,0 dB") {
		t.Fatal("carrier or learned lower limit incorrect", r)
	}
}

func TestDetectorLearningSnapshotSize(t *testing.T) {
	b := detectorBand("adaptive")
	b.Profile, b.StartHz, b.EndHz = "tetra", 380_012_500, 394_987_500
	var d Detector
	for i := range 29 {
		sweepAt(t, &d, b, i, slices.Repeat([]float64{-20 - float64(i)/2}, 400), "")
	}
	raw, err := json.Marshal(d)
	if err != nil || len(raw)*64 > 4<<20 {
		t.Fatal("learning profile too large", len(raw), err)
	}
	t.Logf("29 distinct classes, 400 bins: %d bytes for one receiver, %d for 64", len(raw), len(raw)*64)
	restoreDetector(t, &d)
	sweepAt(t, &d, b, 29, slices.Repeat([]float64{-34.5}, 400), "")
	raw, err = json.Marshal(d)
	if err != nil || bytes.Contains(raw, []byte("histogram")) {
		t.Fatal("retained histogram after initial training", err)
	}
	t.Logf("completed reference profile: %d bytes for one receiver", len(raw))
}
