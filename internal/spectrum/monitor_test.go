// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testBand() Band {
	return Band{Name: "Wache 1", Node: Central, Port: "usb-1-2.4", Profile: "eu868", Mode: "busy", Enabled: true,
		StartHz: 868000000, EndHz: 868025000, StepHz: 25000, ThresholdDBM: -85, DeltaDB: 12, WarnSeconds: 5, AlarmSeconds: 10}
}
func openRF(t *testing.T, dir string, targets func() []Target) *Monitor {
	t.Helper()
	m, err := Open(dir, false, targets, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func applyBand(t *testing.T, m *Monitor, b Band) Band {
	t.Helper()
	v, err := m.Apply(Edit{m.View().Revision, "save", b})
	if err != nil {
		t.Fatal(err)
	}
	for i := len(v.Bands) - 1; i >= 0; i-- {
		if b.ID == "" || v.Bands[i].ID == b.ID {
			return v.Bands[i].Band
		}
	}
	t.Fatal("missing band")
	return Band{}
}

func TestBandLimitsAndConflicts(t *testing.T) {
	dir := t.TempDir()
	m := openRF(t, dir, nil)
	b := testBand()
	for _, mutate := range []func(*Band){
		func(b *Band) { b.Port = "usb-1-02" }, func(b *Band) { b.Name = "<script>" },
		func(b *Band) { b.EndHz++ }, func(b *Band) { b.StepHz = 0 },
		func(b *Band) { b.StartHz = math.MinInt64 }, func(b *Band) { b.EndHz = math.MaxInt64 },
		func(b *Band) { b.StepHz = 1000 }, func(b *Band) { b.WarnSeconds = 4 }, func(b *Band) { b.AlarmSeconds = 5 },
		func(b *Band) { b.ThresholdDBM = math.NaN() }, func(b *Band) { b.DeltaDB = math.Inf(1) },
		func(b *Band) { b.Mode = "other" }, func(b *Band) { b.Profile = "uplink" },
		func(b *Band) { b.Profile = "custom"; b.EndHz = b.StartHz + 400*b.StepHz },
		func(b *Band) { b.Profile = "downlink"; b.StartHz = 390000000; b.EndHz = 390025000 },
		func(b *Band) { b.Node = "client:absent" },
	} {
		bad := b
		mutate(&bad)
		if _, err := m.Apply(Edit{1, "save", bad}); err == nil {
			t.Fatalf("invalid configuration %+v", bad)
		}
	}
	first := applyBand(t, m, b)
	if _, err := m.Apply(Edit{2, "save", b}); err == nil {
		t.Fatal("port claimed twice")
	}
	if _, err := m.Apply(Edit{1, "delete", first}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	b.Enabled, b.Port, b.Name = false, "", "Reserve"
	extra := applyBand(t, m, b)
	m = openRF(t, dir, nil)
	if v := m.View(); v.Revision != 3 || len(v.Bands) != 2 || v.Bands[1].Reading.Status != "disabled" {
		t.Fatal(v)
	}
	v, err := m.Apply(Edit{3, "delete", Band{ID: extra.ID}})
	if err != nil || len(v.Bands) != 1 || v.Bands[0].ID != first.ID {
		t.Fatal(v, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "spectrum.json"), []byte(`{"revision":1,"bands":[null]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, false, nil, slog.Default()); err == nil {
		t.Fatal("invalid configuration accepted")
	}
}

func TestRetiredProfileCannotDisableOtherBands(t *testing.T) {
	dir := t.TempDir()
	m := openRF(t, dir, nil)
	active := applyBand(t, m, testBand())
	old := testBand()
	old.Profile, old.Port, old.StartHz, old.EndHz = "msa", "usb-2-1", 467000000, 471000000
	if _, err := m.Apply(Edit{m.View().Revision, "save", old}); err == nil {
		t.Fatal("accepted retired profile")
	}
	old.ID = strings.Repeat("X", 26)
	m.cfg.Bands = append(m.cfg.Bands, &station{Band: old, Model: new(Detector)})
	if err := m.save(m.cfg); err != nil {
		t.Fatal(err)
	}
	m = openRF(t, dir, nil)
	if v := m.View(); len(v.Bands) != 1 || v.Bands[0].Band != active {
		t.Fatal(v)
	}
	p, err := m.Exchange(Central, 0, Report{Ports: []string{active.Port, old.Port}})
	if err != nil || len(p.Jobs) != 1 || p.Jobs[0].Port != active.Port {
		t.Fatal(p, err)
	}
	p.Jobs[0] = Job{Key: p.Jobs[0].Key, Port: old.Port, Profile: old.Profile, StartHz: old.StartHz, EndHz: old.EndHz, StepHz: old.StepHz}
	if p.Valid() {
		t.Fatal("receiver accepted retired profile")
	}
}

func TestFrequencyPlans(t *testing.T) {
	for _, tc := range []struct {
		profile         string
		low, high, step int64
		n               int
	}{
		{"tetra", 380012500, 394987500, 25000, 400}, {"uplink", 380012500, 384987500, 25000, 200},
		{"downlink", 390012500, 394987500, 25000, 200},
		{"custom", 433425000, 433425000, 25000, 1}, {"eu868", 863000000, 870000000, 100000, 71},
	} {
		b := Band{Profile: tc.profile, StartHz: tc.low, EndHz: tc.high, StepHz: tc.step}
		hz := b.Frequencies()
		if b.validateGrid() != nil || len(hz) != tc.n || hz[0] != tc.low || hz[len(hz)-1] != tc.high {
			t.Fatal(tc, hz)
		}
		if b.Profile == "tetra" && (hz[199] != 384987500 || hz[200] != 390012500) {
			t.Fatal("TETRA gap sampled")
		}
	}
}

func TestMeasurementGapsPersistenceAndRearm(t *testing.T) {
	dir := t.TempDir()
	m := openRF(t, dir, nil)
	b := applyBand(t, m, testBand())
	now := time.Now()
	var p Plan
	emit := func(second int, measure bool, db float64) {
		t.Helper()
		r := Report{Token: p.Token, Ports: []string{b.Port}}
		if measure {
			r.Samples = []Sample{{Key: p.Jobs[0].Key, Levels: []float64{db, -112}, SweepMS: 550}}
		}
		var err error
		p, err = m.exchange(Central, 0, r, now.Add(time.Duration(second)*time.Second))
		if err != nil || !p.Valid() || len(p.Jobs) != 1 {
			t.Fatal(p, err)
		}
	}
	want := func(stage string) {
		t.Helper()
		select {
		case c := <-m.notices:
			if c.Stage != stage || !m.current(c) {
				t.Fatalf("got %+v want %s", c, stage)
			}
			if (stage == "warning" || stage == "escalated") && !strings.Contains(c.Reason, "868 MHz") {
				t.Fatal(c.Reason)
			}
		default:
			if stage != "" {
				t.Fatal("missing", stage)
			}
		}
		if len(m.notices) != 0 {
			t.Fatal("unexpected second notice")
		}
	}
	emit(0, false, 0)
	for _, s := range []int{1, 3, 6} {
		emit(s, true, -70)
	}
	want("warning")
	// No complete sweep for a minute must never advance a radio alarm.
	m.audit(now.Add(60 * time.Second))
	m.audit(now.Add(61 * time.Second))
	want("missing")
	if v := m.View().Bands[0]; v.Reading.Status != "offline" || len(v.Levels) != 0 {
		t.Fatal(v)
	}
	m = openRF(t, dir, nil)
	p = Plan{}
	emit(62, false, 0)
	emit(63, true, -70)
	want("restored")
	emit(65, true, -70)
	emit(68, true, -70)
	want("")
	emit(73, true, -70)
	want("escalated")
	m = openRF(t, dir, nil)
	p = Plan{}
	emit(75, false, 0)
	for _, s := range []int{76, 79, 82, 87, 89} {
		emit(s, true, -70)
	}
	want("")
	for _, s := range []int{90, 93, 95} {
		emit(s, true, -102)
	}
	want("online")
	for _, s := range []int{96, 98, 101} {
		emit(s, true, -65)
	}
	want("warning")
}

func TestReferenceAcrossRestartAndReset(t *testing.T) {
	dir := t.TempDir()
	m := openRF(t, dir, nil)
	b := testBand()
	b.Mode, b.Profile, b.StartHz, b.EndHz = "adaptive", "downlink", 390012500, 390037500
	b = applyBand(t, m, b)
	now := time.Now()
	var p Plan
	for i := range 33 {
		if i == 31 {
			m = openRF(t, dir, nil)
			p = Plan{}
		}
		r := Report{Token: p.Token, Ports: []string{b.Port}}
		if i != 0 && i != 31 {
			a := -55.0
			if i == 32 {
				a = -115
			}
			r.Samples = []Sample{{Key: p.Jobs[0].Key, Levels: []float64{a, -115}}}
		}
		var err error
		p, err = m.exchange(Central, 0, r, now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}
	if r := m.View().Bands[0].Reading; r.Learned != 30 || r.Kind != "loss" || r.Status != "pending" {
		t.Fatal(r)
	}
	before := p.Jobs[0].Key
	v, err := m.Apply(Edit{2, "reset", Band{ID: b.ID}})
	if err != nil || v.Bands[0].Reading.Learned != 0 || len(v.Bands[0].Levels) != 0 {
		t.Fatal(err, v)
	}
	p, err = m.exchange(Central, 0, Report{Token: p.Token, Ports: []string{b.Port}, Samples: []Sample{{Key: before, Levels: []float64{-11, -11}}}}, now.Add(33*time.Second))
	if err != nil || before == p.Jobs[0].Key || m.View().Bands[0].Reading.Learned != 0 {
		t.Fatal("old data updated reset model", err)
	}
}

func TestReportsMustMatchReceiverAndAssignment(t *testing.T) {
	client := Target{ID: "client:alpha", Name: "alpha", Instance: 8}
	m := openRF(t, t.TempDir(), func() []Target { return []Target{client} })
	b := testBand()
	applyBand(t, m, b)
	b.Node = client.ID
	applyBand(t, m, b)
	r := Report{Ports: []string{b.Port}}
	p, err := m.Exchange(client.ID, client.Instance, r)
	if err != nil || !p.Valid() || len(p.Jobs) != 1 {
		t.Fatal(p, err)
	}
	if _, err := m.Exchange(client.ID, 0, r); err == nil {
		t.Fatal("wrong registration")
	}
	r.Token = p.Token
	if _, err := m.Exchange(Central, 0, r); err == nil {
		t.Fatal("wrong node")
	}
	key := p.Jobs[0].Key
	for _, bad := range [][]Sample{
		{{Key: key, Levels: []float64{0}}}, {{Key: key, Levels: []float64{-128, -10}}},
		{{Key: key, Levels: []float64{math.NaN(), -10}}}, {{Key: key, Levels: []float64{0, 0}, Failed: true}},
		{{Key: key, Levels: []float64{0, 0}}, {Key: key, Levels: []float64{0, 0}}},
	} {
		r.Samples = bad
		if _, err := m.Exchange(client.ID, 8, r); err == nil {
			t.Fatal("accepted invalid report")
		}
	}
	r.Samples = []Sample{{Key: key, Levels: []float64{-79, -117}}}
	if _, err := m.Exchange(client.ID, 8, r); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Exchange(client.ID, 8, r); err == nil {
		t.Fatal("replay accepted")
	}
	v := m.View()
	if len(v.Bands[0].Levels) != 0 || !slices.Equal(v.Bands[1].Levels, r.Samples[0].Levels) {
		t.Fatal(v)
	}
	v.Bands[1].Levels[0] = 0
	if m.View().Bands[1].Levels[0] != -79 {
		t.Fatal("aliased sample")
	}
	client.Instance++
	if _, err := m.Apply(Edit{v.Revision, "reset", v.Bands[1].Band}); err == nil {
		t.Fatal("model reset rebound the USB plan to a replacement client")
	}
	p, err = m.Exchange(client.ID, client.Instance, Report{})
	if err != nil || len(p.Jobs) != 0 || len(m.View().Bands[1].Levels) != 0 {
		t.Fatal("replacement inherited USB plan")
	}
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "Wache") || strings.Contains(string(raw), "model") {
		t.Fatal("unnecessary metadata in client plan")
	}
}

func TestPauseRetiresAssignmentsAndPendingNotifications(t *testing.T) {
	target := Target{ID: "client:alpha", Instance: 1}
	m := openRF(t, t.TempDir(), func() []Target { return []Target{target} })
	b := testBand()
	b.Node = target.ID
	b = applyBand(t, m, b)
	r := Report{Ports: []string{b.Port}}
	p, err := m.Exchange(target.ID, target.Instance, r)
	if err != nil || len(p.Jobs) != 1 {
		t.Fatal(err, p)
	}
	old := Change{Band: b, key: p.Jobs[0].Key}
	r.Token = p.Token
	r.Samples = []Sample{{Key: old.key, Levels: []float64{-79, -117}}}
	if _, err := m.Exchange(target.ID, target.Instance, r); err != nil || !m.current(old) {
		t.Fatal(err)
	}
	target.Paused = true
	if paused, err := m.Exchange(target.ID, target.Instance, Report{}); err != nil || len(paused.Jobs) != 0 {
		t.Fatal(err, paused)
	}
	target.Paused = false
	p, err = m.Exchange(target.ID, target.Instance, Report{Ports: r.Ports})
	if err != nil || len(p.Jobs) != 1 || p.Jobs[0].Key == old.key || m.current(old) {
		t.Fatal("stale assignment after resume", err, p)
	}
	if result := m.View().Bands[0]; result.Reading.Status != "waiting" || result.At != "" || len(result.Levels) > 0 {
		t.Fatal(result)
	}
}

func TestDemoShowsBothExamplesAndRecovery(t *testing.T) {
	for _, tc := range []struct {
		phase  int64
		status string
	}{{0, "pending"}, {5, "warning"}, {15, "escalated"}, {32, "clear"}} {
		for i, kind := range []string{"loss", "busy"} {
			v := demoView(time.Unix((360+tc.phase+int64(i*18))*2, 0))
			r := v.Bands[i]
			if !v.Demo || len(r.Levels) != len(r.Band.Frequencies()) || r.Reading.Status != tc.status || tc.status != "clear" && r.Reading.Kind != kind {
				t.Fatal(tc, kind, r.Reading)
			}
		}
	}
}

func TestTwoSticksRunConcurrentlyAndStopOnPlanLoss(t *testing.T) {
	m := openRF(t, t.TempDir(), nil)
	b := testBand()
	applyBand(t, m, b)
	b.Port, b.Profile, b.StartHz, b.EndHz = "usb-2-1", "uplink", 380012500, 380037500
	applyBand(t, m, b)
	var running atomic.Int32
	r := receiver{devices: func() ([]string, error) { return []string{"usb-1-2.4", "usb-2-1"}, nil }, poll: time.Millisecond, idle: time.Millisecond, retry: time.Second}
	r.scan = func(ctx context.Context, port string, hz []int64, narrow bool, focus func() []int, emit func([]float64) error) error {
		running.Add(1)
		defer running.Add(-1)
		if narrow != (port == "usb-2-1") || len(hz) != 2 {
			t.Error(port, hz, narrow)
		}
		if err := emit([]float64{-94, -102}); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	disconnected, stopped := false, false
	r.run(ctx, func(ctx context.Context, report Report) (Plan, error) {
		if disconnected {
			stopped = running.Load() == 0 && report.Token == "" && len(report.Samples) == 0
			cancel()
			return Plan{}, ErrReport
		}
		p, err := m.Exchange(Central, 0, report)
		if v := m.View(); len(v.Bands[0].Levels) > 0 && len(v.Bands[1].Levels) > 0 && running.Load() == 2 {
			disconnected = true
			return Plan{}, ErrReport
		}
		return p, err
	}, m.log)
	if !disconnected || !stopped || running.Load() != 0 {
		t.Fatal("concurrent measurement or cancellation failed")
	}
}
