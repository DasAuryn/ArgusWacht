// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	referenceScans = 30
	carrierScans   = 27
)

// One detector per receiver and band. Its owner serializes calls. Only
// reference features and the last notification survive an interruption.
type Detector struct {
	state    detectorState
	runs     []dwell
	recovery dwell
	last     time.Time
	previous Reading
}

type detectorState struct {
	Binding  string         `json:"binding,omitempty"`
	Learned  int            `json:"learned"`
	Bins     []referenceBin `json:"bins,omitempty"`
	Alert    *sentAlert     `json:"alert,omitempty"`
	Patterns []bandPatterns `json:"patterns,omitempty"`
}

type sentAlert struct {
	Stage string `json:"stage"`
	Bin   int    `json:"bin"`
	Kind  string `json:"kind"`
}

type referenceBin struct {
	Histogram []byte  `json:"histogram,omitempty"`
	Low       float64 `json:"low,omitempty"`
	High      float64 `json:"high,omitempty"`
	Occupied  int     `json:"occupied"`
}

func (d Detector) MarshalJSON() ([]byte, error) {
	s := d.state
	// A histogram with just one observation would reproduce the first sweep.
	if s.Learned == 1 {
		s.Learned = 0
		s.Bins = make([]referenceBin, len(s.Bins))
		s.Patterns = nil
	}
	return json.Marshal(s)
}

func (d *Detector) UnmarshalJSON(raw []byte) error {
	var s detectorState
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return err
	}
	invalid := errors.New("ungültiges lokales Pegelprofil")
	if s.Learned < 0 || s.Learned > referenceScans || len(s.Bins) > 400 ||
		(len(s.Bins) == 0 && (s.Learned != 0 || s.Binding != "" || s.Alert != nil)) {
		return invalid
	}
	if len(s.Bins) > 0 {
		if key, err := hex.DecodeString(s.Binding); err != nil || len(key) != sha256.Size {
			return invalid
		}
	}
	for _, bin := range s.Bins {
		if bin.Occupied < 0 || bin.Occupied > s.Learned || bin.Low < -127.5 || bin.High > 0 || bin.Low > bin.High {
			return invalid
		}
		h := bin.Histogram
		if s.Learned == referenceScans {
			if len(h) != 0 {
				return invalid
			}
			continue
		}
		if len(h)%2 != 0 || len(h) > 2*s.Learned || bin.Low != 0 || bin.High != 0 {
			return invalid
		}
		count := 0
		for i := 0; i < len(h); i += 2 {
			if h[i+1] == 0 || i > 0 && h[i] <= h[i-2] {
				return invalid
			}
			count += int(h[i+1])
		}
		if count != s.Learned {
			return invalid
		}
	}
	if !s.validPatterns() {
		return invalid
	}
	if a := s.Alert; a != nil && (a.Bin < 0 || a.Bin >= len(s.Bins) ||
		a.Kind != "busy" && s.Learned < referenceScans ||
		a.Stage != "warning" && a.Stage != "escalated" || a.Kind != "rise" && a.Kind != "loss" && a.Kind != "busy") {
		return invalid
	}
	*d = Detector{state: s}
	return nil
}

// The same number of bins can describe a different stick or frequency grid.
func detectorBinding(b Band) string {
	b.Name, b.Enabled, b.WarnSeconds, b.AlarmSeconds = "", false, 0, 0
	data, _ := json.Marshal(b)
	key := sha256.Sum256(data)
	return hex.EncodeToString(key[:])
}

func signalBucket(x float64) byte { return byte(math.Round((x + 127.5) * 2)) }

// Keep sorted (half-dBm class, frequency) pairs, never a sequence of scans.
// At most 29 pairs per bin can reach disk before the profile is frozen.
func (s *detectorState) learn(levels []float64, threshold float64) {
	s.Learned++
	for i, x := range levels {
		p := &s.Bins[i]
		if x >= threshold {
			p.Occupied++
		}
		bucket := signalBucket(x)
		h := p.Histogram
		j := 0
		for j < len(h) && h[j] < bucket {
			j += 2
		}
		if j < len(h) && h[j] == bucket {
			h[j+1]++
		} else {
			h = slices.Insert(h, j, bucket, byte(1))
		}
		p.Histogram = h
		if s.Learned == referenceScans {
			// Discard the lowest and highest 10% at each frequency.
			p.Low, p.High = p.rank(4), p.rank(27)
			p.Histogram = nil
		}
	}
}

func (p referenceBin) rank(k int) float64 {
	for i := 0; i < len(p.Histogram); i += 2 {
		k -= int(p.Histogram[i+1])
		if k <= 0 {
			return float64(p.Histogram[i])/2 - 127.5
		}
	}
	return 0
}

type dwell struct {
	kind  string
	start time.Time
	count int
}

func (r *dwell) observe(kind string, now time.Time) {
	if kind == "" {
		*r = dwell{}
		return
	}
	if kind != r.kind {
		*r = dwell{kind: kind, start: now}
	}
	r.count = min(3, r.count+1)
}

func (r dwell) reached(now time.Time, seconds int) bool {
	return r.count >= 3 && now.Sub(r.start) >= time.Duration(seconds)*time.Second
}

// Interrupt breaks both dwell and recovery. Missing samples cannot clear an
// alert, nor count towards an escalation after data resumes.
func (d *Detector) Interrupt() {
	clear(d.runs)
	d.recovery = dwell{}
}

// Observe consumes a complete power sweep in Band.Frequencies order. A
// non-empty second result is a single notification transition for the band.
func (d *Detector) Observe(b Band, now time.Time, levels []float64) (Reading, string) {
	hz := b.Frequencies()
	if !d.last.IsZero() && !now.After(d.last) {
		return d.previous, ""
	}
	valid := len(hz) > 0 && len(levels) == len(hz) && !now.IsZero()
	for _, x := range levels {
		if !(x >= -127.5 && x <= 0) {
			valid = false
			break
		}
	}
	if !valid {
		d.Interrupt()
		r := Reading{Status: "learning", Learned: d.state.Learned, Reason: "Keine vollständige gültige Pegelmessung."}
		if a := d.state.Alert; a != nil {
			r.Status, r.Kind = a.Stage, a.Kind
		}
		return r, ""
	}
	key := detectorBinding(b)
	if key != d.state.Binding || len(d.state.Bins) != len(hz) || d.state.Learned > 0 && len(d.state.Patterns) != patternBands(b) {
		*d = Detector{state: detectorState{Binding: key, Bins: make([]referenceBin, len(hz))}}
	}
	if now.Sub(d.last) > 45*time.Second {
		d.Interrupt()
	}
	d.last = now
	if len(d.runs) != len(levels) {
		d.runs = make([]dwell, len(levels))
	}
	r, change := d.process(b, now, hz, levels)
	if d.state.Learned == referenceScans {
		if r.Reason != "" {
			r.Reason += " "
		}
		r.Reason += d.state.describePatterns(b, levels)
	}
	d.previous = r
	return r, change
}

func (d *Detector) process(b Band, now time.Time, hz []int64, levels []float64) (Reading, string) {
	s := &d.state
	ready := s.Learned == referenceScans
	peak, occupied, rising := 0, 0, 0
	best, strongestRise := -1, -1
	var maxRise float64
	for i, x := range levels {
		if x > levels[peak] {
			peak = i
		}
		if x >= b.ThresholdDBM {
			occupied++
		}
		kind := ""
		if ready {
			p := s.Bins[i]
			delta := x - p.High
			if delta >= b.DeltaDB {
				rising++
				if delta > maxRise {
					maxRise, strongestRise = delta, i
				}
				kind = "rise"
			} else if p.Occupied >= carrierScans && x < b.ThresholdDBM && p.Low-x >= b.DeltaDB {
				kind = "loss"
			}
		}
		if b.Mode == "busy" {
			kind = ""
			if x >= b.ThresholdDBM {
				kind = "busy"
			}
		}
		run := &d.runs[i]
		run.observe(kind, now)
		if kind != "" && (best < 0 || run.start.Before(d.runs[best].start) ||
			run.start.Equal(d.runs[best].start) && levels[i] > levels[best]) {
			best = i
		}
	}
	r := Reading{Status: "clear", Learned: s.Learned, PeakDBM: levels[peak], FrequencyHz: hz[peak],
		Occupancy: 100 * float64(occupied) / float64(len(levels))}
	if a := s.Alert; a != nil {
		anchor := d.runs[a.Bin]
		qualified := best >= 0 && d.runs[best].reached(now, b.WarnSeconds)
		if anchor.kind == a.Kind && (anchor.reached(now, b.WarnSeconds) || !qualified) {
			// Prefer the reported frequency over fluctuating parallel peaks.
			best = a.Bin
		} else {
			d.recovery.observe("normal", now)
			if !d.recovery.reached(now, 5) {
				r.PeakDBM, r.FrequencyHz = levels[a.Bin], hz[a.Bin]
				r.Status, r.Kind, r.Reason = a.Stage, a.Kind, "Die lokale Pegelprüfung wartet auf eine stabile Erholung."
				return r, ""
			}
			s.Alert = nil
			d.recovery = dwell{}
			if !qualified {
				r.PeakDBM, r.FrequencyHz = levels[a.Bin], hz[a.Bin]
				r.Reason = "Die anhaltende Pegelabweichung ist nicht mehr messbar."
				return r, "online"
			}
			// A second independently sustained frequency gets its own warning
			// and escalation instead of inheriting the old notification stage.
		}
	}
	d.recovery = dwell{}
	if best >= 0 {
		run := d.runs[best]
		r.Status, r.Kind, r.PeakDBM, r.FrequencyHz = "pending", run.kind, levels[best], hz[best]
		r.Seconds = int(now.Sub(run.start) / time.Second)
		r.Reason = s.explain(b, best, run.kind, levels[best], rising)
		change := ""
		if run.reached(now, b.WarnSeconds) {
			if s.Alert == nil {
				s.Alert = &sentAlert{Stage: "warning"}
				change = "warning"
			} else if s.Alert.Stage == "warning" && run.reached(now, b.AlarmSeconds) {
				s.Alert.Stage = "escalated"
				change = "escalated"
			}
			s.Alert.Bin, s.Alert.Kind = best, run.kind
		}
		if s.Alert != nil {
			r.Status = s.Alert.Stage
		}
		return r, change
	}
	if !ready {
		s.learnPatterns(b, levels)
		s.learn(levels, b.ThresholdDBM)
		r.Learned = s.Learned
		if s.Learned < referenceScans {
			r.Status = "learning"
			r.Reason = fmt.Sprintf("KI lernt das lokale Pegelprofil (%d/%d).", s.Learned, referenceScans)
			if b.Mode == "busy" {
				r.Reason += " Die feste Pegelschwelle ist aktiv."
			}
			return r, ""
		}
	}
	if b.Mode == "busy" && strongestRise >= 0 {
		r.Reason = fmt.Sprintf("KI-Profil bei %s MHz um %s dB überschritten. Alle Pegel unter der Meldeschwelle.", mhz(hz[strongestRise]), decibels(maxRise))
	}
	return r, ""
}

func mhz(hz int64) string {
	return strings.Replace(strconv.FormatFloat(float64(hz)/1e6, 'f', -1, 64), ".", ",", 1)
}

func decibels(value float64) string {
	return strings.Replace(strconv.FormatFloat(value, 'f', 1, 64), ".", ",", 1)
}

func (s *detectorState) explain(b Band, i int, kind string, level float64, rising int) string {
	if s.Learned < referenceScans {
		return fmt.Sprintf("Belegung ab %s dBm. KI-Profil noch im Aufbau (%d/%d).", decibels(b.ThresholdDBM), s.Learned, referenceScans)
	}
	p := s.Bins[i]
	switch kind {
	case "loss":
		return fmt.Sprintf("Referenzsignal fehlt am Messpunkt. Der Pegel liegt %s dB unter dem üblichen Bereich (ab %s dBm).", decibels(p.Low-level), decibels(p.Low))
	case "busy":
		return fmt.Sprintf("Belegung ab %s dBm. Der Pegel liegt %s dB über dem üblichen Bereich (bis %s dBm).", decibels(b.ThresholdDBM), decibels(level-p.High), decibels(p.High))
	default:
		return fmt.Sprintf("Ungewöhnliche Belegung an %d von %d Messpunkten. Der Pegel liegt %s dB über dem üblichen Bereich (bis %s dBm).", rising, len(s.Bins), decibels(level-p.High), decibels(p.High))
	}
}
