// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import (
	"fmt"
	"math"
	"strings"
)

const maxPatterns = 3

// Per-frequency sufficient statistics for one online k-means center.
// Sums of quantized attenuation classes avoid storing scans or repeatedly
// rounding the updated centroid. Strong counts retain conditional occupancy.
type patternCenter struct {
	Count  int      `json:"count"`
	Power  []uint16 `json:"power"`
	Strong []byte   `json:"strong"`
}

type bandPatterns []patternCenter

func powerClass(level float64) uint16 {
	// Use the same half-dB input grid as the independent per-bin model.
	return (255 - uint16(signalBucket(level)) + 2) / 4
}

func (p patternCenter) level(i int) float64 {
	return max(-127.5, -2*float64(p.Power[i])/float64(p.Count))
}

// The two directions of the TETRA grid can change independently.
func patternBands(b Band) int {
	if b.Profile == "tetra" {
		return 2
	}
	return 1
}

func (patterns bandPatterns) closest(levels []float64, minCount int) (int, float64) {
	best, distance := -1, math.Inf(1)
	for index, p := range patterns {
		if p.Count < minCount {
			continue
		}
		var sum float64
		for i, level := range levels {
			delta := -2*float64(powerClass(level)) + 2*float64(p.Power[i])/float64(p.Count)
			sum += delta * delta
		}
		if sum < distance {
			best, distance = index, sum
		}
	}
	return best, distance
}

// Seed a new pattern only outside a 2 dB RMS radius and with at least
// one configured delta's worth of total squared change across the band.
func (s *detectorState) learnPatterns(b Band, levels []float64) {
	if s.Learned == 0 {
		s.Patterns = make([]bandPatterns, patternBands(b))
	}
	width := len(levels) / len(s.Patterns)
	for side, patterns := range s.Patterns {
		part := levels[side*width : (side+1)*width]
		best, distance := patterns.closest(part, 1)
		if len(patterns) < maxPatterns && distance > max(4*float64(width), b.DeltaDB*b.DeltaDB) {
			best = len(patterns)
			patterns = append(patterns, patternCenter{Power: make([]uint16, width), Strong: make([]byte, width)})
			s.Patterns[side] = patterns
		}
		p := &patterns[best]
		p.Count++
		for i, level := range part {
			p.Power[i] += powerClass(level)
			if level >= b.ThresholdDBM {
				p.Strong[i]++
			}
		}
	}
}

func (s detectorState) validPatterns() bool {
	if s.Learned == 0 {
		return len(s.Patterns) == 0
	}
	n := len(s.Patterns)
	if n != 1 && !(n == 2 && len(s.Bins) == 400) {
		return false
	}
	width := len(s.Bins) / n
	for side, patterns := range s.Patterns {
		if len(patterns) == 0 || len(patterns) > maxPatterns {
			return false
		}
		total := 0
		strong := make([]int, width)
		powers := make([]int, width)
		for _, p := range patterns {
			if p.Count < 1 || p.Count > s.Learned || len(p.Power) != width || len(p.Strong) != width {
				return false
			}
			total += p.Count
			for i, power := range p.Power {
				if int(power) > 64*p.Count || int(p.Strong[i]) > p.Count {
					return false
				}
				strong[i] += int(p.Strong[i])
				powers[i] += int(power)
			}
		}
		if total != s.Learned {
			return false
		}
		for i, count := range strong {
			bin := s.Bins[side*width+i]
			if count != bin.Occupied || !bin.matchesPower(powers[i], s.Learned) {
				return false
			}
		}
	}
	return true
}

// Verify aggregate attenuation against the histogram or the two retained
// order statistics. The four lowest levels are at or below Low, and 27
// are at or below High. Attenuation increases as the level falls.
func (bin referenceBin) matchesPower(total, learned int) bool {
	if learned == referenceScans {
		low, high := int(powerClass(bin.Low)), int(powerClass(bin.High))
		return total >= 4*low+23*high && total <= 3*64+23*low+4*high
	}
	for i := 0; i < len(bin.Histogram); i += 2 {
		level := float64(bin.Histogram[i])/2 - 127.5
		total -= int(powerClass(level)) * int(bin.Histogram[i+1])
	}
	return total == 0
}

// Descriptive only. No cluster assignment can start or suppress an alert.
func (s detectorState) describePatterns(b Band, levels []float64) string {
	var parts []string
	width := len(levels) / len(s.Patterns)
	for side, patterns := range s.Patterns {
		part := levels[side*width : (side+1)*width]
		// Isolated commissioning outliers are not normal patterns.
		best, _ := patterns.closest(part, 3)
		p := patterns[best]
		rises, missing := 0, 0
		for i, level := range part {
			delta := level - p.level(i)
			if delta >= b.DeltaDB {
				rises++
			}
			if int(p.Strong[i])*10 >= 9*p.Count && level < b.ThresholdDBM && delta <= -b.DeltaDB {
				missing++
			}
		}
		title := ""
		if len(s.Patterns) == 2 {
			title = []string{"Uplink ", "Downlink "}[side]
		}
		text := fmt.Sprintf("%sMuster %d", title, best+1)
		switch {
		case rises >= 3 && rises*4 >= width:
			text += fmt.Sprintf(", viele Pegel erhöht (%d/%d)", rises, width)
		case rises > 0:
			text += fmt.Sprintf(", punktuell erhöht (%d/%d)", rises, width)
		}
		switch missing {
		case 0:
			if rises == 0 {
				text += ", unauffällig"
			}
		case 1:
			text += ", ein starkes Signal fehlt"
		default:
			text += fmt.Sprintf(", %d starke Signale fehlen", missing)
		}
		parts = append(parts, text)
	}
	return "KI-Vergleich · " + strings.Join(parts, " · ") + "."
}
