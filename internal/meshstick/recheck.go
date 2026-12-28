// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package meshstick

import (
	"context"
	"errors"
	"slices"
)

// Bound the extra work even when the entire band is elevated.
const MaxRechecks = 3
const recheckRounds = 12

func ValidRechecks(indices []int, size int) bool {
	if len(indices) > MaxRechecks {
		return false
	}
	for pos, index := range indices {
		if index < 0 || index >= size || slices.Contains(indices[:pos], index) {
			return false
		}
	}
	return true
}

type peaks struct {
	highest, second float64
}

type recheckSweep struct {
	round int
	bins  map[int]peaks
}

// Interleave extra measurements with the full grid. Vary the offsets
// slightly so that periodic bursts are sampled at different phases.
func (s *recheckSweep) sample(ctx context.Context, r *radio, grid []int64, done int, focus func() []int) error {
	for s.round < recheckRounds {
		offset := (s.round+1)*4 - s.round%3
		if done*recheckRounds*4 < offset*len(grid) {
			break
		}
		s.round++
		indices := focus()
		if !ValidRechecks(indices, len(grid)) {
			return errors.New("Ungültige Frequenzauswahl für die TETRA-Nachmessung.")
		}
		for i := range s.bins {
			if !slices.Contains(indices, i) {
				delete(s.bins, i)
			}
		}
		for _, i := range indices {
			level, err := r.measure(ctx, grid[i])
			if err != nil {
				return err
			}
			if s.bins == nil {
				s.bins = make(map[int]peaks, MaxRechecks)
			}
			p, ok := s.bins[i]
			if !ok {
				p = peaks{-128, -128}
			}
			if level >= p.highest {
				p.second, p.highest = p.highest, level
			} else if level > p.second {
				p.second = level
			}
			s.bins[i] = p
		}
	}
	return nil
}

// A single extra spike cannot override a quiet regular reading. A new
// sweep always starts empty, including after USB failure or cancellation.
func (s *recheckSweep) merge(levels []float64) {
	for i, p := range s.bins {
		levels[i] = max(levels[i], p.second)
	}
}
