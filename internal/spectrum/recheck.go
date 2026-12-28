// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"

	"feuerwache.local/monitor/internal/meshstick"
)

type Recheck struct {
	Key     string  `json:"key"`
	Indices Indices `json:"indices"`
}

type Indices []int

func (indices *Indices) UnmarshalJSON(raw []byte) error {
	// A JSON null in an integer slice would silently select the first bin.
	if bytes.Contains(raw, []byte("null")) {
		return ErrReport
	}
	return json.Unmarshal(raw, (*[]int)(indices))
}

// Only an actual rise or occupancy can request more samples. Missing
// carriers and normal bins keep their regular sampling and loss detection.
func (d *Detector) recheckIndices(levels []float64) Indices {
	if len(levels) != len(d.runs) {
		return nil
	}
	var bins Indices
	for i, run := range d.runs {
		if run.kind == "rise" || run.kind == "busy" {
			bins = append(bins, i)
		}
	}
	// Keep following the oldest continuous elevations first. Prefer the
	// stronger signal when several appeared in the same sweep.
	slices.SortStableFunc(bins, func(i, j int) int {
		if c := d.runs[i].start.Compare(d.runs[j].start); c != 0 {
			return c
		}
		return cmp.Compare(levels[j], levels[i])
	})
	return bins[:min(len(bins), meshstick.MaxRechecks)]
}
