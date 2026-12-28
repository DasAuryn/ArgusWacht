// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

// Package spectrum monitors receive power, never radio payloads.
package spectrum

type Band struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Node         string  `json:"node"`
	Port         string  `json:"port"`
	Profile      string  `json:"profile"`
	Mode         string  `json:"mode"`
	Enabled      bool    `json:"enabled"`
	StartHz      int64   `json:"start_hz"`
	EndHz        int64   `json:"end_hz"`
	StepHz       int64   `json:"step_hz"`
	ThresholdDBM float64 `json:"threshold_dbm"`
	DeltaDB      float64 `json:"delta_db"`
	WarnSeconds  int     `json:"warn_seconds"`
	AlarmSeconds int     `json:"alarm_seconds"`
}

type Reading struct {
	Status      string  `json:"status"`
	Kind        string  `json:"kind"`
	Reason      string  `json:"reason"`
	PeakDBM     float64 `json:"peak_dbm"`
	Occupancy   float64 `json:"occupancy"`
	FrequencyHz int64   `json:"frequency_hz"`
	Learned     int     `json:"learned"`
	Seconds     int     `json:"seconds"`
}

func (b Band) Frequencies() []int64 {
	if b.StartHz < 150000000 || b.EndHz > 960000000 || b.EndHz < b.StartHz || b.StepHz < 25000 || b.StepHz > 500000 {
		return nil
	}
	if b.Profile == "tetra" {
		hz := make([]int64, 400)
		for i := range hz {
			hz[i] = 380012500 + int64(i)*25000 + int64(i/200)*5000000
		}
		return hz
	}
	n := (b.EndHz-b.StartHz)/b.StepHz + 1
	if n > 400 {
		return nil
	}
	hz := make([]int64, n)
	for i := range hz {
		hz[i] = b.StartHz + int64(i)*b.StepHz
	}
	return hz
}
