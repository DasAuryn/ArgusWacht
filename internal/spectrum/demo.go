// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import "time"

// The read-only demo runs the real detector on synthetic signal strengths.
// It never loads USB drivers, archives events or dispatches notifications.
func demoView(now time.Time) View {
	v := View{Demo: true, Revision: 1, Nodes: []Node{
		{Target: Target{ID: Central, Name: "Zentrale (Demo)"}, Ports: []string{"usb-1-2"}, Online: true},
		{Target: Target{ID: "client:wache-demo", Name: "Wache (Demo)"}, Ports: []string{"usb-2-1"}, Online: true},
	}}
	bands := []Band{
		{ID: "demo-tetra", Name: "TETRA · Referenzsignal", Node: Central, Port: "usb-1-2", Profile: "tetra", StartHz: 380012500, EndHz: 394987500, StepHz: 25000, Mode: "adaptive", Enabled: true, ThresholdDBM: -85, DeltaDB: 12, WarnSeconds: 10, AlarmSeconds: 30},
		{ID: "demo-868", Name: "EU 868 · Dauerbelegung", Node: "client:wache-demo", Port: "usb-2-1", Profile: "eu868", StartHz: 863000000, EndHz: 870000000, StepHz: 50000, Mode: "busy", Enabled: true, ThresholdDBM: -85, DeltaDB: 12, WarnSeconds: 10, AlarmSeconds: 30},
	}
	now = now.UTC().Truncate(2 * time.Second)
	for index, b := range bands {
		var d Detector
		row := Result{Band: b, At: now.Format(time.RFC3339), SweepMS: 1400 - index*800, Levels: make([]float64, len(b.Frequencies()))}
		// Each cycle starts with thirty typical sweeps. Both examples include
		// a recovery so the change back to normal can be observed in the UI.
		phase := (int(now.Unix()/2)%36 + index*18) % 36
		for i := -referenceScans; i <= phase; i++ {
			for j := range row.Levels {
				row.Levels[j] = -115 + float64(((j*37+i*i+3*i*j)%11+11)%11)
			}
			if index == 0 {
				row.Levels[245], row.Levels[335] = -58, -67
				if i >= 0 && i < 27 {
					row.Levels[245] = -113
				}
			} else if i >= 0 && i < 27 {
				row.Levels[82] = -58
			}
			row.Reading, _ = d.Observe(b, now.Add(time.Duration(i-phase)*2*time.Second), row.Levels)
		}
		v.Bands = append(v.Bands, row)
	}
	return v
}
