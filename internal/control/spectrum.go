// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package control

import (
	"feuerwache.local/monitor/internal/spectrum"
)

// Only local collectors have access to USB. SSH registrations have no
// authenticated channel for a measurement plan.
func (c *Control) SpectrumTargets() []spectrum.Target {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var targets []spectrum.Target
	for name, h := range c.hosts {
		s, managed := c.current.Servers[name]
		if managed && s.Method != "collector" {
			continue
		}
		label := name
		if s.DisplayName != "" {
			label = s.DisplayName + " (" + name + ")"
		}
		targets = append(targets, spectrum.Target{
			ID: "client:" + name, Instance: h.Instance, Name: label, Paused: !c.enabled(name, ""),
			Certificate: spectrum.Fingerprint(s.Certificate),
		})
	}
	return targets
}
