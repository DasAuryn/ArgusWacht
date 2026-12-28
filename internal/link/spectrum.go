// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package link

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"feuerwache.local/monitor/internal/policy"
	"feuerwache.local/monitor/internal/spectrum"
)

const recheckHeader = "X-Spectrum-Recheck"

// SpectrumHandler is attached only to the client-certificate listener.
// There is deliberately no field for the sender's host name in a report.
func SpectrumHandler(reg Registry, m *spectrum.Monitor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		host, ok := reg.Collector(cert.Subject.CommonName, cert.Raw)
		if !ok || host.Platform != r.PathValue("platform") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 192<<10))
		var report spectrum.Report
		if err != nil || len(raw) == 0 || raw[0] != '{' || policy.DecodeJSON(raw, &report) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		current, ok := reg.Collector(host.Name, cert.Raw)
		if !ok || current.Instance != host.Instance || current.Platform != host.Platform {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		report.Certificate = spectrum.Fingerprint(cert.Raw)
		plan, err := m.Exchange("client:"+host.Name, host.Instance, report)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Older receivers reject unknown JSON fields, even on a valid plan.
		if values := r.Header.Values(recheckHeader); len(values) != 1 || values[0] != "1" {
			plan.Rechecks = nil
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(plan)
	}
}

func (c *Client) Spectrum(ctx context.Context, r spectrum.Report) (spectrum.Plan, error) {
	endpoint, err := url.JoinPath(c.base, "..", "spectrum")
	if err != nil {
		return spectrum.Plan{}, err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return spectrum.Plan{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return spectrum.Plan{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(recheckHeader, "1")
	resp, err := c.http.Do(req)
	if err != nil {
		return spectrum.Plan{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
	var plan spectrum.Plan
	if err != nil || resp.StatusCode != http.StatusOK || len(data) > 16384 || policy.DecodeJSON(data, &plan) != nil || !plan.Valid() {
		return spectrum.Plan{}, errors.New("Messplan der Zentrale ist nicht verfügbar")
	}
	return plan, nil
}
