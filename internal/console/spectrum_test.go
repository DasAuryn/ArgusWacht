// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package console

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"feuerwache.local/monitor/internal/control"
	"feuerwache.local/monitor/internal/spectrum"
)

func TestSpectrumConfiguration(t *testing.T) {
	dir := t.TempDir()
	open := func(demo bool) http.Handler {
		cfg, err := control.Open("", nil, "", demo)
		if err != nil {
			t.Fatal(err)
		}
		radio, err := spectrum.Open(dir, demo, cfg.SpectrumTargets, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		return HandlerWithLearning(nil, cfg, new(Logs), "", adminPassword, slog.Default(), Learning{Spectrum: radio}, "")
	}
	h := open(false)
	req := func(data string) *http.Request {
		r := serverPost(data)
		if data == "" {
			r.Method = http.MethodGet
		}
		r.URL.Path = "/api/spectrum"
		return r
	}
	const save = `{"action":"save","revision":1,"band":{"id":"","name":"TETRA Nord","enabled":false,"node":"central","port":"","profile":"tetra","mode":"adaptive","threshold_dbm":-85,"delta_db":12,"warn_seconds":60,"alarm_seconds":300,"start_hz":380012500,"end_hz":394987500,"step_hz":25000}}`
	for _, tc := range []struct {
		body   string
		modify func(*http.Request)
		status int
	}{
		{"", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"", func(r *http.Request) { r.Header.Del("X-Monitor") }, 403},
		{save, func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") }, 403},
		{save, func(r *http.Request) { r.Header.Del("Content-Type") }, 415},
		{strings.Replace(save, `"id":""`, `"id":"","id":""`, 1), nil, 400},
		{strings.Replace(save, `"id":""`, `"id":"","reading":{}`, 1), nil, 400},
		{strings.Replace(save, `"enabled":false`, `"enabled":true`, 1), nil, 422},
		{save, nil, 200}, {save, nil, 409},
	} {
		r := req(tc.body)
		if tc.modify != nil {
			tc.modify(r)
		}
		if rec := request(h, r); rec.Code != tc.status {
			t.Errorf("%d instead of %d: %s", rec.Code, tc.status, rec.Body.String())
		}
	}
	rec := request(open(false), req(""))
	var v spectrum.View
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &v) != nil || v.Revision != 2 || len(v.Bands) != 1 || v.Bands[0].Reading.Status != "disabled" || len(v.Nodes) != 1 || v.Nodes[0].ID != "central" || strings.Contains(rec.Body.String(), "model") {
		t.Fatal(rec.Body.String())
	}
	if request(open(true), req(save)).Code != 403 {
		t.Fatal("writable demo")
	}
}
