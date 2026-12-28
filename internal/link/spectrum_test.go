// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package link

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"feuerwache.local/monitor/internal/control"
	"feuerwache.local/monitor/internal/identity"
	"feuerwache.local/monitor/internal/policy"
	"feuerwache.local/monitor/internal/spectrum"
)

func openSpectrumTestServer(t *testing.T, cfg *control.Control) (*spectrum.Monitor, *httptest.Server, *tls.Config) {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	m, err := spectrum.Open(t.TempDir(), false, cfg.SpectrumTargets, log)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/{platform}/spectrum", SpectrumHandler(cfg, m))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/linux/spectrum", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("without verified TLS: HTTP %d", rec.Code)
	}
	s := httptest.NewUnstartedServer(mux)
	t.Cleanup(s.Close)
	s.Config.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelWarn)
	keys := filepath.Join(t.TempDir(), "keys")
	if err := identity.Provision(keys, s.Listener.Addr().(*net.TCPAddr).IP.String(), []string{"north"}); err != nil {
		t.Fatal(err)
	}
	server, err := identity.Server(filepath.Join(keys, "server"))
	if err != nil {
		t.Fatal(err)
	}
	s.TLS = identity.Dynamic(server, cfg.Certificates)
	s.StartTLS()
	issued, err := identity.Client(filepath.Join(keys, "clients", "north"))
	if err != nil {
		t.Fatal(err)
	}
	return m, s, issued
}

func TestSpectrumOverMutualTLS(t *testing.T) {
	cfg := registry(t, nil)
	m, s, issued := openSpectrumTestServer(t, cfg)
	client := func(platform string, certs ...tls.Certificate) *Client {
		t.Helper()
		c, err := NewClient(s.Listener.Addr().String(), platform, "native", &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: issued.RootCAs, Certificates: certs,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.http.CloseIdleConnections)
		return c
	}
	enroll := func(name, platform string) *Client {
		t.Helper()
		cert, err := identity.NewCollector(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.AcceptCollector(cfg.View().Revision, name, platform, nil, cert.Leaf.Raw); err != nil {
			t.Fatal(err)
		}
		setDisabled(t, cfg)
		return client(platform, cert)
	}
	north, south := enroll("north", "linux"), enroll("south", "windows")
	const port = "usb-1-2.4"
	// All locations have the same physical port path but distinct frequency grids.
	for i, node := range []string{"client:north", "client:south", spectrum.Central} {
		hz := int64(866_000_000 + i*1_000_000)
		b := spectrum.Band{Name: "Station", Node: node, Port: port, Profile: "eu868", Enabled: true,
			StartHz: hz, EndHz: hz, StepHz: 100000, Mode: "busy", ThresholdDBM: -80, DeltaDB: 10, WarnSeconds: 5, AlarmSeconds: 15}
		if _, err := m.Apply(spectrum.Edit{Revision: m.View().Revision, Action: "save", Band: b}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	report := spectrum.Report{Ports: []string{port}}
	plan := func(c *Client, r spectrum.Report, hz int64) spectrum.Plan {
		t.Helper()
		p, err := c.Spectrum(ctx, r)
		if err != nil || !p.Valid() {
			t.Fatalf("plan: %+v, %v", p, err)
		}
		if hz == 0 {
			if len(p.Jobs) != 0 {
				t.Fatalf("unexpected jobs: %+v", p.Jobs)
			}
		} else if len(p.Jobs) != 1 || p.Jobs[0].Port != port || p.Jobs[0].StartHz != hz || p.Jobs[0].EndHz != hz {
			t.Fatalf("expected only %d Hz on %s, got %+v", hz, port, p.Jobs)
		}
		return p
	}
	a, b := plan(north, report, 866000000), plan(south, report, 867000000)
	if a.Token == b.Token || a.Jobs[0].Key == b.Jobs[0].Key {
		t.Fatal("shared assignment or token")
	}
	reject := func(c *Client, platform, contentType, body string, status int) {
		t.Helper()
		resp, err := c.http.Post(s.URL+"/v1/"+platform+"/spectrum", contentType, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status || len(data) != 0 {
			t.Fatalf("expected empty HTTP %d, got %d %q (%v)", status, resp.StatusCode, data, err)
		}
	}
	const jsonType = "application/json"
	// This CA-issued north certificate passes TLS but differs from the paired leaf.
	reject(client("linux", issued.Certificates...), "linux", jsonType, "{}", http.StatusForbidden)
	reject(north, "windows", jsonType, "{}", http.StatusForbidden)
	if resp, err := client("linux").http.Post(s.URL+"/v1/linux/spectrum", jsonType, strings.NewReader("{}")); err == nil {
		resp.Body.Close()
		t.Fatalf("missing client certificate reached HTTP: %d", resp.StatusCode)
	}
	reject(north, "linux", "text/plain", "{}", http.StatusBadRequest)
	for _, invalid := range []string{
		"", "null", "{}{}", "{}" + strings.Repeat(" ", 192<<10),
		`{"host":"south"}`, `{"node":"central"}`, `{"ports":[],"ports":[]}`, `{"rechecks":[]}`,
		`{"ports":["usb-1-0"]}`, `{"ports":["usb-1-1","usb-1-1"]}`,
		`{"failed":true,"ports":["usb-1-1"]}`, `{"samples":[{"payload":"data"}]}`,
	} {
		reject(north, "linux", jsonType, invalid, http.StatusBadRequest)
	}
	sample := func(p spectrum.Plan, db float64) spectrum.Report {
		return spectrum.Report{Ports: report.Ports, Token: p.Token, Samples: []spectrum.Sample{
			{Key: p.Jobs[0].Key, Levels: []float64{db}, SweepMS: 123},
		}}
	}
	for _, invalid := range []spectrum.Report{sample(b, -75), sample(a, 1), sample(a, -128)} {
		if p, err := north.Spectrum(ctx, invalid); err == nil || len(p.Jobs) > 0 {
			t.Fatalf("accepted foreign token or invalid power: %+v", p)
		}
	}
	// A null power reading must not be decoded as 0 dBm.
	raw, err := json.Marshal(sample(a, -89))
	if err != nil {
		t.Fatal(err)
	}
	reject(north, "linux", jsonType, strings.Replace(string(raw), "[-89]", "[null]", 1), http.StatusBadRequest)
	// A foreign assignment key must never update the other receiver's band,
	// even when sent alongside a valid local sample with a fresh token.
	r := sample(a, -89)
	r.Samples = append(r.Samples, sample(b, -20).Samples...)
	next := plan(north, r, 866000000)
	if next.Token == a.Token || next.Jobs[0].Key != a.Jobs[0].Key {
		t.Fatal("expected a fresh token for the same assignment")
	}
	if _, err := north.Spectrum(ctx, r); err == nil {
		t.Fatal("replayed sample accepted")
	}
	v := m.View()
	if !slices.Equal(v.Bands[0].Levels, []float64{-89}) || v.Bands[0].SweepMS != 123 ||
		len(v.Bands[1].Levels) != 0 || len(v.Bands[2].Levels) != 0 {
		t.Fatalf("incorrect sample attribution: %+v", v.Bands)
	}
	b = plan(south, sample(b, -99), 867000000)
	if !slices.Equal(m.View().Bands[1].Levels, []float64{-99}) {
		t.Fatal("south failed to report after foreign sample")
	}
	// A failed sweep legitimately encodes the entire absent levels slice as null.
	failed := spectrum.Report{Ports: report.Ports, Token: b.Token,
		Samples: []spectrum.Sample{{Key: b.Jobs[0].Key, Failed: true}}}
	plan(south, failed, 867000000)
	if result := m.View().Bands[1]; len(result.Levels) != 0 || result.Reading.Status != "offline" {
		t.Fatal("failed sweep did not clear the reading")
	}
	setDisabled(t, cfg, "south")
	plan(south, report, 0)

	revokeDuringSpectrumUpload(t, cfg, north, s.URL+"/v1/linux/spectrum", sample(next, -55))
	if _, err := north.Spectrum(ctx, report); err == nil {
		t.Fatal("revoked client still has access")
	}
	replacement := enroll("north", "linux")
	plan(replacement, report, 0)
	if _, err := replacement.Spectrum(ctx, sample(next, -55)); err == nil {
		t.Fatal("replacement inherited previous token")
	}

	// A new certificate for an existing registration must also retire its
	// USB assignment, even if the host generation was left unchanged.
	cert, err := identity.NewCollector("south")
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.PairCollector(cfg.View().Revision, "south", cert.Leaf.Raw); err != nil {
		t.Fatal(err)
	}
	setDisabled(t, cfg)
	paired := client("windows", cert)
	plan(paired, report, 0)
	view := m.View()
	if view.Bands[1].Reading.Status != "disabled" {
		t.Fatal("re-paired host still has an active assignment")
	}
	if _, err := m.Apply(spectrum.Edit{Revision: view.Revision, Action: "reset", Band: view.Bands[1].Band}); err == nil {
		t.Fatal("reference reset rebound the port")
	}
	if _, err := m.Apply(spectrum.Edit{Revision: view.Revision, Action: "save", Band: view.Bands[1].Band}); err != nil {
		t.Fatal(err)
	}
	plan(paired, report, 867000000)
}

func TestSpectrumRecheckNegotiationOverMutualTLS(t *testing.T) {
	cfg := registry(t, policy.Hosts{"north": {Name: "north", Platform: "linux"}})
	m, s, issued := openSpectrumTestServer(t, cfg)
	c, err := NewClient(s.Listener.Addr().String(), "linux", "native", issued)
	if err != nil {
		t.Fatal(err)
	}
	defer c.http.CloseIdleConnections()
	band := spectrum.Band{Name: "Station", Node: "client:north", Port: "usb-1-2.4", Profile: "uplink", Enabled: true,
		StartHz: 380012500, EndHz: 380087500, StepHz: 25000, Mode: "busy", ThresholdDBM: -80, DeltaDB: 10, WarnSeconds: 5, AlarmSeconds: 15}
	if _, err := m.Apply(spectrum.Edit{Revision: m.View().Revision, Action: "save", Band: band}); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	report := spectrum.Report{Ports: []string{band.Port}}
	initial, err := c.Spectrum(ctx, report)
	if err != nil || len(initial.Jobs) != 1 || len(initial.Rechecks) != 0 {
		t.Fatalf("initial plan: %+v, %v", initial, err)
	}
	key := initial.Jobs[0].Key
	report.Token = initial.Token
	report.Samples = []spectrum.Sample{{Key: key, SweepMS: 123, Levels: []float64{-110, -65, -105, -112}}}
	check := func() {
		t.Helper()
		p, err := c.Spectrum(ctx, report)
		if err != nil || !slices.Equal(p.Jobs, initial.Jobs) || len(p.Rechecks) != 1 ||
			p.Rechecks[0].Key != key || !slices.Equal(p.Rechecks[0].Indices, []int{1}) {
			t.Fatalf("expected a recheck at index 1: %+v, %v", p, err)
		}
		if replay, err := c.Spectrum(ctx, report); err == nil || len(replay.Jobs)+len(replay.Rechecks) > 0 {
			t.Fatal("replayed report returned a measurement plan")
		}
		report.Token = p.Token
	}
	check()

	// Negotiate on each request, including those reusing the TLS connection.
	// The original receiver's strict decoder must still accept these plans.
	for _, values := range [][]string{nil, {"0"}, {"01"}, {"1, 1"}, {"1", "1"}, {"1", "0"}} {
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL+"/v1/linux/spectrum", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for _, v := range values {
			req.Header.Add("X-Spectrum-Recheck", v)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		var legacy struct {
			Token string         `json:"token"`
			Jobs  []spectrum.Job `json:"jobs"`
		}
		if err != nil || resp.StatusCode != http.StatusOK || policy.DecodeJSON(data, &legacy) != nil ||
			legacy.Token == "" || legacy.Token == report.Token || !slices.Equal(legacy.Jobs, initial.Jobs) {
			t.Fatalf("legacy response for headers %q: HTTP %d %s (%v)", values, resp.StatusCode, data, err)
		}
		if _, err := c.Spectrum(ctx, report); err == nil {
			t.Fatal("changing the capability header allowed replay")
		}
		report.Token = legacy.Token
	}
	check()
	report.Samples[0].Levels[1] = -110
	if p, err := c.Spectrum(ctx, report); err != nil || !slices.Equal(p.Jobs, initial.Jobs) || len(p.Rechecks) != 0 {
		t.Fatalf("unexpected plan after recovery: %+v, %v", p, err)
	}
}

// Wait for the handler's first body read, then revoke the authenticated
// collector before the request can supply its sample.
func revokeDuringSpectrumUpload(t *testing.T, cfg *control.Control, north *Client, endpoint string, sample spectrum.Report) {
	t.Helper()
	data, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	revoked := make(chan error, 1)
	trace := &httptrace.ClientTrace{Got100Continue: func() {
		_, err := cfg.Configure(control.ServerChange{Revision: cfg.View().Revision, Operation: "remove",
			Server: control.Registration{Host: policy.Host{Name: "north"}}}, nil)
		revoked <- err
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Expect", "100-continue")
	req.Header.Set("Content-Type", "application/json")
	transport := north.http.Transport.(*http.Transport).Clone()
	transport.ExpectContinueTimeout = 5 * time.Second
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: north.http.Timeout}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	select {
	case err := <-revoked:
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("request during revocation: HTTP %d, %v", resp.StatusCode, err)
		}
	default:
		t.Fatal("revocation did not run during upload")
	}
}

func TestSpectrumRejectsInvalidPlanResponses(t *testing.T) {
	c, err := NewClient("localhost:9443", "linux", "docker", &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	const token = `"token":"abcdefghijklmnopqrstuvwxyz"`
	const idle = `{` + token + `,"jobs":[]}`
	const key = `"key":"ABCDEFGHIJKLMNOPQRSTUVWXYZ"`
	const base = `{` + token + `,"jobs":[{` + key + `,"port":"usb-1-2","profile":"uplink","start_hz":380012500,"end_hz":380087500,"step_hz":25000}]`
	response := func(status int, body string) (spectrum.Plan, error) {
		t.Helper()
		c.http.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/v1/linux/spectrum" || r.URL.RawQuery != "" ||
				!slices.Equal(r.Header.Values("X-Spectrum-Recheck"), []string{"1"}) {
				t.Fatalf("wrong endpoint or capability %v %v", r.URL, r.Header)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		return c.Spectrum(t.Context(), spectrum.Report{})
	}
	if p, err := response(200, base+"}"); err != nil || len(p.Jobs) != 1 || len(p.Rechecks) != 0 {
		t.Fatalf("legacy server plan: %+v, %v", p, err)
	}
	const prefix = base + `,"rechecks":[{` + key + `,"indices":`
	const suffix = `}]}`
	if p, err := response(200, prefix+"[0,1,3]"+suffix); err != nil || len(p.Rechecks) != 1 ||
		!slices.Equal(p.Rechecks[0].Indices, []int{0, 1, 3}) {
		t.Fatalf("valid recheck plan: %+v, %v", p, err)
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{403, idle},
		{200, idle + strings.Repeat(" ", 16384)},
		{200, idle + "{}"},
		{200, `{` + token + `,"jobs":[],"jobs":[]}`},
		{200, `{` + token + `,"jobs":[],"host":"north"}`},
		{200, `{` + token + `,"jobs":[{}]}`},
		{200, `{` + token + `,"jobs":null}`},
		{200, prefix + "null" + suffix},
		{200, prefix + "[]" + suffix},
		{200, prefix + "[null]" + suffix},
		{200, prefix + "[1.5]" + suffix},
		{200, prefix + "[-1]" + suffix},
		{200, prefix + "[4]" + suffix},
		{200, prefix + "[1,1]" + suffix},
		{200, prefix + "[0,1,2,3]" + suffix},
		{200, prefix + `[0],"indices":[1]` + suffix},
		{200, prefix + `[0],"frequency_hz":380012500` + suffix},
		{200, prefix + `[0]},{` + key + `,"indices":[1]` + suffix},
		{200, base + `,"rechecks":[{"key":"abcdefghijklmnopqrstuvwxyz","indices":[0]` + suffix},
		{200, strings.Replace(prefix, "uplink", "custom", 1) + "[0]" + suffix},
	} {
		if got, err := response(tc.status, tc.body); err == nil || got.Token != "" || got.Jobs != nil || got.Rechecks != nil {
			t.Fatalf("accepted invalid HTTP %d plan %.300q", tc.status, tc.body)
		}
	}
}
