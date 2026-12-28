// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package spectrum

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"feuerwache.local/monitor/internal/meshstick"
	"feuerwache.local/monitor/internal/policy"
)

const (
	Central  = "central"
	maxBands = 64
	maxPorts = 16
)

var (
	ErrConflict = errors.New("Die Funküberwachung wurde zwischenzeitlich geändert. Bitte neu laden.")
	errStorage  = errors.New("Funkeinstellungen und Dateirechte von spectrum.json prüfen")
	validName   = regexp.MustCompile(`^[\pL0-9 ._()-]{1,48}$`)
	validID     = regexp.MustCompile(`^[A-Za-z0-9]{26}$`)
	validNode   = regexp.MustCompile(`^(central|client:[a-z0-9][a-z0-9-]{0,62})$`)
)

func (b Band) validateGrid() error {
	low, high := int64(150_000_000), int64(960_000_000)
	switch b.Profile {
	case "tetra":
		if b.StartHz != 380_012_500 || b.EndHz != 394_987_500 || b.StepHz != 25_000 {
			return errors.New("Für beide TETRA-Bänder das vorgegebene Raster verwenden")
		}
		return nil
	case "uplink":
		low, high = 380_012_500, 384_987_500
	case "downlink":
		low, high = 390_012_500, 394_987_500
	case "eu868":
		low, high = 863_000_000, 870_000_000
	case "custom":
	default:
		return errors.New("Unbekanntes Messprofil")
	}
	if b.StartHz < low || b.EndHz > high || len(b.Frequencies()) == 0 || (b.EndHz-b.StartHz)%b.StepHz != 0 {
		return errors.New("Messbereich und Schrittweite prüfen. Beide Grenzen müssen auf dem Raster liegen. Höchstens 400 Messpunkte sind möglich.")
	}
	if b.narrow() && (b.StepHz != 25_000 || (b.StartHz-low)%25_000 != 0) {
		return errors.New("Für TETRA gilt das feste 25-kHz-Raster")
	}
	return nil
}

func (b Band) narrow() bool {
	return b.Profile == "tetra" || b.Profile == "uplink" || b.Profile == "downlink"
}

func (b Band) validate() error {
	if !validID.MatchString(b.ID) || !validName.MatchString(b.Name) || b.Name != strings.TrimSpace(b.Name) || !validNode.MatchString(b.Node) {
		return errors.New("Messort und Bandname prüfen. Bis zu 48 Buchstaben, Ziffern, Leerzeichen und . - _ ( ) sind erlaubt.")
	}
	if (b.Enabled || b.Port != "") && !meshstick.ValidPort(b.Port) {
		return errors.New("USB-Anschluss auswählen oder Portkennung wie usb-1-2.4 eintragen")
	}
	if b.Mode != "busy" && b.Mode != "adaptive" {
		return errors.New("Auswertungsmodus prüfen")
	}
	if !(b.ThresholdDBM >= -125 && b.ThresholdDBM <= -10 && b.DeltaDB >= 3 && b.DeltaDB <= 40) {
		return errors.New("Schwelle von −125 bis −10 dBm und Abweichung von 3 bis 40 dB wählen")
	}
	if b.WarnSeconds < 5 || b.WarnSeconds > 86400 || b.AlarmSeconds <= b.WarnSeconds || b.AlarmSeconds > 604800 {
		return errors.New("Warnung nach 5 bis 86.400 Sekunden, Alarm danach und spätestens nach sieben Tagen wählen")
	}
	return b.validateGrid()
}

// Each registration is pinned to the current host generation. Reusing an
// alias on a replacement computer must never open the new computer's USB port.
type Target struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Instance    int    `json:"-"`
	Certificate string `json:"-"`
	Paused      bool   `json:"paused,omitempty"`
}

// Re-pairing an existing collector can change its certificate without
// changing the host generation. Bind USB access to both properties.
func Fingerprint(der []byte) string {
	if len(der) == 0 {
		return ""
	}
	digest := sha256.Sum256(der)
	return hex.EncodeToString(digest[:])
}

type settings struct {
	Revision int        `json:"revision"`
	Bands    []*station `json:"bands"`
}
type station struct {
	Band          Band      `json:"band"`
	Instance      int       `json:"instance"`
	Certificate   string    `json:"certificate_sha256,omitempty"`
	Model         *Detector `json:"model"`
	Missing       bool      `json:"missing,omitempty"`
	key           string
	started, last time.Time
	reading       Reading
	levels        []float64
	sweepMS       int
	paused        bool
}

func (s *station) matches(t Target) bool {
	return s.Instance == t.Instance && s.Certificate == t.Certificate
}

func (s *station) restart() {
	s.key = rand.Text()
	s.started = time.Now()
	s.last, s.levels, s.sweepMS = time.Time{}, nil, 0
	s.Model.Interrupt()
	s.reading = Reading{Status: "waiting", Reason: "Noch kein vollständiger Durchlauf.", Learned: s.Model.state.Learned}
	if !s.Band.Enabled {
		s.reading = Reading{Status: "disabled", Reason: "Messung ausgeschaltet."}
	}
}

func (s *station) pause(now time.Time) {
	if !s.paused {
		s.restart()
		s.paused = true
	}
	s.started = now
}

func (c settings) validate() error {
	if c.Revision < 1 || c.Revision >= math.MaxInt || c.Bands == nil || len(c.Bands) > maxBands {
		return errors.New("Es können höchstens 64 Bänder eingerichtet werden")
	}
	ids := map[string]bool{}
	ports := map[string]bool{}
	counts := map[string]int{}
	for _, s := range c.Bands {
		if s == nil || s.Model == nil || s.Instance < 0 || ids[s.Band.ID] {
			return errStorage
		}
		b := s.Band
		ids[b.ID] = true
		if err := b.validate(); err != nil {
			return err
		}
		if b.Enabled {
			key := b.Node + "/" + b.Port
			if ports[key] {
				return errors.New("Dieser Anschluss misst bereits ein anderes Band. Das andere Band zuerst ausschalten.")
			}
			ports[key] = true
			counts[b.Node]++
			if counts[b.Node] > maxPorts {
				return errors.New("Pro Messort sind maximal 16 aktive Sticks möglich")
			}
		}
	}
	return nil
}

type Monitor struct {
	mu      sync.Mutex
	cfg     settings
	demo    bool
	path    string
	targets func() []Target
	log     *slog.Logger
	nodes   map[string]contact
	notices chan Change
	dirty   bool
}

func Open(dir string, demo bool, targets func() []Target, log *slog.Logger) (*Monitor, error) {
	if log == nil {
		log = slog.Default()
	}
	m := &Monitor{cfg: settings{Revision: 1, Bands: []*station{}}, demo: demo, path: filepath.Join(dir, "spectrum.json"), targets: targets, log: log, nodes: map[string]contact{}, notices: make(chan Change, 256)}
	if demo {
		return m, nil
	}
	info, err := os.Lstat(m.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errStorage
	}
	raw, err := os.ReadFile(m.path)
	var c settings
	if err != nil || policy.DecodeJSON(raw, &c) != nil {
		return nil, errStorage
	}
	// Ignore retired plans on load without turning them into active custom scans.
	c.Bands = slices.DeleteFunc(c.Bands, func(s *station) bool {
		return s != nil && s.Band.Profile == "msa"
	})
	if c.validate() != nil {
		return nil, errStorage
	}
	m.cfg = c
	for _, s := range m.cfg.Bands {
		s.restart()
	}
	return m, nil
}

func (m *Monitor) save(c settings) error {
	dir := filepath.Dir(m.path)
	if m.demo || os.MkdirAll(dir, 0700) != nil {
		return errStorage
	}
	f, err := os.CreateTemp(dir, ".spectrum-*")
	if err != nil {
		return errStorage
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(c); err == nil {
		err = f.Sync()
	}
	if errors.Join(err, f.Close()) != nil || os.Rename(f.Name(), m.path) != nil {
		return errStorage
	}
	m.dirty = false
	return nil
}

func (m *Monitor) locations() map[string]Target {
	out := map[string]Target{Central: {ID: Central, Name: "Zentrale"}}
	if m.targets != nil {
		for _, t := range m.targets() {
			out[t.ID] = t
		}
	}
	return out
}

type Edit struct {
	Revision int    `json:"revision"`
	Action   string `json:"action"`
	Band     Band   `json:"band"`
}

func (m *Monitor) Apply(edit Edit) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.demo {
		return View{}, errors.New("Demo ist schreibgeschützt")
	}
	if edit.Revision != m.cfg.Revision {
		return View{}, ErrConflict
	}
	next := settings{m.cfg.Revision + 1, slices.Clone(m.cfg.Bands)}
	b := edit.Band
	idx := slices.IndexFunc(next.Bands, func(s *station) bool { return s.Band.ID == b.ID })
	if b.ID != "" && idx < 0 {
		return View{}, ErrConflict
	}
	switch edit.Action {
	case "delete":
		if idx < 0 {
			return View{}, ErrConflict
		}
		next.Bands = slices.Delete(next.Bands, idx, idx+1)
	case "save", "reset":
		if edit.Action == "reset" {
			if idx < 0 {
				return View{}, ErrConflict
			}
			b = next.Bands[idx].Band
		}
		if idx < 0 {
			b.ID = rand.Text()
		}
		b.Name = strings.TrimSpace(b.Name)
		t, ok := m.locations()[b.Node]
		if edit.Action == "reset" && (!ok || !next.Bands[idx].matches(t)) {
			return View{}, errors.New("Registrierung geändert. Messort und Anschluss prüfen und das Band erneut speichern.")
		}
		if !ok && (idx < 0 || b.Enabled || next.Bands[idx].Band.Node != b.Node) {
			return View{}, errors.New("Messort fehlt oder ist kein registrierter Client")
		}
		if b.Enabled && t.Paused {
			return View{}, errors.New("Überwachung für diesen Client zuerst unter Server einschalten")
		}
		s := &station{Band: b, Instance: t.Instance, Certificate: t.Certificate, Model: new(Detector)}
		if idx >= 0 && edit.Action == "save" {
			old := next.Bands[idx]
			if old.matches(t) && old.Band == b {
				return m.view(time.Now()), nil
			}
			compare := old.Band
			compare.Name, compare.Enabled, compare.WarnSeconds, compare.AlarmSeconds = b.Name, b.Enabled, b.WarnSeconds, b.AlarmSeconds
			if old.matches(t) && compare == b {
				// Preserve the learned signal levels through a deliberate pause.
				data, err := json.Marshal(old.Model)
				if err != nil || json.Unmarshal(data, s.Model) != nil {
					return View{}, errStorage
				}
			}
		}
		s.restart()
		if idx < 0 {
			next.Bands = append(next.Bands, s)
		} else {
			next.Bands[idx] = s
		}
	default:
		return View{}, errors.New("Unbekannte Aktion für die Funküberwachung")
	}
	if err := next.validate(); err != nil {
		return View{}, err
	}
	if err := m.save(next); err != nil {
		return View{}, err
	}
	m.cfg = next
	return m.view(time.Now()), nil
}
