// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package console

import (
	"errors"
	"net/http"

	"feuerwache.local/monitor/internal/policy"
	"feuerwache.local/monitor/internal/spectrum"
)

func spectrumSettings(w http.ResponseWriter, r *http.Request, m *spectrum.Monitor, demo bool) {
	if !consoleRequest(r) {
		reject(w, 403, "Anfrage nicht zugelassen")
		return
	}
	if m == nil {
		reject(w, 503, "Funküberwachung nicht verfügbar. Einstellungen und Dateirechte prüfen.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		reply(w, 200, m.View())
	case http.MethodPost:
		if demo {
			reject(w, 403, "Die Beispieldaten sind schreibgeschützt.")
			return
		}
		raw, ok := jsonBody(w, r, 4096)
		if !ok {
			return
		}
		var edit spectrum.Edit
		if policy.DecodeJSON(raw, &edit) != nil || edit.Revision < 1 {
			reject(w, 400, "Ungültige Funkeinstellungen")
			return
		}
		v, err := m.Apply(edit)
		if errors.Is(err, spectrum.ErrConflict) {
			reject(w, 409, err.Error())
			return
		}
		if err != nil {
			reject(w, 422, err.Error())
			return
		}
		reply(w, 200, v)
	default:
		reject(w, 405, "Methode nicht erlaubt")
	}
}
