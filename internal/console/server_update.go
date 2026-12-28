// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package console

import (
	"log/slog"
	"net/http"

	"feuerwache.local/monitor/internal/policy"
	"feuerwache.local/monitor/internal/serverupdate"
	"feuerwache.local/monitor/internal/updates"
)

type ServerUpdater interface {
	View() serverupdate.Status
	Check() error
	Approve(version string) error
}

func serverUpdates(w http.ResponseWriter, r *http.Request, updater ServerUpdater, log *slog.Logger) {
	if !consoleRequest(r) || r.URL.RawQuery != "" {
		reject(w, 403, "Anfrage nicht zugelassen")
		return
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		raw, ok := jsonBody(w, r, 1024)
		if !ok {
			return
		}
		var change map[string]string
		if policy.DecodeJSON(raw, &change) != nil {
			reject(w, 400, "Ungültige Updateaktion")
			return
		}
		operation, version := change["operation"], change["version"]
		var err error
		switch {
		case operation == "check" && len(change) == 1:
			err = updater.Check()
		case operation == "approve" && len(change) == 2 && updates.ValidVersion(version):
			err = updater.Approve(version)
		default:
			reject(w, 400, "Ungültige Updateaktion")
			return
		}
		if err != nil {
			reject(w, 409, err.Error())
			return
		}
		log.Info("Server-Update", "operation", operation, "version", version)
	default:
		reject(w, 405, "GET oder POST erforderlich")
		return
	}
	reply(w, 200, updater.View())
}
