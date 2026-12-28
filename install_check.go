// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Check both service names before creating files or requesting client pairing.
// The registration script checks again when publishing the unit.
func (c installation) checkLinuxInstall(unitDir, webIP string) error {
	for _, prefix := range []string{"arguswacht-", "smart-psa-"} {
		unit := filepath.Join(unitDir, prefix+c.Role+".service")
		if exists(unit) {
			return fmt.Errorf("Dienstdatei %s bereits vorhanden oder nicht zugänglich. Bestehende Installation vor einer Neuinstallation prüfen", unit)
		}
	}
	if c.Role == "server" {
		if webIP != "" {
			if err := validateWebIP(webIP, c.Server); err != nil {
				return err
			}
			address := net.JoinHostPort(webIP, strconv.Itoa(c.Web))
			lan, err := net.Listen("tcp", address)
			if err != nil {
				return fmt.Errorf("HTTPS-Verwaltung auf %s nicht verfügbar. LAN-IP und freien Webport prüfen (%w)", address, err)
			}
			defer lan.Close()
		}
		return c.checkServerPorts(0)
	}
	return nil
}

// The native setup wizard already owns its web port. Match the address
// selection and LAN requirement of runCommand before issuing certificates.
func (c installation) checkServerPorts(wizardPort int) error {
	if c.Web != wizardPort {
		web, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(c.Web))
		if err != nil {
			return fmt.Errorf("Verwaltungsport %d auf 127.0.0.1 nicht verfügbar. Freien Webport wählen", c.Web)
		}
		defer web.Close()
	}
	client, err := net.Listen("tcp", c.Server)
	if err != nil {
		return fmt.Errorf("Client-Adresse %s nicht verfügbar. DNS, eigene LAN-IP und freien Client-Port prüfen (%w)", c.Server, err)
	}
	defer client.Close()
	if ip := client.Addr().(*net.TCPAddr).IP; !ip.IsGlobalUnicast() {
		return fmt.Errorf("Die Client-Adresse %s zeigt auf %s. DNS oder /etc/hosts prüfen oder die feste LAN-IP der Zentrale angeben", c.Server, ip)
	}
	return nil
}

// A successful systemd activation only indicates that the process started.
// Probe the local API directly without credentials, redirects or proxies.
func (c installation) waitForLinuxServer(ctx context.Context) error {
	probe := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(c.Web)+"/api/state", nil)
	if err != nil {
		return err
	}
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	for {
		resp, err := probe.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusUnauthorized && strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic ") {
				return nil
			}
			return fmt.Errorf("unerwartete Antwort mit HTTP %d", resp.StatusCode)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-retry.C:
		}
	}
}
