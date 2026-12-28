// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"feuerwache.local/monitor/internal/identity"
)

// Only the two known server units are eligible. Never derive a privileged
// destination from an arbitrary ExecStart or an operator-supplied path.
func updateServer(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("update-server", flag.ContinueOnError)
	f.SetOutput(out)
	ip := f.String("web-ip", "", "Optional zusätzliches HTTPS an der privaten IP der Zentrale")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || runtime.GOOS != "linux" || !isAdministrator() {
		return errors.New("Für den Linux-Systemdienst ./install.sh --update-server verwenden")
	}
	root, unit, err := serverUpdateTarget()
	if err != nil {
		return err
	}
	c, err := loadInstallation(root, "linux")
	if err != nil || c.Role != "server" {
		return errors.New("Serverinstallation unter /opt prüfen")
	}
	source, err := os.Executable()
	if err != nil {
		return err
	}
	waiting := waitingForRestart(unit)
	if err = stageServerUpdate(root, source, *ip, c, out); err != nil {
		return err
	}
	fmt.Fprintf(out, "Programm für %s ersetzt. Ein laufender Prozess verwendet bis zum nächsten Dienststart die bisherige Version.\n", unit)
	if !waiting && !waitingForRestart(unit) {
		fmt.Fprintf(out, "Dienststatus prüfen mit systemctl status %s --no-pager\n", unit)
		fmt.Fprintf(out, "Bei aktivem Dienst im Wartungsfenster übernehmen mit sudo systemctl restart %s\n", unit)
		return nil
	}
	fmt.Fprintln(out, "systemd versucht bereits, die Zentrale zu starten. Prüfe die lokale Webverwaltung …")
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.waitForLinuxServer(wait); err != nil {
		return fmt.Errorf("Webverwaltung noch nicht bereit. Protokoll prüfen mit sudo journalctl -u %s -b -n 40 --no-pager (%w)", unit, err)
	}
	fmt.Fprintln(out, "Lokale Webverwaltung antwortet und verlangt die Anmeldung.")
	return nil
}

func stageServerUpdate(root, source, requestedIP string, c installation, out io.Writer) error {
	private := filepath.Join(root, "private")
	current := filepath.Join(root, "monitor")
	ip, err := installedWebIP(private)
	if err != nil {
		return err
	}
	if requestedIP != "" && ip != "" && ip != requestedIP {
		return errors.New("Bereits konfigurierte LAN-Adresse vor dem Wechsel prüfen")
	}
	enable := ip == "" && requestedIP != ""
	if enable {
		ip = requestedIP
	}
	ingress, err := identity.Server(filepath.Join(private, "server"))
	if err != nil {
		return err
	}
	if clientAddress(c.Server, ingress) == "" {
		return errors.New("Client-Adresse und Serverzertifikat passen nicht zusammen")
	}
	addr, err := net.ResolveTCPAddr("tcp", c.Server)
	if err != nil || !addr.IP.IsGlobalUnicast() {
		return fmt.Errorf("Die Adresse %s muss auf die LAN-Adresse der Zentrale zeigen. DNS und /etc/hosts prüfen", c.Server)
	}
	var endpoint string
	if ip != "" {
		web, host, err := installedWebServer(ip, c.Server, c.Web, ingress)
		if err != nil {
			return err
		}
		endpoint = host
		if enable {
			probe, err := net.Listen("tcp", web.Addr)
			if err != nil {
				return fmt.Errorf("HTTPS-Adresse nicht verfügbar: %w", err)
			}
			probe.Close()
		}
	}
	backup, err := os.MkdirTemp(root, "backup-")
	if err != nil {
		return err
	}
	// An atomic rename in the same filesystem leaves an already running
	// service on its old inode and preserves the previous executable.
	next := filepath.Join(backup, "monitor.new")
	defer os.Remove(next)
	if err = copyBinary(source, next); err != nil {
		return err
	}
	if err = os.Chmod(next, 0755); err != nil {
		return err
	}
	if err = os.Link(current, filepath.Join(backup, "monitor")); err != nil {
		return err
	}
	fmt.Fprintln(out, "Sicherung der vorherigen Programmdatei ·", filepath.Join(backup, "monitor"))
	setting := filepath.Join(private, "web-ip.txt")
	if enable {
		tmp := filepath.Join(backup, "web-ip.tmp")
		defer os.Remove(tmp)
		if err = os.WriteFile(tmp, []byte(ip+"\n"), 0600); err != nil {
			return err
		}
		if err = matchConfigOwner(tmp, filepath.Join(root, "installation.json")); err != nil {
			return err
		}
		if err = os.Link(tmp, setting); err != nil {
			return err
		}
	}
	if err = os.Rename(next, current); err != nil {
		if enable {
			err = errors.Join(err, os.Remove(setting))
		}
		return err
	}
	if endpoint != "" {
		fmt.Fprintf(out, "HTTPS nach dem Dienststart · https://%s/\n", endpoint)
		fmt.Fprintln(out, "SHA-256 des Serverzertifikats ·", webFingerprint(ingress))
		fmt.Fprintln(out, "Fingerabdruck im Browser vor der Anmeldung vergleichen.")
	}
	return nil
}

func serverPaths(base, units string) (string, string, error) {
	var root, unit string
	for _, prefix := range []string{"arguswacht-server", "smart-psa-server"} {
		name := prefix + ".service"
		if !exists(filepath.Join(units, name)) {
			continue
		}
		if root != "" {
			return "", "", errors.New("Zwei Serverdienste vorhanden. Installationen manuell prüfen")
		}
		unit, root = name, filepath.Join(base, prefix)
	}
	if root == "" {
		return "", "", errors.New("Kein installierter Linux-Serverdienst gefunden")
	}
	actual := filepath.Join(units, unit)
	raw, err := os.ReadFile(actual)
	if err != nil || !strings.Contains("\n"+string(raw)+"\n", "\nExecStart=\""+filepath.Join(root, "monitor")+"\" start\n") {
		return "", "", errors.New("Abweichender Dienst oder Installationsordner. Manuell prüfen")
	}
	return root, unit, nil
}
