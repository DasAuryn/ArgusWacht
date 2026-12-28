// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func installedWebIP(private string) (string, error) {
	raw, err := privateFile(filepath.Join(private, "web-ip.txt"), 128)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	ip := strings.TrimSpace(string(raw))
	if err != nil || ip == "" {
		return "", errors.New("Private LAN-Adresse und Rechte von private/web-ip.txt prüfen")
	}
	return ip, nil
}

func validateWebIP(webIP, server string) error {
	if webIP == "" {
		return nil
	}
	ip, err := netip.ParseAddr(webIP)
	if err != nil || !ip.IsPrivate() || ip.Zone() != "" || ip.Is4In6() || webIP != ip.String() {
		return errors.New("Für -web-ip eine private, lokale LAN-Adresse angeben")
	}
	bind, err := net.ResolveTCPAddr("tcp", server)
	if err != nil || !bind.IP.Equal(net.IP(ip.AsSlice())) {
		return errors.New("Die Serveradresse muss auf die gewählte private LAN-Adresse zeigen. DNS und /etc/hosts prüfen")
	}
	return nil
}

// An installed server can use a DNS certificate. Bind the exact private IP
// selected by the operator and accept only the certified host over HTTPS.
func installedWebServer(ip, server string, port int, ingress *tls.Config) (*http.Server, string, error) {
	if ip == "" || ingress == nil || clientAddress(server, ingress) == "" {
		return nil, "", errors.New("LAN-Adresse und Serverzertifikat prüfen")
	}
	if err := validateWebIP(ip, server); err != nil {
		return nil, "", err
	}
	host, _, _ := net.SplitHostPort(server)
	portText := strconv.Itoa(port)
	web := newServer(net.JoinHostPort(ip, portText), nil)
	web.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: ingress.Certificates}
	return web, installedWebHost(host, port), nil
}

func installedWebHost(host string, port int) string {
	addr := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
	if port == 443 {
		return strings.TrimSuffix(addr, ":443")
	}
	return addr
}

func webFingerprint(cfg *tls.Config) string {
	return fmt.Sprintf("% X", sha256.Sum256(cfg.Certificates[0].Certificate[0]))
}
