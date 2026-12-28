<!-- Copyright (c) 2026 Smart PSA GmbH -->
<!-- SPDX-License-Identifier: MIT -->

# ArgusWacht mit Docker Compose

Für einen Pilotbetrieb auf Linux mit Docker Compose das Compose-ZIP und das zum Host passende Docker-TAR derselben Version verwenden. AMD64 gilt für x86-64, ARM64 etwa für einen Raspberry Pi mit 64-Bit-Linux. Vorher Herkunft und Prüfsummen beider Dateien anhand einer vertrauenswürdigen Kopie der `SHA256SUMS` prüfen. Das ZIP entpacken. Das TAR neben dem entpackten Ordner ablegen.

## Erster Start

Im entpackten Ordner die eigene feste private IPv4-Adresse des Docker-Hosts und die passende Architektur einsetzen. Auf einem neuen Testhost beginnen. Compose verwendet ein dauerhaftes Volume im Projekt `arguswacht`. Eine bestehende Installation im selben Projekt vorher sichern.

```sh
export ARGUSWACHT_LAN_IP=192.168.10.20
arch=arm64
docker image load -i "../arguswacht-$(cat VERSION)-docker-${arch}.tar"
docker compose config --quiet
docker compose up -d --no-build --pull never
docker compose ps
```

Für **Client-Betrieb** mit vorbereiteten Exportdateien den Befehl `docker compose up` im Beispiel durch die folgende Variante ersetzen. Der Exportordner muss bereits existieren und die Dateien für UID 10001 lesbar sein. Weitere Quellen stehen in `compose.client.yaml`. Keinen Docker-Socket einbinden.

```sh
export ARGUSWACHT_EXPORT_DIR=/var/log/arguswacht
docker compose -f compose.yaml -f compose.client.yaml up -d --no-build --pull never
```

## Verwalten und prüfen

Die Weboberfläche im Beispiel unter `https://192.168.10.20:8788/` öffnen. Den SHA-256-Fingerabdruck im Browser mit dem am Docker-Host ermittelten Wert vergleichen. Die Befehle in einem geschützten Terminal ausführen. Erst nach erfolgreichem Vergleich im Anmeldedialog des Browsers (HTTP Basic) vor der Rollenwahl `admin` und den angezeigten Einrichtungscode eingeben.

```sh
docker compose exec -T server cat private/server/cert.pem | openssl x509 -noout -fingerprint -sha256
docker compose exec -T server cat private/admin-password.txt
```

Für die **Zentrale** den Namen des Inhabers (Owner) wählen. Ab `v0.1.0-rc.5` im Assistenten zweimal ein eigenes Passwort eintragen. Es muss sich vom Code unterscheiden, mindestens 16 Zeichen lang sein und darf höchstens 1024 Byte umfassen. Nach Abschluss mit dem gewählten Namen und dem eigenen Passwort anmelden. Der Code allein gewährt keinen Zugriff auf die Webverwaltung. Unter **Benutzer** persönliche Konten anlegen.

**Docker ohne Rollenwahl.** Bei einem leeren Volume mit `ARGUSWACHT_ROLE=server` öffnet sich direkt **Owner-Passwort festlegen** für `admin`. Den Einrichtungscode einmal und das eigene Passwort zweimal eingeben. Mit **Passwort speichern und anmelden** öffnet sich die Webverwaltung.

Für einen **Client** werden die Adresse der Zentrale und das individuelle Zertifikat-ZIP benötigt. Kontakt und Protokollzugriff in der Zentrale kontrollieren. Für externe Benachrichtigungen getrennte Testempfänger verwenden. Die Freigaben auf die vorgesehenen Verwaltungsgeräte, Clients und Mobilgeräte begrenzen.

Bei Updates bleiben selbst gewählte Passwörter erhalten. Gibt es nur das Inhaberkonto mit dem unveränderten automatisch erzeugten Erstpasswort, dient dieses als einmaliger Einrichtungscode. Unter **Owner-Passwort festlegen** den Code und zweimal das eigene Passwort eingeben. Danach seid ihr direkt angemeldet.

Die Konten liegen im Volume unter `state/users/`. Bei verlorenem Zugang das Passwort des Inhabers im interaktiven Terminal zurücksetzen und das neue Passwort zweimal verdeckt eingeben. Nach der Rollenwahl und dem ersten Start der Zentrale lässt sich damit auch die erste Passwortvergabe abschließen.

```sh
docker compose exec server arguswacht reset-password -dir /var/lib/arguswacht
```

Vor einem Wechsel den Dienst geplant stoppen und das **gesamte Volume** geschützt sichern. Zur Rückkehr das vorherige Image, die passende Compose-Datei und die dazugehörige Sicherung verwenden. `docker compose down -v` löscht das Volume.

[Handbuch](https://github.com/Smart-PSA-GmbH/ArgusWacht/wiki) · [Datenschutz](https://github.com/Smart-PSA-GmbH/ArgusWacht/wiki/Datenschutz)
