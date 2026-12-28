<!-- Copyright (c) 2026 Smart PSA GmbH -->
<!-- SPDX-License-Identifier: MIT -->

# Linux-Dienste auf ArgusWacht umstellen

Ein normales [Update](Updates.md) behält Dienstnamen, Konten und Installationsordner bei. **Die Umstellung ist freiwillig und erfolgt auf jedem Rechner einzeln.** Für eine Neuinstallation oder einen bereits umgestellten Dienst entfällt sie.

## Bisherige Namen

Bei einer Standardinstallation tragen das lokale Dienstkonto und seine Gruppe den Namen des Dienstes ohne `.service`. Bis zur Umstellung gelten in den Anleitungen jeweils der bisherige Name und Ordner.

| Rolle | Bisheriger Dienst und Ordner | Nach der Umstellung |
| --- | --- | --- |
| Zentrale | `smart-psa-server.service` · `/opt/smart-psa-server` | `arguswacht-server.service` · `/opt/arguswacht-server` |
| Client | `smart-psa-client.service` · `/opt/smart-psa-client` | `arguswacht-client.service` · `/opt/arguswacht-client` |

Der Befehl unterstützt die bisherigen Linux-Standardinstallationen mit systemd. Das lokale Dienstkonto muss eine eigene, gleichnamige Gruppe haben, die kein anderes Konto nutzt. Als Homeverzeichnis muss `/nonexistent` eingetragen sein, als Shell `nologin`. Bei eigenen Dienstdateien, systemd-Erweiterungen, abweichenden Konten oder Pfaden die Installation unter den bisherigen Namen weiterbetreiben.

## Wartung vorbereiten

1. Zuerst die [Zentrale aktualisieren](Updates.md#zentrale-über-die-weboberfläche-aktualisieren). Fehlt **Server → Server-Updates**, die [Linux-Zentrale einmalig im Terminal aktualisieren](Updates.md#linux-zentrale-aktualisieren). Danach unter **Server → Client-Updates** das [Update für jeden betroffenen Client freigeben](Updates.md#client-aktualisieren). Prüft in der Webverwaltung, dass Zentrale und Client mindestens `v0.1.0-rc.7` melden.
2. Ein Wartungsfenster vereinbaren. Vor der Umstellung eines Clients die Überwachung dieses Rechners in der Zentrale pausieren, damit die Wartung keinen Ausfallalarm auslöst. **Während der Umstellung der Zentrale sind Überwachung und Alarmversand für alle Rechner unterbrochen.**
3. Eine [vollständige Sicherung](Betrieb.md#konfiguration-und-sicherungen) anlegen. Den bisherigen Dienst, das Konto und den Ordner anhand der Tabelle prüfen. Für die zusätzliche Kopie der Installation ausreichend freien Platz unter `/opt` einplanen. Die Migration führt keine Installationen oder Protokolldateien zusammen und überschreibt keine vorhandenen Ziele.
4. Bei einem Client mit Docker den Export prüfen. Das Skript übernimmt nur den Standardexport einschließlich Logrotation und einer gegebenenfalls eingerichteten systemd-Pfadüberwachung. Im bisherigen Exportordner dürfen ausschließlich `docker.jsonl` und die zugehörigen Rotationen liegen. Bei eigenen Protokollen, einer unvollständigen Einrichtung oder zwei vorhandenen Exportordnern bricht die Prüfung ab.

## Befehl auf dem jeweiligen Rechner ausführen

Öffnet auf dem betroffenen Rechner ein Terminal im **Quellverzeichnis** und aktualisiert das Installationsskript. Das Beispiel setzt eine Projektkopie unter `~/ArgusWacht` auf dem Branch `main` voraus.

```sh
cd ~/ArgusWacht
git pull --ff-only
```

Wählt nur den Befehl für die vor Ort installierte Rolle. Das Skript fordert bei Bedarf Administratorrechte an.

**Auf der Zentrale**

```sh
./install.sh --migrate-arguswacht server
```

**Auf dem Client**

```sh
./install.sh --migrate-arguswacht client
```

Das Skript legt unter `/opt/arguswacht-migration-<Rolle>.<Zufall>` eine nur für root zugängliche Sicherung an und stoppt die betroffenen Dienste für die Umstellung. Bewahrt den ausgegebenen Pfad auf. Die numerischen Benutzer- und Gruppenkennungen (UID und GID) ändern sich nicht. Einstellungen, Konten der Webverwaltung, Schlüssel, Zertifikate und Lesepositionen bleiben erhalten. Eine erneute Kopplung entfällt.

## Betrieb prüfen

Bei fehlgeschlagenen Diensten oder laufenden Startversuchen bricht die Vorprüfung ab. Das Skript übernimmt die bisherige Autostart-Einstellung und startet die zuvor laufenden Dienste wieder. Ein zuvor gestoppter Dienst bleibt gestoppt.

| Rechner | Prüfung nach erfolgreicher Umstellung |
| --- | --- |
| Zentrale | `systemctl status arguswacht-server.service --no-pager` ausführen. [Webverwaltung öffnen](Installation.md#linux-zentrale-öffnen), anmelden und Client-Kontakte sowie Versandwege kontrollieren. |
| Client | `systemctl status arguswacht-client.service --no-pager` ausführen. Überwachung wieder einschalten. Unter **Server → Einrichten** den letzten Kontakt und die gewählten Quellen kontrollieren. |

Wer Docker überwacht, prüft zusätzlich `systemctl status arguswacht-docker-events.service --no-pager` und die Leserechte auf `/var/log/arguswacht/docker.jsonl`. Fehlt der Export nach der Migration, auf dem Client im Projektordner `./install.sh --enable-docker` ausführen und [Docker in der Zentrale einschalten](Installation.md#docker-sammler-über-die-zentrale-einschalten). Für dieselbe Quelle nur einen Exportdienst betreiben.

**Bei einem Fehler** versucht das Skript, den bisherigen Zustand wiederherzustellen. Die Ausgabe und den Sicherungspfad aufbewahren. Anhand der Tabelle prüfen, welcher Dienst tatsächlich läuft. Falls die Rückkehr fehlschlägt, vor einem weiteren Versuch Dienstprotokoll und Sicherung prüfen. Keine zweite Installation anlegen.

## Bestehende Protokollexporte

Die [festen Lesepfade](Dienste.md#feste-lesepfade) verwenden `/var/log/arguswacht` unter Linux und `C:\ProgramData\ArgusWacht` unter Windows. Fehlt die jeweilige neue Datei, können die Sammler weiter aus `/var/log/smart-psa` beziehungsweise `C:\ProgramData\SmartPSA` lesen. Eigene Exporte und ihre Rotation bei einem Pfadwechsel gemeinsam umstellen und die Leserechte prüfen. Eine leere Datei am neuen Pfad hat bereits Vorrang.
