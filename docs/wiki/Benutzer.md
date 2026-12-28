<!-- Copyright (c) 2026 Smart PSA GmbH -->
<!-- SPDX-License-Identifier: MIT -->

# Benutzer und Passwörter

Jede Zentrale hat einen **Inhaber** (Owner). Er richtet die persönlichen Zugänge zur Webverwaltung ein. Die Konten gelten nur für diese Zentrale. Sammler melden sich mit ihrem eigenen Zertifikat an.

## Erste Anmeldung

| Einrichtung | Zugang zur Webverwaltung |
| --- | --- |
| [Webassistent](Installation.md#einrichtung-im-browser) oder [Docker](../docker.md) | Den Assistenten als `admin` öffnen. Bei **Zentrale** einen Namen für den Inhaber wählen. Danach mit diesem Namen und dem Passwort der Einrichtung anmelden. |
| [Terminal-Installer](Installation.md#zuerst-den-server-einrichten) | `./install.sh -owner leitung` im Projektordner oder `sudo ./monitor install -owner leitung` im entpackten Linux-Paket legt den Inhaber als `leitung` an. Ohne `-owner` heißt er `admin`. |
| [Manueller Start](Server.md#zentrale-manuell-starten) | Beim ersten `serve` das Erstpasswort für den Inhaber `admin` über `MONITOR_ADMIN_PASSWORD` setzen. |

Nach der Linux-Dienstinstallation die [Zentrale öffnen und das Erstpasswort anzeigen](Installation.md#linux-zentrale-öffnen). Beim Assistenten und beim Installer liegt das zufällige Erstpasswort unter `private/admin-password.txt` im Datenordner. Bei der Webeinrichtung ist das `arguswacht-data/` neben dem Programm. Wenn ihr einen eigenen Namen wählt, entsteht kein zusätzlicher Zugang als `admin`.

Die Anmeldung im Browser eröffnet eine lokale Sitzung für bis zu zwölf Stunden. An gemeinsam genutzten Rechnern anschließend **Abmelden** wählen. Bestehende Skripte können weiterhin HTTP Basic mit einem lokalen Konto verwenden. Im LAN die HTTPS-Adresse der [installierten Linux-Zentrale](Installation.md#browserzugriff-im-lan) oder der [manuell gestarteten Zentrale](Serverliste.md#verwaltung-im-lan-für-die-manuelle-einrichtung) nutzen.

## Rechte vergeben

Als Inhaber **Benutzer → Benutzer hinzufügen** wählen. Ein Name beginnt mit einem Buchstaben von A bis Z, a bis z oder einer Ziffer. Danach sind auch Punkt, Bindestrich und Unterstrich erlaubt. Maximal 64 Zeichen verwenden. Die Schreibweisen `Leitung` und `leitung` bezeichnen dasselbe Konto.

| Rolle | Rechte |
| --- | --- |
| Inhaber | Alle Rechte eines Administrators und zusätzlich die Benutzerverwaltung. Diese Rolle ist fest vergeben. |
| Administrator | Server, Regeln, Überwachung und Benachrichtigungen verwalten. |
| Nur lesen | Messwerte, Ereignisse und Regeln ansehen. |

Unter **Benutzer** kann der Inhaber für andere Konten die Rolle ändern, ein neues Passwort setzen, den Zugang sperren, entsperren oder löschen. Nach einem Rollenwechsel, einer Sperre oder einer Passwortänderung verlieren die bisherigen Sitzungen des betroffenen Kontos ihre Gültigkeit.

## Eigenes Passwort ändern

Alle Rollen können unter **Mein Konto → Passwort ändern** das bisherige Passwort eingeben und ein neues bestätigen. Der Inhaber findet **Mein Konto** unter **Benutzer**. Neue Passwörter benötigen mindestens 16 Zeichen und dürfen höchstens 1024 Byte umfassen.

Nach einer Änderung oder einem Reset des Inhaberpassworts entfernt die Zentrale die Erstpasswortdatei, sofern das Dienstkonto die nötigen Rechte hat. Bleibt die Datei in einer geschützten Installation liegen, kann die Systemadministration sie nach dem Wechsel löschen. Für die Anmeldung zählt allein das gespeicherte Konto.

## Passwort zurücksetzen

Bei vergessenem Passwort kann der Inhaber unter **Benutzer** beim betroffenen Konto **Passwort zurücksetzen** wählen. Für den Inhaber selbst oder bei verlorenem Webzugang das Terminal auf der Zentrale mit Schreibzugriff auf die Benutzerverwaltung verwenden.

Das neue Passwort zweimal verdeckt eingeben. Ohne `-user` wird das Passwort des Inhabers geändert. Mit `-user dienstplan` ein bestimmtes Konto auswählen. Ein gesperrtes Konto bleibt gesperrt.

**Linux-Systemdienst.** Auf der Zentrale den Befehl ausführen, der zum vorhandenen Dienst und dessen Installationsordner passt. Im Standardfall ist das aus jedem Ordner möglich. Das Programm läuft dabei unter dem Dienstkonto und behält die Dateirechte der Benutzerverwaltung bei.

| Dienst | Inhaberpasswort zurücksetzen |
| --- | --- |
| `arguswacht-server.service` | `sudo -u arguswacht-server /opt/arguswacht-server/monitor reset-password` |
| Älterer Dienst `smart-psa-server.service` | `sudo -u smart-psa-server /opt/smart-psa-server/monitor reset-password` |

Bei einem eigenen Dienstkonto oder Programmordner die Werte mit `systemctl show arguswacht-server.service -p User -p ExecStart` ermitteln und im Befehl anpassen. Bei einer älteren Installation den bisherigen Dienstnamen einsetzen.

**Installation im eigenen Benutzerkonto.** Im Ordner mit der Programmdatei den folgenden Befehl ausführen. Wie bei `start` findet das Programm die Installation neben der Programmdatei oder im Unterordner `arguswacht-data/`.

```sh
./monitor reset-password
```

Unter Windows in der PowerShell `.\monitor.exe reset-password` verwenden.

| Anderer Speicherort | Befehl |
| --- | --- |
| Installation mit eigenem Datenordner | `./monitor reset-password -dir /srv/arguswacht` |
| Manueller Betrieb mit `serve -state /srv/arguswacht/state` | `./monitor reset-password -state /srv/arguswacht/state` |
| Docker Compose im Projektordner | `docker compose exec server arguswacht reset-password -dir /var/lib/arguswacht` |

`-dir` bezeichnet den Ordner mit `private/` und `state/`. Bei `-state` direkt das bisherige Zustandsverzeichnis angeben. Der Befehl benötigt eine eingerichtete Benutzerdatenbank.

## Bestehende Zentrale aktualisieren

Vor dem [Update der Linux-Zentrale](Updates.md#linux-zentrale-aktualisieren) oder einem [Paketwechsel](Rollout.md#update-und-rückkehr-zur-vorherigen-version) den gesamten Datenordner sichern. Beim ersten Start nach dem Wechsel übernimmt die Zentrale den bisherigen Zugang `admin` als Inhaber. Bei manueller Einrichtung das bisherige Passwort dafür einmal über `MONITOR_ADMIN_PASSWORD` bereitstellen. Erst nach diesem Start ist ein lokaler Reset möglich.

Die Konten liegen in `state/users/`. Diesen Ordner zusammen mit den übrigen Daten sichern. Bei weiteren Starts braucht die Zentrale weder die Erstpasswortdatei noch die Umgebungsvariable. Auch beim automatischen Dienststart bleibt das zuletzt gesetzte Passwort gültig.
