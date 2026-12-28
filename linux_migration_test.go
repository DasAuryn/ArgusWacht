// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

//go:build linux || darwin

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The real service script runs with a private PATH and a disposable filesystem.
// Service and account state are files under the fixture, even on root CI runners.
func TestLinuxMigration(t *testing.T) {
	script, err := os.ReadFile("examples/migrate-linux.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		role, scenario string
		docker         bool
	}{
		{"client", "success", false},
		{"server", "success", false},
		{"client", "success", true},
		{"client", "stopped", false},
		{"client", "restarting", false},
		{"client", "failed", false},
		{"client", "busy", false},
		{"client", "empty export directory", false},
		{"server", "existing directory", false},
		{"client", "existing service", false},
		{"server", "existing account", false},
		{"client", "existing group", false},
		{"client", "shared gid", false},
		{"client", "drop-in", false},
		{"server", "modified service", false},
		{"server", "writable template", false},
		{"client", "linked template", false},
		{"server", "linked state", false},
		{"client", "foreign exporter", true},
		{"client", "log collision", true},
		{"client", "custom log", true},
		{"client", "group failure", false},
		{"server", "start failure", false},
		{"client", "start failure", true},
	} {
		name := tc.role + "/" + tc.scenario
		if tc.docker {
			name += " with Docker"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			old, next := "smart-psa-"+tc.role, "arguswacht-"+tc.role
			bin, units := root+"/bin", root+"/units"
			app, dest := root+"/apps/"+old, root+"/apps/"+next
			unit := units + "/" + old + ".service"
			write := func(path, contents string, mode os.FileMode) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(contents), mode); err != nil {
					t.Fatal(err)
				}
			}
			read := func(path string) string {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			absent := func(path string) {
				t.Helper()
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("unexpected path %s: %v", path, err)
				}
			}
			account := func(n string) string { return n + ":x:831:832::/nonexistent:/usr/sbin/nologin\n" }
			group := func(n string) string { return n + ":x:832:\n" }
			write(root+"/passwd", account(old), 0600)
			write(root+"/group", group(old), 0600)
			write(root+"/calls", "", 0600)
			enabled := func(name string) {
				write(root+"/active/"+name, "yes", 0600)
				write(root+"/enabled/"+name, "yes", 0600)
			}
			if tc.scenario != "stopped" {
				enabled(old + ".service")
			}
			cfg := installation{Role: tc.role, Server: "zentrale.example:9443", Meshstick: tc.docker}
			identity := "identity"
			if tc.role == "server" {
				cfg.Web, cfg.Owner, identity = 8787, "admin", "server"
				write(app+"/state/users/users.sqlite", "existing accounts", 0600)
			} else {
				cfg.Sources = "native"
				if tc.docker {
					cfg.Sources += ",docker"
				}
			}
			config, err := json.MarshalIndent(cfg, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			write(app+"/installation.json", string(config)+"\n", 0400)
			write(app+"/monitor", "installed program", 0755)
			write(app+"/state/history", "smart-psa preserved history", 0600)
			for _, cert := range []string{"ca.pem", "cert.pem", "key.pem"} {
				write(app+"/private/"+identity+"/"+cert, "existing "+cert, 0400)
			}
			if err := cfg.serviceFiles(app, "linux"); err != nil {
				t.Fatal(err)
			}
			// A legacy registration file is data only. Rebuild the new helper
			// from the checkout while preserving the original source selection.
			registration := strings.NewReplacer("/var/log/", root+"/logs/", "arguswacht", "smart-psa").Replace(read(app + "/register-service.sh"))
			write(app+"/register-service.sh", registration+"\necho ran > \"$ROOT/ran-old-helper\"\n", 0600)
			template := strings.Replace(read(app+"/arguswacht.service"), "ArgusWacht Systemüberwachung", "Smart PSA Systemüberwachung", 1)
			write(app+"/smart-psa.service", template, 0600)
			original := strings.Replace(template, "User=svc_monitor", "User="+old, 1)
			write(unit, original, 0644)
			for _, file := range []string{"arguswacht.service", "arguswacht-docker-events.service", "arguswacht-docker-logrotate"} {
				if err := os.Remove(app + "/" + file); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(root+"/rotate", 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(root+"/logs", 0755); err != nil {
				t.Fatal(err)
			}
			if tc.docker {
				legacy := strings.NewReplacer("/var/log/arguswacht/", root+"/logs/smart-psa/", "ArgusWacht Docker", "Smart PSA Docker", "arguswacht-docker", "smart-psa-docker", "arguswacht-logs", "smart-psa-logs")
				exporter := legacy.Replace(string(dockerExport))
				watch := "[Unit]\nDescription=ArgusWacht Docker export activation\n\n[Path]\nPathChanged=" + app + "/state/docker.request\nUnit=smart-psa-docker-events.service\n\n[Install]\nWantedBy=multi-user.target\n"
				rotation := legacy.Replace(string(dockerRotate))
				write(app+"/smart-psa-docker-events.service", exporter, 0600)
				write(app+"/smart-psa-docker-logrotate", rotation, 0600)
				write(app+"/docker-provision", "1\n", 0644)
				write(app+"/state/docker.request", "request", 0600)
				write(units+"/smart-psa-docker-events.service", exporter, 0644)
				write(units+"/smart-psa-docker-events.path", watch, 0644)
				write(root+"/rotate/smart-psa-docker", strings.Replace(rotation, "create 0640 root smart-psa-logs", "create 0600 root root", 1), 0644)
				write(root+"/logs/smart-psa/docker.jsonl", "docker events", 0600)
				write(root+"/logs/smart-psa/docker.jsonl.1", "previous events", 0600)
				enabled("smart-psa-docker-events.service")
				enabled("smart-psa-docker-events.path")
			}
			switch tc.scenario {
			case "empty export directory":
				if err := os.Mkdir(root+"/logs/smart-psa", 0710); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(app + "/setup-docker-export.sh"); err != nil {
					t.Fatal(err)
				}
				write(app+"/register-service.sh", "role='client'\njournal='yes'\nlogs=''\n", 0600)
			case "existing directory":
				write(dest+"/preserve", "unrelated", 0600)
			case "existing service":
				write(units+"/"+next+".service", "unrelated", 0644)
			case "existing account":
				write(root+"/passwd", account(old)+next+":x:900:900::/nonexistent:/bin/false\n", 0600)
			case "existing group":
				write(root+"/group", group(old)+next+":x:900:\n", 0600)
			case "shared gid":
				write(root+"/passwd", account(old)+"another:x:900:832::/nonexistent:/bin/false\n", 0600)
			case "modified service":
				write(unit, original+"ExecStartPost=/other\n", 0644)
			case "writable template":
				if err := os.Chmod(app+"/smart-psa.service", 0666); err != nil {
					t.Fatal(err)
				}
			case "linked state":
				if err := os.Rename(app+"/state", root+"/elsewhere"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(root+"/elsewhere", app+"/state"); err != nil {
					t.Fatal(err)
				}
			case "linked template":
				if err := os.Rename(app+"/smart-psa.service", root+"/elsewhere"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(root+"/elsewhere", app+"/smart-psa.service"); err != nil {
					t.Fatal(err)
				}
			case "foreign exporter":
				write(units+"/smart-psa-docker-events.service", "unrelated", 0644)
			case "log collision":
				write(root+"/logs/arguswacht/docker.jsonl", "unrelated", 0600)
			case "custom log":
				write(root+"/logs/smart-psa/applications.jsonl", "unrelated", 0600)
			}
			previousUser, previousGroup, previousUnit := read(root+"/passwd"), read(root+"/group"), read(unit)
			if err := os.Mkdir(bin, 0700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"awk", "basename", "cat", "cmp", "cut", "dirname", "grep", "head", "readlink", "sed", "sort", "tr", "wc"} {
				path, err := exec.LookPath(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path, bin+"/"+name); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"id", "getent", "usermod", "groupmod", "systemctl", "stat", "find", "realpath", "chown", "cp", "mv", "rm", "mktemp", "chmod", "mkdir", "install", "uname", "sleep", "sudo", "flock"} {
				write(bin+"/"+name, migrationMock, 0700)
			}
			rewrite := strings.NewReplacer(
				"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PATH="+bin,
				"/etc/systemd/system", units, "/etc/logrotate.d", root+"/rotate",
				"/etc/passwd", root+"/passwd", "/etc/group", root+"/group",
				"/opt/", root+"/apps/", "/var/log", root+"/logs",
			)
			for _, name := range []string{"examples/arguswacht.service", "examples/arguswacht-docker-logrotate",
				"examples/register-service.sh", "examples/setup-docker-export.sh", "internal/console/arguswacht-docker-events.service"} {
				write(root+"/"+name, rewrite.Replace(read(name)), 0600)
			}
			source := rewrite.Replace(string(script))
			check := strings.ReplaceAll(source, root, "")
			if !strings.Contains(source, "PATH="+bin+"\n") || strings.Contains(check, "/etc/") ||
				strings.Contains(check, "/opt/") || strings.Contains(check, "/var/log") {
				t.Fatal("migration script escaped the sandbox")
			}
			write(root+"/examples/migrate-linux.sh", source, 0700)
			write(root+"/install.sh", rewrite.Replace(read("install.sh")), 0700)
			cmd := exec.CommandContext(t.Context(), "/bin/bash", root+"/install.sh", "--migrate-arguswacht", tc.role)
			cmd.Dir = root
			cmd.Env = []string{"PATH=" + bin, "ROOT=" + root, "HOME=" + root, "OLD=" + old, "NEW=" + next, "CASE=" + tc.scenario, "PLATFORM=" + runtime.GOOS}
			out, err := cmd.CombinedOutput()
			calls := read(root + "/calls")
			absent(root + "/ran-old-helper")
			if (err == nil) != (tc.scenario == "success" || tc.scenario == "stopped" || tc.scenario == "empty export directory") {
				t.Fatalf("unexpected migration result: %v\n%s\n%s", err, out, calls)
			}
			if err != nil {
				if read(root+"/passwd") != previousUser || read(root+"/group") != previousGroup || read(unit) != previousUnit ||
					read(root+"/active/"+old+".service") != "yes" || read(root+"/enabled/"+old+".service") != "yes" {
					t.Fatalf("original installation changed\n%s\n%s", out, calls)
				}
				if strings.HasSuffix(tc.scenario, "failure") {
					if !strings.Contains(calls, "injected failure") || !strings.Contains(calls, "systemctl stop") {
						t.Fatalf("failure not reached\n%s\n%s", out, calls)
					}
					absent(dest)
					absent(units + "/" + next + ".service")
				} else if strings.Contains(calls, "systemctl stop") || strings.Contains(calls, "usermod ") || strings.Contains(calls, "groupmod ") {
					t.Fatalf("changed live state before preflight completed\n%s", calls)
				}
				dest, next = app, old
			} else {
				absent(app)
				absent(unit)
				absent(dest + "/smart-psa.service")
				helper := read(dest + "/register-service.sh")
				if tc.scenario == "empty export directory" {
					absent(root + "/logs/smart-psa")
					info, err := os.Stat(root + "/logs/arguswacht")
					if err != nil || !info.IsDir() || !strings.Contains(helper, "docker='no'") {
						t.Fatal("failed to preserve existing directory and on-demand mode", err)
					}
				}
				if strings.Contains(helper, "ran-old-helper") || !strings.Contains(helper, "role='"+tc.role+"'") ||
					tc.docker && !strings.Contains(helper, "logs='"+root+"/logs/arguswacht/docker.jsonl'") {
					t.Fatal("registration helper not regenerated with original sources")
				}
				if read(root+"/passwd") != account(next) || read(root+"/group") != group(next) {
					t.Fatal("account ID or group changed")
				}
				want := strings.NewReplacer(old, next, "Smart PSA Systemüberwachung", "ArgusWacht Systemüberwachung").Replace(original)
				if got := read(units + "/" + next + ".service"); got != want {
					t.Fatalf("migrated service does not match expected unit\n%s", got)
				}
				absent(root + "/active/" + old + ".service")
				absent(root + "/enabled/" + old + ".service")
				if tc.scenario == "stopped" {
					absent(root + "/active/" + next + ".service")
					absent(root + "/enabled/" + next + ".service")
				} else if read(root+"/active/"+next+".service") != "yes" || read(root+"/enabled/"+next+".service") != "yes" {
					t.Fatal("service not active and enabled")
				}
				repeat := exec.CommandContext(t.Context(), cmd.Path, cmd.Args[1:]...)
				repeat.Dir, repeat.Env = cmd.Dir, cmd.Env
				if out, err := repeat.CombinedOutput(); err != nil || read(root+"/calls") != calls {
					t.Fatalf("repeated migration changed service state: %v\n%s", err, out)
				}
				backups, err := filepath.Glob(root + "/apps/arguswacht-migration-" + tc.role + ".*")
				if err != nil || len(backups) != 1 {
					t.Fatalf("backup: %v, %v", backups, err)
				}
				st, err := os.Stat(backups[0])
				if err != nil || st.Mode().Perm() != 0700 {
					t.Fatal("missing or unprotected migration backup")
				}
				if read(backups[0]+"/"+old+"/state/history") != "smart-psa preserved history" || read(backups[0]+"/units/"+old+".service") != original {
					t.Fatal("incomplete backup")
				}
				if tc.docker && read(backups[0]+"/smart-psa/docker.jsonl") != "docker events" {
					t.Fatal("missing export backup")
				}
			}
			if read(dest+"/monitor") != "installed program" || read(dest+"/installation.json") != string(config)+"\n" ||
				read(dest+"/state/history") != "smart-psa preserved history" || read(dest+"/private/"+identity+"/key.pem") != "existing key.pem" {
				t.Fatal("installation data changed")
			}
			if tc.role == "server" && read(dest+"/state/users/users.sqlite") != "existing accounts" {
				t.Fatal("accounts lost")
			}
			if tc.docker && tc.scenario != "foreign exporter" {
				prefix := strings.TrimSuffix(next, "-client")
				watcher := read(units + "/" + prefix + "-docker-events.path")
				if !strings.Contains(watcher, "PathChanged="+dest+"/state/docker.request") || !strings.Contains(watcher, "Unit="+prefix+"-docker-events.service") ||
					!strings.Contains(read(root+"/rotate/"+prefix+"-docker"), prefix+"-docker-events.service") {
					t.Fatalf("incorrect Docker references\n%s", watcher)
				}
				if read(root+"/logs/"+prefix+"/docker.jsonl") != "docker events" || read(root+"/logs/"+prefix+"/docker.jsonl.1") != "previous events" {
					t.Fatal("lost Docker events")
				}
				for _, ext := range []string{"service", "path"} {
					helper := prefix + "-docker-events." + ext
					if read(root+"/active/"+helper) != "yes" || read(root+"/enabled/"+helper) != "yes" {
						t.Fatalf("Docker helper %s disabled", helper)
					}
				}
			}
		})
	}
}

const migrationMock = `#!/bin/bash
set -eu
tool=${0##*/}
case "$tool" in
    sudo)
        [ "$*" = "-- /bin/bash $ROOT/examples/migrate-linux.sh ${OLD#smart-psa-}" ]
        shift
        exec "$@"
        ;;
    uname) echo Linux ;;
    sleep|chown) : ;;
    flock) [ "$CASE" != busy ] ;;
    getent)
        case "$1" in passwd|group) db=$ROOT/$1 ;; *) exit 2 ;; esac
        awk -F: -v name="$2" '$1==name || $3==name {print; found=1} END{exit !found}' "$db"
        ;;
    id)
        if [ $# = 1 ]; then echo 0; exit; fi
        entry=$(getent passwd "$2")
        case "$1" in
            -u) cut -d: -f3 <<< "$entry" ;;
            -g) cut -d: -f4 <<< "$entry" ;;
            *) exit 1 ;;
        esac
        ;;
    usermod|groupmod)
        echo "$tool $*" >>"$ROOT/calls"
        if [ "$tool" = usermod ]; then
            [ "$1" = -l ]; db=$ROOT/passwd
        else
            [ "$1" = -n ]; db=$ROOT/group
            if [ "$CASE" = 'group failure' ] && [ "$2" = "$NEW" ]; then
                echo 'injected failure' >>"$ROOT/calls"; exit 1
            fi
        fi
        grep -q "^$3:" "$db"
        if grep -q "^$2:" "$db"; then exit 1; fi
        sed "s/^$3:/$2:/" "$db" >"$ROOT/renamed"
        /bin/mv "$ROOT/renamed" "$db"
        ;;
    systemctl)
        echo "$tool $*" >>"$ROOT/calls"
        op=$1
        shift
        case "$op" in
            daemon-reload) exit 0 ;;
            show)
                service=$4
                case "$2" in
                    ActiveState)
                        case "$CASE" in
                            restarting) echo activating ;;
                            failed) echo failed ;;
                            *) if [ -f "$ROOT/active/$service" ]; then echo active; else echo inactive; fi ;;
                        esac ;;
                    UnitFileState) if [ -f "$ROOT/enabled/$service" ]; then echo enabled; else echo disabled; fi ;;
                    FragmentPath) [ ! -f "$ROOT/units/$service" ] || echo "$ROOT/units/$service" ;;
                    DropInPaths) if [ "$CASE" = drop-in ] && [ "$service" = "$OLD.service" ]; then echo override.conf; fi ;;
                    LoadState) if [ -e "$ROOT/units/$service" ]; then echo loaded; else echo not-found; fi ;;
                    *) exit 1 ;;
                esac
                exit 0
                ;;
        esac
        for service in "$@"; do
            case "$service" in -*) continue ;; */*) exit 1 ;; esac
            case "$op" in
                is-enabled) [ -f "$ROOT/enabled/$service" ] || exit 1 ;;
                is-active) [ -f "$ROOT/active/$service" ] || exit 3 ;;
                disable) /bin/rm -f "$ROOT/enabled/$service" ;;
                stop) /bin/rm -f "$ROOT/active/$service" ;;
                enable|start)
                    [ -f "$ROOT/units/$service" ]
                    if [ "$op" = enable ]; then
                        printf yes >"$ROOT/enabled/$service"
                        continue
                    fi
                    if [ "$CASE" = 'start failure' ] && [ "$service" = "$NEW.service" ]; then
                        echo 'injected failure' >>"$ROOT/calls"; exit 1
                    fi
                    if [ "$service" = "$NEW.service" ] || [ "$service" = "$OLD.service" ]; then
                        account=${service%.service}
                        getent passwd "$account" >/dev/null
                        getent group "$account" >/dev/null
                        [ -f "$ROOT/apps/$account/monitor" ]
                    fi
                    printf yes >"$ROOT/active/$service" ;;
                *) exit 1 ;;
            esac
        done
        ;;
    stat)
        [ "$1" = -c ]
        fmt=$2
        shift 2
        if [ "$1" = -- ]; then shift; fi
        uid=0 gid=0
        case "$1" in
            */state|*/state/*|*/installation.json|*/private/*/*.pem) uid=831; gid=832 ;;
        esac
        fmt=${fmt//%u/$uid}
        fmt=${fmt//%g/$gid}
        if [ "$PLATFORM" = darwin ]; then
            fmt=${fmt//%a/%Lp}
            fmt=${fmt//%h/%l}
            exec /usr/bin/stat -f "$fmt" "$@"
        fi
        exec /usr/bin/stat -c "$fmt" "$@"
        ;;
    find)
        args=()
        for arg in "$@"; do
            case "$arg" in
                -delete|-exec|-execdir) exit 1 ;;
                /022) if [ "$PLATFORM" = darwin ]; then arg=+022; fi ;;
            esac
            args+=("$arg")
        done
        exec /usr/bin/find "${args[@]}"
        ;;
    realpath)
        if [ "$PLATFORM" = darwin ]; then
            if [ "$1" = -e ]; then shift; fi
            exec /bin/realpath "$@"
        fi
        exec /usr/bin/realpath "$@"
        ;;
    cp|mv|rm|mktemp|mkdir|chmod|install)
        echo "$tool $*" >>"$ROOT/calls"
        args=()
        while [ $# -gt 0 ]; do
            arg=$1
            shift
            case "$arg" in
                "$ROOT/examples/../internal/console/arguswacht-docker-events.service") ;;
                *../*|..) exit 1 ;;
                "$ROOT"/*) ;;
                /*) exit 1 ;;
                -o|-g) [ "$tool" = install ]; shift; continue ;;
                -T) if [ "$PLATFORM" = darwin ]; then continue; fi ;;
                -Tn) if [ "$PLATFORM" = darwin ]; then arg=-n; fi ;;
            esac
            args+=("$arg")
        done
        case "$PWD" in "$ROOT"|"$ROOT"/*) ;; *) exit 1 ;; esac
        case "$tool" in
            mktemp|install) exec /usr/bin/"$tool" "${args[@]}" ;;
            *) exec /bin/"$tool" "${args[@]}" ;;
        esac
        ;;
    *) exit 1 ;;
esac
`
