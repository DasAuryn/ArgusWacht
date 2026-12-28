// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

package main

import (
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestDockerExportReaderACL(t *testing.T) {
	// Execute only the production access probe, never the installer.
	_, tail, ok := strings.Cut(string(setupDocker), "\nas_reader() {\n")
	body, _, ended := strings.Cut(tail, "\n}\n")
	if !ok || !ended {
		t.Fatal("as_reader function missing from setup-docker-export.sh")
	}
	script := "set -eu\nuid=$1 gid=$2\nshift 2\nas_reader() {\n" + body + "\n}\nas_reader \"$@\""
	reader, err := user.Lookup("nobody")
	if err != nil || reader.Uid == "0" || reader.Gid == "0" {
		t.Skip("requires an unprivileged nobody account")
	}
	if _, err := os.Stat("/usr/bin/setfacl"); err != nil {
		t.Skip("requires the acl package")
	}
	command := func(path string, args ...string) *exec.Cmd {
		if os.Geteuid() != 0 {
			if os.Getenv("CI") != "true" {
				t.Skip("non-interactive sudo is only used in CI")
			}
			args = append([]string{"-n", "--", path}, args...)
			path = "/usr/bin/sudo"
		}
		return exec.CommandContext(t.Context(), path, args...)
	}
	if out, err := command("/usr/bin/setpriv", "--reuid="+reader.Uid, "--regid="+reader.Gid, "--init-groups", "--no-new-privs", "/bin/sh", "-c", "exit 0").CombinedOutput(); err != nil {
		t.Skipf("requires setpriv and root or sudo -n: %v %s", err, out)
	}

	// A direct child of /tmp can be traversed without changing any parent ACL.
	dir, err := os.MkdirTemp("/tmp", "arguswacht ACL-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	log := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(log, []byte("fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "fixture.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	acl := func(path, owner, permission string) {
		t.Helper()
		spec := "u::" + owner + ",u:" + reader.Uid + ":" + permission + ",g::---,m::" + permission + ",o::---"
		cmd := exec.CommandContext(t.Context(), "/usr/bin/setfacl", "--set="+spec, path)
		cmd.Env = []string{"LC_ALL=C"}
		if out, err := cmd.CombinedOutput(); err != nil {
			if strings.Contains(string(out), "Operation not supported") {
				t.Skip("temporary filesystem lacks POSIX ACL support")
			}
			t.Fatalf("setfacl %s: %v %s", path, err, out)
		}
	}
	probe := func(want bool, args ...string) {
		t.Helper()
		cmd := command("/bin/sh", append([]string{"-c", script, "as_reader", reader.Uid, reader.Gid}, args...)...)
		cmd.Dir = "/"
		out, err := cmd.CombinedOutput()
		if (err == nil) != want || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0 {
			t.Fatalf("as_reader %v, want %t: %v %s", args, want, err, out)
		}
	}
	acl(dir, "rwx", "---")
	probe(false, "-x", dir)
	acl(dir, "rwx", "--x")
	probe(true, "-x", dir)
	acl(log, "rw-", "---")
	probe(false, "-r", log)
	acl(log, "rw-", "r--")
	probe(true, "-r", log)
	acl(socket, "rw-", "---")
	probe(true, "!", "-w", socket)
	acl(socket, "rw-", "-w-")
	probe(false, "!", "-w", socket)
	probe(false, "!", "-w", log)
	probe(false, "!", "-w", filepath.Join(dir, "missing.sock"))
}
