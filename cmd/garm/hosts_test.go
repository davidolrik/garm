package main

import (
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/config"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/daemon"
	"go.olrik.dev/garm/internal/testutil"
)

func TestHostsCLI(t *testing.T) {
	dir := testutil.ShortTemp(t)
	cfg := &config.Config{StateDir: dir + "/state", RuntimeDir: dir + "/run", PolicyDir: dir + "/etc", KnownHosts: dir + "/etc/known_hosts"}
	d, err := daemon.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()
	t.Setenv("GARM_CONTROL", cfg.ControlSocket())
	first := testutil.StartSSHD(t, dir)
	second := testutil.StartSSHD(t, dir)
	host, _, _ := net.SplitHostPort(first.Addr)
	runWithAnswer := func(answer string, args ...string) error {
		return hostsCmd(args, strings.NewReader(answer))
	}
	check := func(s *testutil.SSHD) {
		t.Helper()
		r, err := call(control.Request{Cmd: "hosts.list"})
		if err != nil {
			t.Fatal(err)
		}
		if s == nil && len(r.Hosts) == 0 {
			return
		}
		if s == nil || len(r.Hosts) != 1 || r.Hosts[0].Host != host || !r.Hosts[0].Managed || r.Hosts[0].Fingerprint != ssh.FingerprintSHA256(s.HostKey) {
			t.Fatalf("unexpected hosts: %+v", r.Hosts)
		}
	}
	add := func(s *testutil.SSHD, answer string) error { return runWithAnswer(answer, "add", host, "-p", s.Port) }
	if err := add(first, "no\n"); err == nil {
		t.Fatal("decline succeeded")
	}
	check(nil)
	if err := add(first, "yes\n"); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	check(first)
	if err := add(first, ""); err != nil {
		t.Fatal(err)
	}
	if err := add(second, "yes\n"); err == nil || !strings.Contains(err.Error(), "CHANGED") {
		t.Fatalf("changed key: %v", err)
	}
	check(first)
	if err := runWithAnswer("", "remove", host); err == nil {
		t.Fatal("removed on EOF")
	}
	check(first)
	if err := runWithAnswer("yes\n", "remove", host); err != nil {
		t.Fatal(err)
	}
	check(nil)
	if err := add(second, "yes\n"); err != nil {
		t.Fatal(err)
	}
	check(second)
	if len(first.Logins())+len(second.Logins()) != 0 {
		t.Fatal("discovery logged in")
	}
}
