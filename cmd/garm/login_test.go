package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"

	"go.olrik.dev/garm/internal/control"
)

func TestLogin(t *testing.T) {
	for _, mode := range []string{"shell", "command", "denied"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := dir + "/ctl"
			l, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			t.Setenv("GARM_CONTROL", path)
			t.Setenv("SSH_CONNECTION", "")
			t.Setenv("SSH_AUTH_SOCK", "old")
			t.Setenv("SHELL", "/bin/sh")
			t.Setenv("SSH_ORIGINAL_COMMAND", `test "$SSH_AUTH_SOCK" = /new && test "a b" = 'a b' && exit 42`)
			if mode == "shell" {
				os.Unsetenv("SSH_ORIGINAL_COMMAND")
				t.Setenv("SHELL", dir+"/shell")
				if err := os.WriteFile(dir+"/shell", []byte("#!/bin/sh\ntest \"$1:$SSH_AUTH_SOCK\" = '-l:/new' && exit 42\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			requests := make(chan control.Request, 2)
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					var req control.Request
					json.NewDecoder(c).Decode(&req)
					requests <- req
					res := control.Response{Done: true, Socket: "/new"}
					if mode == "denied" {
						res = control.Response{Done: true, Error: "denied"}
					}
					json.NewEncoder(c).Encode(res)
					c.Close()
				}
			}()
			err = run("login", []string{"--agent", "claude", "--ttl", "2h", "--keys", "a,b"})
			if mode == "denied" {
				if err == nil || !strings.Contains(err.Error(), "denied") || len(requests) != 1 {
					t.Fatalf("denial: %v", err)
				}
				return
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 42 || len(requests) != 2 {
				t.Fatalf("exit %v, requests %d", err, len(requests))
			}
			start, end := <-requests, <-requests
			if start.Cmd != "session.new" || !strings.HasPrefix(start.Name, "claude-") || start.TTL != "2h" || strings.Join(start.Keys, ",") != "a,b" || end.Cmd != "session.revoke" || end.Name != start.Name {
				t.Fatalf("%+v %+v", start, end)
			}
		})
	}
}

func TestLoginFingerprintMissing(t *testing.T) {
	t.Setenv("SSH_USER_AUTH", "")
	if _, err := loginFingerprint(); err == nil {
		t.Fatal("accepted missing login information")
	}
	path := t.TempDir() + "/auth"
	t.Setenv("SSH_USER_AUTH", path)
	if err := os.WriteFile(path, []byte("password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loginFingerprint(); err == nil {
		t.Fatal("accepted password authentication")
	}
}
