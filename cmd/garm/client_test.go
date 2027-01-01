package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"

	"io"
	"log/slog"
	"net"
	"os"

	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"go.olrik.dev/garm/internal/config"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/daemon"
	"go.olrik.dev/garm/internal/store"
	"go.olrik.dev/garm/internal/testutil"
)

func TestRegisteredClient(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	dir := testutil.ShortTemp(t)
	cfg := &config.Config{SSH: config.SSH{Listen: "127.0.0.1:0"}, StateDir: dir + "/state", RuntimeDir: dir + "/run", PolicyDir: dir + "/etc", KnownHosts: dir + "/etc/known_hosts"}
	os.MkdirAll(cfg.PolicyDir, 0700)
	if err := os.WriteFile(cfg.PolicyDir+"/policy.toml", []byte(`[[rule]]
name="from-marklar"
client="marklar"
kind="ssh-auth"
remote_user="deploy"
action="allow"
`), 0600); err != nil {
		t.Fatal(err)
	}
	start := func() *daemon.Daemon {
		d, err := daemon.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if err = d.Start(); err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := start()
	defer func() { d.Shutdown() }()
	t.Setenv("GARM_CONTROL", cfg.ControlSocket())
	u, err := d.Store.AddUser("owner", store.RoleAdmin, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	gen := func(name string) (ssh.Signer, string) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		block, _ := ssh.MarshalPrivateKey(priv, "")
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
		signer, fp, err := clientKey(path)
		if err != nil {
			t.Fatal(err)
		}
		return signer, fp
	}
	signer, fp := gen("id")
	wrong, bad := gen("wrong")
	if err := d.ChangeClient(u, "marklar", fp, false, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := call(control.Request{Cmd: "session.new", Name: "bad", ClientFP: bad}); err == nil {
		t.Fatal("unregistered key accepted")
	}
	key, err := d.CreateKey(u, "deploy", false, nil, "owner")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(key.PublicKey))
	srv := testutil.StartSSHD(t, dir, pub)
	args := append(srv.SSHArgs("SSH_AUTH_SOCK", srv.ClientKnownHosts(t, dir)), "deploy@127.0.0.1", "true")
	login := func(opts ...string) error {
		return runCmd(append(append(opts, "--", "ssh"), args...))
	}
	if err := login("--name", "marklar"); err == nil {
		t.Fatal("spoofed session name matched client")
	}
	if err := login("--client-key", dir+"/id", "--name", "test"); err != nil {
		t.Fatalf("registered login: %v", err)
	}
	addr, pin := d.SSHInfo()
	t.Run("embedded SSH", func(t *testing.T) {
		testutil.NeedTools(t, "ssh-add")
		t.Setenv("HOME", testutil.ShortTemp(t))
		t.Setenv("SSH_AUTH_SOCK", dir+"/unavailable")
		owner, err := d.Store.AddUser("remote", store.RoleUser, -1)
		if err != nil {
			t.Fatal(err)
		}
		_, remoteFP := gen("remote-id")
		if err := d.ChangeClient(owner, "marklar", remoteFP, false, "owner"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.CreateKey(owner, "remote-key", false, nil, "owner"); err != nil {
			t.Fatal(err)
		}
		base := []string{addr, "--host-key", pin, "--client-key", dir + "/remote-id", "--name", "work", "--", "sh", "-ec", "ssh-add -l | grep remote-key & p=$!; ssh-add -l | grep remote-key; wait $p"}
		if err := connectCmd(base); err != nil {
			t.Fatal(err)
		}
		waitEnd := func() {
			t.Helper()
			for i := 0; i < 100; i++ {
				if len(d.SessionInfos(0)) == 0 {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("session survived disconnect")
		}
		waitEnd()
		for _, i := range []int{2, 4} {
			badArgs := append([]string(nil), base...)
			if i == 2 {
				badArgs[i] = bad
			} else {
				badArgs[i] = dir + "/wrong"
			}
			if err := connectCmd(badArgs); err == nil {
				t.Fatal("accepted wrong key")
			}
		}
		hostSigner, _, err := clientKey(cfg.StateDir + "/ssh_host_ed25519_key")
		if err != nil {
			t.Fatal(err)
		}
		known := dir + "/known"
		viaFile := append([]string(nil), base...)
		viaFile[1], viaFile[2] = "--known-hosts", known
		for i, k := range []ssh.PublicKey{hostSigner.PublicKey(), wrong.PublicKey()} {
			if err := os.WriteFile(known, []byte(knownhosts.Line([]string{addr}, k)+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			err := connectCmd(viaFile)
			if i == 0 && err != nil {
				t.Fatal(err)
			}
			if i == 1 && err == nil {
				t.Fatal("accepted changed daemon host key")
			}
			waitEnd()
		}
		t.Setenv("SSH_CONNECTION", "")
		t.Setenv("SHELL", "/bin/sh")
		t.Setenv("SSH_ORIGINAL_COMMAND", `test -S "$SSH_AUTH_SOCK" && ssh-add -l`)
		if err := loginCmd([]string{"--agent", "codex", "--host", addr, "--host-key", pin, "--client-key", dir + "/id"}); err != nil {
			t.Fatal(err)
		}
		waitEnd()
		dest := append([]string{addr, "--host-key", pin, "--client-key", dir + "/id", "--name", "sign", "--", "ssh"}, args...)
		if err := connectCmd(dest); err != nil {
			t.Fatal(err)
		}
		waitEnd()
	})
	resp, err := call(control.Request{Cmd: "session.new", Name: "locked", ClientFP: fp})
	if err != nil {
		t.Fatal(err)
	}
	d.Shutdown()
	d = start()
	if _, again := d.SSHInfo(); again != pin {
		t.Fatal("SSH host key changed on restart")
	}
	info := d.SessionInfos(u.ID)[0]
	if info.Client != "marklar" || info.ClientFP != fp || info.Socket != resp.Socket {
		t.Fatalf("lost binding: %+v", info)
	}
	list := func(path string) error {
		c, err := net.Dial("unix", path)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = agent.NewClient(c).List()
		return err
	}
	if err := list(info.Socket); err == nil {
		t.Fatal("raw connection succeeded")
	}
	// A caller can lie about any metadata it hands the local proxy.
	fake := info
	fake.ClientFP = bad
	stop, err := clientProxy(dir+"/wrong.sock", info.Socket, wrong, fake)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := list(dir + "/wrong.sock"); err == nil {
		t.Fatal("wrong proof accepted")
	}
	stop, err = clientProxy(dir+"/good.sock", info.Socket, signer, info)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := list(dir + "/good.sock"); err != nil {
		t.Fatal(err)
	}
	if err := d.ChangeClient(u, "marklar", fp, true, "owner"); err != nil {
		t.Fatal(err)
	}
	if len(d.SessionInfos(u.ID)) != 0 {
		t.Fatal("client session survived removal")
	}
}
