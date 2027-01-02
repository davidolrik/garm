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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"go.olrik.dev/garm/internal/audit"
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
		hostSigner, _, err := clientKey(cfg.StateDir + "/ssh_host_ed25519_key")
		if err != nil {
			t.Fatal(err)
		}
		remoteSigner, _, err := clientKey(dir + "/remote-id")
		if err != nil {
			t.Fatal(err)
		}
		// Only the registered client key may authenticate, on every hop. A
		// personal agent named by the configuration or environment stays unused.
		personal, err := net.Listen("unix", dir+"/personal")
		if err != nil {
			t.Fatal(err)
		}
		defer personal.Close()
		var asked atomic.Int32
		go func() {
			for {
				c, err := personal.Accept()
				if err != nil {
					return
				}
				asked.Add(1)
				c.Close()
			}
		}()
		t.Setenv("SSH_AUTH_SOCK", dir+"/personal")
		jump := testutil.StartSSHD(t, dir, remoteSigner.PublicKey())
		_, port, _ := net.SplitHostPort(addr)
		known := dir + "/known"
		lines := knownhosts.Line([]string{addr}, hostSigner.PublicKey()) + "\n" + knownhosts.Line([]string{jump.Addr}, jump.HostKey) + "\n"
		if err := os.WriteFile(known, []byte(lines), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/ssh_config", []byte(`Host garm-jumped
  HostName 127.0.0.1
  Port `+port+`
  ProxyJump hop@jump
Host garm-direct
  HostName 127.0.0.1
  Port `+port+`
Host garm-fresh
  HostName 127.0.0.1
  Port `+port+`
  UserKnownHostsFile `+dir+`/fresh
Host jump
  HostName 127.0.0.1
  Port `+jump.Port+`
Host *
  IdentityAgent `+dir+`/personal
  ForwardAgent yes
  UserKnownHostsFile `+known+`
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
`), 0600); err != nil {
			t.Fatal(err)
		}
		defer func(old []string) { sshConfigs = old }(sshConfigs)
		sshConfigs = []string{dir + "/ssh_config"}
		base := []string{"garm-direct", "--client-key", dir + "/remote-id", "--name", "work", "--", "sh", "-ec", "ssh-add -l | grep remote-key & p=$!; ssh-add -l | grep remote-key; wait $p"}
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
		if len(jump.Logins()) != 0 {
			t.Fatal("direct connection used the jump host")
		}
		jumped := append([]string{"garm-jumped"}, base[1:]...)
		if err := connectCmd(jumped); err != nil {
			t.Fatal(err)
		}
		waitEnd()
		if logins := jump.Logins(); len(logins) != 1 || logins[0] != "hop "+remoteFP {
			t.Fatalf("jump logins %q", logins)
		}
		byPort := append([]string{"127.0.0.1", "--port", port}, base[1:]...)
		if err := connectCmd(byPort); err != nil {
			t.Fatal(err)
		}
		waitEnd()
		byPort[0], byPort[1], byPort[2] = addr, "--socket", dir+"/chosen"
		if err := connectCmd(byPort); err != nil {
			t.Fatal(err)
		}
		waitEnd()
		// The relay tells Garm what this machine knows. For a host Garm has no
		// name for, the log then holds the name ssh resolved from its
		// configuration and the process that asked, next to the proven key.
		keys, err := d.Store.Keys(owner.ID)
		if err != nil || len(keys) != 1 {
			t.Fatalf("remote keys: %v %v", keys, err)
		}
		remotePub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(keys[0].PublicKey))
		target := testutil.StartSSHD(t, dir, remotePub)
		if err := os.WriteFile(dir+"/target_config", []byte("Host target\n  HostName 127.0.0.1\n  Port "+target.Port+"\n  HostKeyAlias target.example.org\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/target_known", []byte(knownhosts.Line([]string{"target.example.org"}, target.HostKey)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		toTarget := append(append([]string{"garm-direct"}, base[1:6]...), "ssh", "-F", dir+"/target_config",
			"-o", "IdentityAgent=SSH_AUTH_SOCK", "-o", "IdentityFile=/dev/null", "-o", "UserKnownHostsFile="+dir+"/target_known",
			"-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
			"-o", "PreferredAuthentications=publickey", "-o", "ControlPath=none", "root@target", "true")
		if err := connectCmd(toTarget); err == nil {
			t.Fatal("login to a host without a name was signed")
		}
		waitEnd()
		unnamed := d.Audit.Tail(0, func(e audit.Entry) bool { return e.Event == "sign" && e.HostPublicKey != "" })
		if len(unnamed) == 0 {
			t.Fatal("no audit entry for the host without a name")
		}
		if e := unnamed[len(unnamed)-1]; e.HostHint != "target.example.org" || len(e.Process) == 0 || e.Process[0] != "ssh" ||
			e.Client != "marklar" || e.HostKey != ssh.FingerprintSHA256(target.HostKey) {
			t.Fatalf("audit for the host without a name: %+v", e)
		}
		// ssh and the server explain a failure on standard error.
		stderr := func(cmd func([]string) error, args []string) (string, error) {
			t.Helper()
			f, err := os.Create(dir + "/stderr")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			defer func(old *os.File) { os.Stderr = old }(os.Stderr)
			os.Stderr = f
			err = cmd(args)
			said, _ := os.ReadFile(f.Name())
			return string(said), err
		}
		fails := func(args []string, why string) {
			t.Helper()
			if said, err := stderr(connectCmd, args); err == nil || !strings.Contains(said, why) {
				t.Fatalf("want failure saying %q, got %v saying %q", why, err, said)
			}
		}
		badArgs := append([]string(nil), base...)
		badArgs[2] = dir + "/wrong"
		fails(badArgs, "Permission denied")
		fails(append([]string{"garm-direct", "--existing"}, base[1:]...), "Garm session refused: no matching session for this client")
		other := dir + "/other-known"
		viaFile := append([]string{"garm-direct", "--known-hosts", other}, base[1:]...)
		for i, k := range []ssh.PublicKey{hostSigner.PublicKey(), wrong.PublicKey()} {
			if err := os.WriteFile(other, []byte(knownhosts.Line([]string{addr}, k)+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if i == 1 {
				fails(viaFile, "Host key verification failed")
			} else if err := connectCmd(viaFile); err != nil {
				t.Fatal(err)
			}
			waitEnd()
		}
		t.Setenv("SSH_CONNECTION", "")
		t.Setenv("SHELL", "/bin/sh")
		t.Setenv("SSH_ORIGINAL_COMMAND", `test -S "$SSH_AUTH_SOCK" && ssh-add -l`)
		// A host key ssh has never seen is refused, or saved when asked to.
		// One that changed is refused either way.
		fresh := append([]string{"garm-fresh"}, base[1:]...)
		login := []string{"--agent", "codex", "--host", "garm-fresh", "--client-key", dir + "/id"}
		accept := map[string]func() (string, error){
			"connect": func() (string, error) {
				return stderr(connectCmd, append([]string{"garm-fresh", "--accept-new-host-key"}, base[1:]...))
			},
			"login": func() (string, error) { return stderr(loginCmd, append(login, "--accept-new-host-key")) },
		}
		for name, run := range accept {
			os.Remove(dir + "/fresh")
			fails(fresh, "Host key verification failed")
			if said, err := stderr(loginCmd, login); err == nil || !strings.Contains(said, "Host key verification failed") {
				t.Fatalf("login to an unknown host: %v saying %q", err, said)
			}
			if said, err := run(); err != nil || !strings.Contains(said, "Permanently added") {
				t.Fatalf("%s accepting a new host key: %v saying %q", name, err, said)
			}
			waitEnd()
			if err := connectCmd(fresh); err != nil {
				t.Fatalf("%s did not save the host key: %v", name, err)
			}
			waitEnd()
			if err := os.WriteFile(dir+"/fresh", []byte(knownhosts.Line([]string{addr}, wrong.PublicKey())+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if said, err := run(); err == nil || !strings.Contains(said, "Host key verification failed") {
				t.Fatalf("%s accepted a changed host key: %v saying %q", name, err, said)
			}
			waitEnd()
		}
		if err := loginCmd([]string{"--agent", "codex", "--host", "garm-direct", "--client-key", dir + "/id"}); err != nil {
			t.Fatal(err)
		}
		waitEnd()
		dest := append([]string{"garm-direct", "--client-key", dir + "/id", "--name", "sign", "--", "ssh"}, args...)
		if err := connectCmd(dest); err != nil {
			t.Fatal(err)
		}
		waitEnd()
		if n := asked.Load(); n != 0 {
			t.Fatalf("personal agent consulted %d times", n)
		}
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
