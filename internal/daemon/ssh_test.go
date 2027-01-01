package daemon_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/config"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/daemon"
	"go.olrik.dev/garm/internal/store"
	"go.olrik.dev/garm/internal/testutil"
)

func TestEmbeddedSSH(t *testing.T) {
	dir := testutil.ShortTemp(t)
	cfg := &config.Config{StateDir: dir + "/state", RuntimeDir: dir + "/run", PolicyDir: dir, KnownHosts: dir + "/known_hosts", SSH: config.SSH{Listen: "127.0.0.1:0"}}
	if err := os.WriteFile(dir+"/policy.toml", []byte("[defaults]\nsession_create='ask'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := daemon.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()
	addr, pin := d.SSHInfo()
	u, err := d.Store.AddUser("david", store.RoleAdmin, -1)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Store.AddPasskey(u.ID, "test", []byte("test"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	phone := &fakePhone{b: d.Broker, answer: "deny"}
	d.Broker.SetNotifier(phone)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	if err = d.ChangeClient(u, "marklar", fp, false, "admin"); err != nil {
		t.Fatal(err)
	}
	dial := func() *ssh.Client {
		t.Helper()
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "someone-else", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != pin {
				return fmt.Errorf("host key mismatch")
			}
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	if _, err := dial().NewSession(); err == nil {
		t.Fatal("shell channel accepted")
	}
	start := func(c *ssh.Client, want bool) {
		t.Helper()
		payload, _ := json.Marshal(control.SSHSession{Name: "test"})
		ok, msg, err := c.SendRequest(control.SSHSessionRequest, true, payload)
		if err != nil || ok != want {
			t.Fatalf("session request %t %s %v", ok, msg, err)
		}
	}
	start(dial(), false)
	phone.set("once")
	c := dial()
	start(c, true)
	if phone.count() != 2 {
		t.Fatal("session creation bypassed approval")
	}
	ss := d.SessionInfos(0)
	if len(ss) != 1 || ss[0].Owner != "david" || ss[0].Client != "marklar" || ss[0].Socket != "" {
		t.Fatalf("bad session %+v", ss)
	}
	for _, kind := range []string{"session", "direct-tcpip", "direct-streamlocal@openssh.com"} {
		if _, _, err := c.OpenChannel(kind, nil); err == nil {
			t.Fatalf("accepted %s", kind)
		}
	}
	if ok, _, _ := c.SendRequest("tcpip-forward", true, nil); ok {
		t.Fatal("allowed forwarding")
	}
	if err = d.ChangeClient(u, "marklar", fp, true, "admin"); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { c.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("client removal left SSH connection open")
	}
	if len(d.SessionInfos(0)) != 0 {
		t.Fatal("session survived revocation")
	}
}
