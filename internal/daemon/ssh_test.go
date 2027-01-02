package daemon_test

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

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
	// Everything a stock OpenSSH client sends: a command on a session channel
	// creates the Garm session, Unix socket forwards carry the agent protocol.
	run := func(c *ssh.Client, cmd string) (*ssh.Session, string, error) {
		t.Helper()
		sess, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := sess.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = sess.Start(cmd); err != nil {
			return sess, "", err
		}
		line, err := bufio.NewReader(out).ReadString('\n')
		return sess, line, err
	}
	forward := func(c *ssh.Client, path string) (ssh.Channel, error) {
		ch, reqs, err := c.OpenChannel("direct-streamlocal@openssh.com", ssh.Marshal(struct {
			Path, Reserved string
			Port           uint32
		}{Path: path}))
		if err == nil {
			go ssh.DiscardRequests(reqs)
		}
		return ch, err
	}
	shell, err := dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if shell.Shell() == nil {
		t.Fatal("shell accepted")
	}
	if _, err := forward(dial(), control.SSHAgentPath); err == nil {
		t.Fatal("agent forward accepted before a session")
	}
	for _, cmd := range []string{"true", "session", "session --name test --bogus", "session --name test extra"} {
		if _, line, err := run(dial(), cmd); err == nil {
			t.Fatalf("command %q answered %q", cmd, line)
		}
	}
	if phone.count() != 0 {
		t.Fatal("invalid command reached approval")
	}
	if _, line, err := run(dial(), "session --name test"); err == nil {
		t.Fatalf("denied session answered %q", line)
	}
	phone.set("once")
	c := dial()
	if _, line, err := run(c, "session --name test"); err != nil || line != control.SSHReady+"\n" {
		t.Fatalf("session command %q %v", line, err)
	}
	if phone.count() != 2 {
		t.Fatal("session creation bypassed approval")
	}
	ss := d.SessionInfos(0)
	if len(ss) != 1 || ss[0].Owner != "david" || ss[0].Client != "marklar" || ss[0].Socket != "" {
		t.Fatalf("bad session %+v", ss)
	}
	for _, kind := range []string{"session", "direct-tcpip", "garm-agent"} {
		if _, _, err := c.OpenChannel(kind, nil); err == nil {
			t.Fatalf("accepted %s", kind)
		}
	}
	if _, err := forward(c, "/run/garm/control.sock"); err == nil {
		t.Fatal("forward to another socket accepted")
	}
	if ok, _, _ := c.SendRequest("tcpip-forward", true, nil); ok {
		t.Fatal("allowed forwarding")
	}
	if ok, _, err := c.SendRequest("keepalive@openssh.com", true, nil); ok || err != nil {
		t.Fatalf("keepalive %t %v", ok, err)
	}
	for range 2 {
		ch, err := forward(c, control.SSHAgentPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = agent.NewClient(ch).List(); err != nil {
			t.Fatal(err)
		}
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
