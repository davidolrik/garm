// Package testutil has helpers shared by tests: a throwaway in-process SSH
// server that the real OpenSSH client can log in to.
package testutil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

type SSHD struct {
	Addr    string
	Port    string
	HostKey ssh.PublicKey
	Signer  ssh.Signer

	mu     sync.Mutex
	logins []string // "user fingerprint" per successful login
}

// StartSSHD serves on 127.0.0.1 and accepts the given public keys for any
// user name. "exec" requests run through sh in dir, which is what git needs.
// TCP forwards are connected, so the server also works as a jump host.
func StartSSHD(t testing.TB, dir string, authorized ...ssh.PublicKey) *SSHD {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s := &SSHD{HostKey: signer.PublicKey(), Signer: signer}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for _, a := range authorized {
				if bytes.Equal(a.Marshal(), key.Marshal()) {
					return &ssh.Permissions{Extensions: map[string]string{"fp": ssh.FingerprintSHA256(key)}}, nil
				}
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s.Addr = ln.Addr().String()
	_, s.Port, _ = net.SplitHostPort(s.Addr)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg, dir)
		}
	}()
	return s
}

func (s *SSHD) Logins() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.logins...)
}

func (s *SSHD) serve(c net.Conn, cfg *ssh.ServerConfig, dir string) {
	defer c.Close()
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.logins = append(s.logins, conn.User()+" "+conn.Permissions.Extensions["fp"])
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() == "direct-tcpip" {
			go jump(nc)
			continue
		}
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range creqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				var p struct{ Cmd string }
				ssh.Unmarshal(req.Payload, &p)
				req.Reply(true, nil)
				cmd := exec.Command("sh", "-c", p.Cmd)
				cmd.Dir = dir
				cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
				in, _ := cmd.StdinPipe()
				go func() { io.Copy(in, ch); in.Close() }()
				code := 0
				if err := cmd.Run(); err != nil {
					code = 1
				}
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{uint32(code)}))
				return
			}
		}()
	}
}

// jump connects a forwarded channel to its destination, which is all a
// ProxyJump through this server needs.
func jump(nc ssh.NewChannel) {
	var dest struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if ssh.Unmarshal(nc.ExtraData(), &dest) != nil {
		nc.Reject(ssh.ConnectionFailed, "bad destination")
		return
	}
	c, err := net.Dial("tcp", net.JoinHostPort(dest.Host, fmt.Sprint(dest.Port)))
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer c.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	go func() { io.Copy(ch, c); ch.Close() }()
	io.Copy(c, ch)
}

// ClientKnownHosts writes a known_hosts file the ssh client can use to
// verify this server, and returns its path.
func (s *SSHD) ClientKnownHosts(t testing.TB, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "client_known_hosts")
	line := fmt.Sprintf("[127.0.0.1]:%s %s", s.Port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.HostKey))))
	if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// SSHArgs are options that make the real ssh client use only the agent at
// sock and only this test's known_hosts.
func (s *SSHD) SSHArgs(sock, knownHosts string) []string {
	return []string{"-F", "/dev/null", "-p", s.Port,
		"-o", "IdentityAgent=" + sock, "-o", "IdentityFile=/dev/null",
		"-o", "UserKnownHostsFile=" + knownHosts, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
		"-o", "PreferredAuthentications=publickey", "-o", "ControlMaster=no", "-o", "ControlPath=none",
		"-o", "ConnectTimeout=10"}
}

// ShortTemp makes a temp dir with a short path: Unix socket paths are
// limited to about 100 bytes, which t.TempDir() can exceed.
func ShortTemp(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "garm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// NeedTools skips the test when a required program is missing.
func NeedTools(t testing.TB, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := exec.LookPath(n); err != nil {
			t.Skipf("%s not installed", n)
		}
	}
}
