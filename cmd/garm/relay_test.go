package main

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh/agent"

	"go.olrik.dev/garm/internal/sshwire"
	"go.olrik.dev/garm/internal/testutil"
)

// upstream is the agent at the far end of the relay. It keeps the order of
// what reaches it.
type upstream struct {
	agent.ExtendedAgent
	extensions bool
	mu         sync.Mutex
	seen       []string
	context    []byte
}

func (u *upstream) note(what string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.seen = append(u.seen, what)
}

func (u *upstream) List() ([]*agent.Key, error) {
	u.note("list")
	return u.ExtendedAgent.List()
}

func (u *upstream) Extension(kind string, contents []byte) ([]byte, error) {
	if !u.extensions {
		return nil, agent.ErrExtensionUnsupported
	}
	u.note(kind)
	u.mu.Lock()
	u.context = contents
	u.mu.Unlock()
	return nil, nil
}

func TestRelay(t *testing.T) {
	dir := testutil.ShortTemp(t)
	serve := func(u *upstream) string {
		path := filepath.Join(dir, "upstream")
		os.Remove(path)
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); agent.ServeAgent(u, c) }()
			}
		}()
		return path
	}
	said := sshwire.ClientContext{Host: "pve01.home.example.org", Process: []string{"ssh", "zsh"}}
	var asked []int
	start := func(upstreamPath string) agent.ExtendedAgent {
		local := filepath.Join(dir, "agent")
		os.Remove(local)
		l, err := net.Listen("unix", local)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go relay(l, upstreamPath, func(pid int) sshwire.ClientContext {
			asked = append(asked, pid)
			return said
		})
		conn, err := net.Dial("unix", local)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return agent.NewClient(conn)
	}

	// The relay describes the requester, this test process, before anything
	// it asks for reaches the agent. The requests themselves pass untouched.
	u := &upstream{ExtendedAgent: agent.NewKeyring().(agent.ExtendedAgent), extensions: true}
	c := start(serve(u))
	for range 2 {
		if _, err := c.List(); err != nil {
			t.Fatal("list through the relay:", err)
		}
	}
	if want := []string{sshwire.ClientContextExt, "list", "list"}; !reflect.DeepEqual(u.seen, want) {
		t.Errorf("upstream saw %q, want %q", u.seen, want)
	}
	if got, err := sshwire.ParseClientContext(u.context); err != nil || !reflect.DeepEqual(got, said) {
		t.Errorf("upstream was told %+v, %v", got, err)
	}
	if !reflect.DeepEqual(asked, []int{os.Getpid()}) {
		t.Errorf("relay described PIDs %v, want this process %d", asked, os.Getpid())
	}

	// A server that does not know the extension refuses it. The agent still works.
	old := &upstream{ExtendedAgent: agent.NewKeyring().(agent.ExtendedAgent)}
	c = start(serve(old))
	if _, err := c.List(); err != nil {
		t.Fatal("list through the relay to a server without the extension:", err)
	}
	if want := []string{"list"}; !reflect.DeepEqual(old.seen, want) {
		t.Errorf("upstream saw %q, want %q", old.seen, want)
	}
}

func TestSSHDestination(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	dir := testutil.ShortTemp(t)
	config := filepath.Join(dir, "config")
	if err := os.WriteFile(config, []byte(`Host pve01
  HostName pve01.home.example.org
Host pinned
  HostName 192.0.2.5
  HostKeyAlias pinned.example.org
`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		// The name ssh resolves, not the alias that was typed.
		{[]string{"ssh", "-F", config, "pve01"}, "pve01.home.example.org"},
		{[]string{"/usr/bin/ssh", "-F", config, "-p", "2200", "root@pve01", "uptime"}, "pve01.home.example.org"},
		// known_hosts files a key under HostKeyAlias when there is one.
		{[]string{"ssh", "-F", config, "pinned"}, "pinned.example.org"},
		{[]string{"ssh", "-F", config, "plain.example.org"}, "plain.example.org"},
		// The jump process ssh starts for ProxyJump connects to the jump host.
		{[]string{"ssh", "-F", config, "-W", "[target.example.org]:22", "pve01"}, "pve01.home.example.org"},
		// Anything that is not ssh has no destination to resolve.
		{[]string{"git", "fetch"}, ""},
		{[]string{"ssh"}, ""},
		{nil, ""},
	} {
		if got := sshDestination(c.args, ""); got != c.want {
			t.Errorf("sshDestination(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}
