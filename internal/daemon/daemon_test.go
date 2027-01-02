package daemon_test

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"go.olrik.dev/garm/internal/approval"
	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/config"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/daemon"
	"go.olrik.dev/garm/internal/sshwire"
	"go.olrik.dev/garm/internal/store"
	"go.olrik.dev/garm/internal/testutil"
)

// fakePhone stands in for the person with the phone: it answers every new
// request the way the test scripted, or stays silent.
type fakePhone struct {
	b      *approval.Broker
	mu     sync.Mutex
	answer string // "once", "grant", "deny" or "" for silence
	seen   []approval.Pending
}

func (f *fakePhone) Notify(p approval.Pending) {
	f.mu.Lock()
	f.seen = append(f.seen, p)
	a := f.answer
	f.mu.Unlock()
	if a != "" {
		f.b.Resolve(p.ID, "david", "", a)
	}
}
func (f *fakePhone) Clear(approval.Pending) {}
func (f *fakePhone) set(a string) {
	f.mu.Lock()
	f.answer = a
	f.mu.Unlock()
}
func (f *fakePhone) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

type env struct {
	t     *testing.T
	dir   string
	cfg   *config.Config
	d     *daemon.Daemon
	phone *fakePhone
	keys  map[string]ssh.PublicKey
}

func (e *env) call(req control.Request) *control.Response {
	e.t.Helper()
	r, err := control.Call(e.cfg.ControlSocket(), req, nil)
	if err != nil {
		e.t.Fatalf("%s: %v", req.Cmd, err)
	}
	return r
}

// start runs a daemon whose only user is "david", mapped to the account
// running the tests. policy is david's own rule file.
func start(t *testing.T, policy string, keyNames ...string) *env {
	t.Helper()
	dir := testutil.ShortTemp(t)
	cfg := &config.Config{StateDir: dir + "/state", RuntimeDir: dir + "/run", PolicyDir: dir + "/etc",
		KnownHosts: dir + "/etc/known_hosts"}
	os.MkdirAll(dir+"/etc/users", 0o700)
	if err := os.WriteFile(dir+"/etc/users/david.toml", []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := daemon.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Store.AddUser("david", store.RoleAdmin, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Shutdown)
	e := &env{t: t, dir: dir, cfg: cfg, d: d, phone: &fakePhone{b: d.Broker}, keys: map[string]ssh.PublicKey{}}
	d.Broker.SetNotifier(e.phone)
	for _, n := range keyNames {
		r := e.call(control.Request{Cmd: "keys.new", Name: n})
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Keys[0].PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		e.keys[n] = pk
	}
	return e
}

func (e *env) session(name, ttl string, keys ...string) string {
	return e.call(control.Request{Cmd: "session.new", Name: name, TTL: ttl, Keys: keys}).Socket
}

// trust tells Garm the name its policy should know the test server by.
func (e *env) trust(name string, srv *testutil.SSHD) {
	line := name + " " + string(ssh.MarshalAuthorizedKey(srv.HostKey))
	f, _ := os.OpenFile(e.cfg.KnownHosts, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	f.WriteString(line)
	f.Close()
	if err := e.d.Reload(); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) ssh(srv *testutil.SSHD, sock, user string) error {
	args := append(srv.SSHArgs(sock, srv.ClientKnownHosts(e.t, e.dir)), user+"@127.0.0.1", "true")
	out, err := exec.Command("ssh", args...).CombinedOutput()
	if err != nil {
		e.t.Logf("ssh %s: %v: %s", user, err, strings.TrimSpace(string(out)))
	}
	return err
}

// last returns the newest sign entry in the audit log.
func (e *env) last() audit.Entry {
	e.t.Helper()
	all := e.d.Audit.Tail(0, func(a audit.Entry) bool { return a.Event == "sign" })
	if len(all) == 0 {
		e.t.Fatal("no sign entries in the audit log")
	}
	return all[len(all)-1]
}

func (e *env) expect(decision, by string) audit.Entry {
	e.t.Helper()
	a := e.last()
	if a.Decision != decision || a.DecidedBy != by {
		e.t.Fatalf("audit: %s by %s (%s), want %s by %s", a.Decision, a.DecidedBy, a.Detail, decision, by)
	}
	return a
}

const gitPolicy = `
[defaults]
ask_timeout = "1s"

[[rule]]
name = "forgejo"
kind = "ssh-auth"
host = "git.test"
remote_user = "git"
key = "agent-forgejo"
action = "allow"

[[rule]]
name = "commit-as-agent"
kind = "sshsig"
namespace = "git"
key = "agent-signing"
action = "allow"

[[rule]]
name = "homelab"
kind = "ssh-auth"
host = "lab.test"
key = "agent-hosts"
action = "ask"
grant = { scope = "session+host", ttl = "10m" }

[[rule]]
name = "anything-else"
kind = "ssh-auth"
key = "agent-hosts"
action = "ask"
`

func TestSSHAllowDenyAndAudit(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	e := start(t, gitPolicy, "agent-forgejo", "agent-hosts")
	srv := testutil.StartSSHD(t, e.dir, e.keys["agent-forgejo"])
	e.trust("git.test", srv)
	sock := e.session("claude", "1h", "agent-forgejo")

	if err := e.ssh(srv, sock, "git"); err != nil {
		t.Fatal("git@git.test should be allowed by policy")
	}
	a := e.expect("allow", "policy")
	if a.Host != "git.test" || a.RemoteUser != "git" || a.Key != "agent-forgejo" || a.Kind != "ssh-auth" ||
		a.Rule != "forgejo" || a.Session != "claude" || a.User != "david" || !strings.HasPrefix(a.KeyFP, "SHA256:") {
		t.Errorf("audit entry is missing context: %+v", a)
	}
	if len(a.Process) == 0 || a.Process[0] != "ssh" {
		t.Errorf("process chain = %v, want it to start with ssh", a.Process)
	}

	// Same key, same host, another remote user: no rule, so no signature.
	if err := e.ssh(srv, sock, "root"); err == nil {
		t.Fatal("root@git.test was let through")
	}
	e.expect("deny", "policy")
	if n := len(srv.Logins()); n != 1 {
		t.Errorf("server saw %d logins, want 1", n)
	}
	if e.phone.count() != 0 {
		t.Error("an allow/deny decision reached the phone")
	}
}

func TestSessionSeesOnlyItsKeys(t *testing.T) {
	e := start(t, gitPolicy, "agent-forgejo", "agent-hosts")
	conn, err := net.Dial("unix", e.session("one", "1h", "agent-hosts"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := agent.NewClient(conn)
	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Comment != "agent-hosts" {
		t.Fatalf("session lists %v, want only agent-hosts", keys)
	}
	// Asking for a key outside the session fails even though it exists.
	if _, err := c.Sign(e.keys["agent-forgejo"], []byte("x")); err == nil {
		t.Fatal("signed with a key the session may not use")
	}
}

func TestAskApproveDenyTimeout(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	e := start(t, gitPolicy, "agent-hosts")
	srv := testutil.StartSSHD(t, e.dir, e.keys["agent-hosts"])
	e.trust("other.test", srv)
	sock := e.session("claude", "1h")

	e.phone.set("once")
	if err := e.ssh(srv, sock, "root"); err != nil {
		t.Fatal("approved request did not go through")
	}
	a := e.expect("allow", "passkey")
	if a.Approver != "david" || a.Rule != "anything-else" {
		t.Errorf("audit: %+v", a)
	}
	p := e.phone.seen[0]
	if p.Host != "other.test" || p.RemoteUser != "root" || p.Key != "agent-hosts" || p.Session != "claude" ||
		p.CanGrant() || len(p.Nonce) != 16 {
		t.Errorf("pending request lacks context: %+v", p)
	}

	// "once" means once: the next identical request asks again.
	e.phone.set("deny")
	if err := e.ssh(srv, sock, "root"); err == nil {
		t.Fatal("denied request went through")
	}
	e.expect("deny", "passkey")
	if e.phone.count() != 2 {
		t.Fatalf("phone saw %d requests, want 2", e.phone.count())
	}

	// Silence is a deny.
	e.phone.set("")
	began := time.Now()
	if err := e.ssh(srv, sock, "root"); err == nil {
		t.Fatal("unanswered request went through")
	}
	e.expect("deny", "timeout")
	if d := time.Since(began); d < 900*time.Millisecond || d > 5*time.Second {
		t.Errorf("timeout took %s, want about 1s", d)
	}
	if len(e.d.Broker.List("")) != 0 {
		t.Error("timed-out request is still pending")
	}
}

func TestGrantScopeAndRevoke(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	e := start(t, gitPolicy, "agent-hosts")
	lab := testutil.StartSSHD(t, e.dir, e.keys["agent-hosts"])
	lab2 := testutil.StartSSHD(t, e.dir, e.keys["agent-hosts"])
	e.trust("lab.test", lab)
	e.trust("lab.test", lab2) // a second machine under the same name pattern
	sock := e.session("claude", "1h")

	e.phone.set("grant")
	if err := e.ssh(lab, sock, "root"); err != nil {
		t.Fatal("approved request did not go through")
	}
	e.expect("allow", "passkey")
	if !e.phone.seen[0].CanGrant() {
		t.Fatal("rule with a grant did not offer one")
	}

	// The grant answers the next request to the same host without the phone.
	e.phone.set("")
	if err := e.ssh(lab, sock, "root"); err != nil {
		t.Fatal("granted request did not go through")
	}
	e.expect("allow", "grant")
	if e.phone.count() != 1 {
		t.Fatalf("phone saw %d requests, want 1", e.phone.count())
	}

	// session+host: a different host key under the same rule asks again.
	if err := e.ssh(lab2, sock, "root"); err == nil {
		t.Fatal("grant for one host covered another host")
	}
	e.expect("deny", "timeout")

	// Another session does not inherit the grant.
	sock2 := e.session("other", "1h")
	if err := e.ssh(lab, sock2, "root"); err == nil {
		t.Fatal("grant leaked into another session")
	}

	list := e.call(control.Request{Cmd: "session.list"})
	var grants int
	for _, s := range list.Sessions {
		grants += len(s.Grants)
	}
	if grants != 1 {
		t.Errorf("session list shows %d grants, want 1", grants)
	}

	// Kill switch: socket gone, grant gone.
	e.call(control.Request{Cmd: "session.revoke", Name: "claude"})
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Error("socket still exists after revoke")
	}
	if err := e.ssh(lab, sock, "root"); err == nil {
		t.Fatal("revoked session still works")
	}
	sock = e.session("claude", "1h")
	if err := e.ssh(lab, sock, "root"); err == nil {
		t.Fatal("a new session of the same name inherited the old grant")
	}
}

func TestRevokeDeniesPending(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	e := start(t, strings.Replace(gitPolicy, `"1s"`, `"30s"`, 1), "agent-hosts")
	srv := testutil.StartSSHD(t, e.dir, e.keys["agent-hosts"])
	sock := e.session("claude", "1h")
	done := make(chan error, 1)
	go func() { done <- e.ssh(srv, sock, "root") }()
	for i := 0; e.phone.count() == 0; i++ {
		if i > 100 {
			t.Fatal("request never reached the phone")
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.call(control.Request{Cmd: "session.revoke", All: true})
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("pending request succeeded after revoke")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pending request still blocked after revoke")
	}
	if a := e.last(); a.Decision != "deny" || a.DecidedBy != "revoked" {
		t.Errorf("audit: %s by %s", a.Decision, a.DecidedBy)
	}
}

func TestIdenticalRequestsCollapse(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	e := start(t, strings.Replace(gitPolicy, `"1s"`, `"3s"`, 1), "agent-hosts")
	srv := testutil.StartSSHD(t, e.dir, e.keys["agent-hosts"])
	sock := e.session("looper", "1h")
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); e.ssh(srv, sock, "root") }()
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	for {
		l := e.d.Broker.List("david")
		if len(l) == 1 && l[0].Count == 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending list = %d entries (%+v), want 1 entry with count 5", len(l), l)
		}
		time.Sleep(20 * time.Millisecond)
	}
	wg.Wait()
	if e.phone.count() != 1 {
		t.Fatalf("a looping agent caused %d notifications, want 1", e.phone.count())
	}
}

func TestExpiredSessionSocket(t *testing.T) {
	e := start(t, gitPolicy, "agent-hosts")
	sock := e.session("brief", "1s")
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(1500 * time.Millisecond)
	if _, err := net.Dial("unix", sock); err == nil {
		t.Fatal("connected to an expired session's socket")
	}
	// A connection opened before expiry is cut off too.
	if _, err := agent.NewClient(conn).List(); err == nil {
		t.Fatal("connection opened before expiry still answers")
	}
	if n := len(e.call(control.Request{Cmd: "session.list"}).Sessions); n != 0 {
		t.Fatalf("%d sessions listed after expiry", n)
	}
}

func TestKeyManagementRefusedOnSessionSocket(t *testing.T) {
	e := start(t, gitPolicy, "agent-hosts")
	conn, err := net.Dial("unix", e.session("claude", "1h"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := agent.NewClient(conn)
	_, priv, _ := newKey()
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err == nil {
		t.Error("ADD_IDENTITY accepted")
	}
	if err := c.Remove(e.keys["agent-hosts"]); err == nil {
		t.Error("REMOVE_IDENTITY accepted")
	}
	if err := c.RemoveAll(); err == nil {
		t.Error("REMOVE_ALL accepted")
	}
	if err := c.Lock([]byte("x")); err == nil {
		t.Error("LOCK accepted")
	}
	if err := c.Unlock([]byte("x")); err == nil {
		t.Error("UNLOCK accepted")
	}
	keys, _ := c.List()
	if len(keys) != 1 {
		t.Errorf("key list changed: %d keys", len(keys))
	}
}

func TestUnknownSignDataDenied(t *testing.T) {
	// Even a rule that allows everything it can name does not cover data
	// Garm cannot classify.
	e := start(t, "[[rule]]\nkey = \"*\"\naction = \"allow\"\n", "agent-hosts")
	conn, err := net.Dial("unix", e.session("claude", "1h"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := agent.NewClient(conn).Sign(e.keys["agent-hosts"], []byte("arbitrary bytes to sign")); err == nil {
		t.Fatal("unknown data was signed")
	}
	if a := e.expect("deny", "policy"); a.Kind != "unknown" {
		t.Errorf("kind = %s", a.Kind)
	}
}

// userauth builds the blob ssh asks an agent to sign.
func userauth(sid []byte, user string, key ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		SessionID []byte
		Type      byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
	}{sid, 50, user, "ssh-connection", "publickey", true, key.Type(), key.Marshal()})
}

func bind(t *testing.T, host ssh.Signer, sid []byte, forwarding bool) []byte {
	sig, err := host.Sign(nil, sid)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{host.PublicKey().Marshal(), sid, ssh.Marshal(sig), forwarding})
}

func TestHostBindingForgeryAndForwarding(t *testing.T) {
	e := start(t, gitPolicy, "agent-forgejo")
	srv := testutil.StartSSHD(t, e.dir)
	e.trust("git.test", srv)
	sock := e.session("claude", "1h")
	key := e.keys["agent-forgejo"]
	sid := bytes.Repeat([]byte{0x42}, 32)
	dial := func() agent.ExtendedAgent {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return agent.NewClient(conn)
	}

	// Honest: bound to git.test, allowed.
	c := dial()
	if _, err := c.Extension("session-bind@openssh.com", bind(t, srv.Signer, sid, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sign(key, userauth(sid, "git", key)); err != nil {
		t.Fatal("bound request to git.test was refused")
	}

	// No binding: the client only claims a destination, so the host rule
	// does not match.
	c = dial()
	if _, err := c.Sign(key, userauth(sid, "git", key)); err == nil {
		t.Fatal("unbound request matched a host rule")
	}

	// A binding whose signature was made by another key: refused, and the
	// connection is not trusted afterwards.
	_, _, evil := newKey()
	forged := ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{srv.HostKey.Marshal(), sid, func() []byte { s, _ := evil.Sign(nil, sid); return ssh.Marshal(s) }(), false})
	c = dial()
	if _, err := c.Extension("session-bind@openssh.com", forged); err == nil {
		t.Fatal("forged session-bind accepted")
	}
	if _, err := c.Sign(key, userauth(sid, "git", key)); err == nil {
		t.Fatal("signed after a forged session-bind")
	}

	// A real binding replayed for a different SSH session.
	c = dial()
	c.Extension("session-bind@openssh.com", bind(t, srv.Signer, sid, false))
	if _, err := c.Sign(key, userauth(bytes.Repeat([]byte{0x43}, 32), "git", key)); err == nil {
		t.Fatal("binding for one session vouched for another")
	}

	// Forwarded agent use is refused by default.
	c = dial()
	c.Extension("session-bind@openssh.com", bind(t, srv.Signer, sid, true))
	if _, err := c.Sign(key, userauth(sid, "git", key)); err == nil {
		t.Fatal("forwarded use was allowed")
	}
	if a := e.last(); !a.Forwarded || a.Decision != "deny" {
		t.Errorf("audit: %+v", a)
	}

	// A request naming a different key than the one asked to sign.
	c = dial()
	c.Extension("session-bind@openssh.com", bind(t, srv.Signer, sid, false))
	if _, err := c.Sign(key, userauth(sid, "git", evil.PublicKey())); err == nil {
		t.Fatal("signed a request that names another key")
	}
}

func TestGitEndToEnd(t *testing.T) {
	testutil.NeedTools(t, "ssh", "ssh-keygen", "git")
	e := start(t, gitPolicy, "agent-forgejo", "agent-signing")
	srv := testutil.StartSSHD(t, e.dir, e.keys["agent-forgejo"])
	e.trust("git.test", srv)
	sock := e.session("claude", "1h")

	home := filepath.Join(e.dir, "home")
	os.MkdirAll(home, 0o700)
	signPub := filepath.Join(home, "signing.pub")
	os.WriteFile(signPub, ssh.MarshalAuthorizedKey(e.keys["agent-signing"]), 0o600)
	allowed := filepath.Join(home, "allowed_signers")
	os.WriteFile(allowed, append([]byte("agent@garm.test "), ssh.MarshalAuthorizedKey(e.keys["agent-signing"])...), 0o600)
	sshCmd := "ssh " + strings.Join(srv.SSHArgs(sock, srv.ClientKnownHosts(t, e.dir)), " ")
	git := func(dir string, args ...string) (string, error) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "SSH_AUTH_SOCK=" + sock,
			"GIT_SSH_COMMAND=" + sshCmd, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=Agent", "GIT_AUTHOR_EMAIL=agent@garm.test",
			"GIT_COMMITTER_NAME=Agent", "GIT_COMMITTER_EMAIL=agent@garm.test"}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(dir string, args ...string) string {
		t.Helper()
		out, err := git(dir, args...)
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}

	must(e.dir, "init", "-q", "--bare", "-b", "main", "origin.git")
	work := filepath.Join(e.dir, "work")
	must(e.dir, "init", "-q", "-b", "main", work)
	for _, kv := range [][2]string{{"gpg.format", "ssh"}, {"user.signingkey", signPub},
		{"gpg.ssh.allowedSignersFile", allowed}, {"commit.gpgsign", "true"}} {
		must(work, "config", kv[0], kv[1])
	}
	os.WriteFile(filepath.Join(work, "README"), []byte("hello\n"), 0o600)
	must(work, "add", "README")

	// Commit signing through the agent socket.
	must(work, "commit", "-q", "-m", "signed by the agent key")
	e.expect("allow", "policy")
	if a := e.last(); a.Kind != "sshsig" || a.Namespace != "git" || a.Key != "agent-signing" {
		t.Errorf("audit for commit signing: %+v", a)
	}
	if out, err := git(work, "verify-commit", "HEAD"); err != nil {
		t.Fatalf("signature does not verify: %s", out)
	}

	// Push and clone over SSH through the agent socket.
	url := "ssh://git@127.0.0.1:" + srv.Port + filepath.Join(e.dir, "origin.git")
	must(work, "push", "-q", url, "main")
	if a := e.expect("allow", "policy"); a.Kind != "ssh-auth" || a.Host != "git.test" || a.Key != "agent-forgejo" {
		t.Errorf("audit for push: %+v", a)
	}
	must(e.dir, "clone", "-q", url, filepath.Join(e.dir, "clone"))
	if b, _ := os.ReadFile(filepath.Join(e.dir, "clone", "README")); string(b) != "hello\n" {
		t.Fatal("clone does not contain the pushed commit")
	}

	// The signing key must not double as a login key: no rule lets it.
	if out, err := git(work, "push", "-q", strings.Replace(url, "git@", "root@", 1), "main"); err == nil {
		t.Fatalf("push as root went through: %s", out)
	}
}

func TestDryRunAndControlAccess(t *testing.T) {
	e := start(t, gitPolicy, "agent-forgejo", "agent-hosts")
	e.session("claude", "1h")
	check := func(req control.Request, want string) {
		t.Helper()
		req.Cmd, req.Session = "test", "claude"
		if got := e.call(req).Test.Action; got != want {
			t.Errorf("test %+v = %s, want %s", req, got, want)
		}
	}
	check(control.Request{Kind: "ssh-auth", Host: "git.test", RemoteUser: "git", Key: "agent-forgejo"}, "allow")
	check(control.Request{Kind: "ssh-auth", Host: "lab.test", RemoteUser: "root", Key: "agent-hosts"}, "ask")
	check(control.Request{Kind: "ssh-auth", Host: "git.test", RemoteUser: "git", Key: "agent-hosts"}, "ask")
	check(control.Request{Kind: "sshsig", Namespace: "git", Key: "agent-forgejo"}, "deny")

	// A broken policy must not replace the working one.
	os.WriteFile(e.dir+"/etc/users/david.toml", []byte("[[rule]]\nhots = \"x\"\naction = \"allow\"\n"), 0o600)
	if _, err := control.Call(e.cfg.ControlSocket(), control.Request{Cmd: "reload"}, nil); err == nil {
		t.Fatal("reload accepted a policy with a misspelled field")
	}
	check(control.Request{Kind: "ssh-auth", Host: "git.test", RemoteUser: "git", Key: "agent-forgejo"}, "allow")

	// Bad names never reach the filesystem.
	for _, n := range []string{"../x", "a/b", "", ".hidden", strings.Repeat("a", 80)} {
		if _, err := control.Call(e.cfg.ControlSocket(), control.Request{Cmd: "session.new", Name: n}, nil); err == nil {
			t.Errorf("session name %q accepted", n)
		}
		if _, err := control.Call(e.cfg.ControlSocket(), control.Request{Cmd: "keys.new", Name: n}, nil); err == nil {
			t.Errorf("key name %q accepted", n)
		}
	}
}

func TestSessionsSurviveRestart(t *testing.T) {
	e := start(t, gitPolicy, "agent-hosts")
	sock := e.session("claude", "1h")
	e.d.Shutdown()
	d, err := daemon.New(e.cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal("session socket did not come back after a restart")
	}
	defer conn.Close()
	if keys, err := agent.NewClient(conn).List(); err != nil || len(keys) != 1 {
		t.Fatalf("restored session lists %d keys, err %v", len(keys), err)
	}
}

func TestKeyFilesArePrivate(t *testing.T) {
	e := start(t, gitPolicy, "agent-hosts")
	err := filepath.Walk(e.cfg.StateDir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 && !info.IsDir() {
			t.Errorf("%s is mode %o", p, perm)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(e.cfg.StateDir, "keys")); st.Mode().Perm() != 0o700 {
		t.Errorf("key directory is mode %o", st.Mode().Perm())
	}
}

func TestManagedHostPolicy(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	e := start(t, gitPolicy, "agent-forgejo")
	srv := testutil.StartSSHD(t, e.dir, e.keys["agent-forgejo"])
	sock := e.session("test", "1h")
	add := control.Request{Cmd: "hosts.add", Host: "git.test", Data: srv.HostKey.Marshal()}
	remove := control.Request{Cmd: "hosts.remove", Host: "git.test", Data: []byte(ssh.FingerprintSHA256(srv.HostKey))}
	refuse := func(req control.Request) {
		t.Helper()
		if _, err := control.Call(e.cfg.ControlSocket(), req, nil); err == nil {
			t.Fatalf("unexpectedly accepted %s", req.Cmd)
		}
	}
	e.call(add)
	refuse(add)
	stale := remove
	stale.Data = []byte(ssh.FingerprintSHA256(e.keys["agent-forgejo"]))
	refuse(stale)
	if err := e.ssh(srv, sock, "git"); err != nil {
		t.Fatal("trusted host didn't match")
	}
	e.call(remove)
	if err := e.ssh(srv, sock, "git"); err == nil {
		t.Fatal("removed host still matched")
	}
	e.trust("git.test", srv)
	refuse(add)
	refuse(remove)
	if err := e.ssh(srv, sock, "git"); err != nil {
		t.Fatal("static entry lost")
	}
	e.d.DemoteCallers()
	add.Host = "lab.test"
	refuse(add)
	if len(e.call(control.Request{Cmd: "hosts.list"}).Hosts) != 1 {
		t.Fatal("unapproved host added")
	}
}

func TestPendingApprovalCannotSignWithReplacementKey(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	e := start(t, strings.Replace(gitPolicy, `"1s"`, `"30s"`, 1), "agent-hosts")
	srv := testutil.StartSSHD(t, e.dir, e.keys["agent-hosts"])
	sock := e.session("claude", "1h")
	done := make(chan error, 1)
	go func() { done <- e.ssh(srv, sock, "root") }()
	for i := 0; e.phone.count() == 0; i++ {
		if i > 100 {
			t.Fatal("request never reached the phone")
		}
		time.Sleep(50 * time.Millisecond)
	}
	pending := e.d.Broker.List("david")
	if len(pending) != 1 {
		t.Fatal("expected pending signature")
	}
	e.call(control.Request{Cmd: "keys.remove", Name: "agent-hosts"})
	e.call(control.Request{Cmd: "keys.new", Name: "agent-hosts"})
	if _, err := e.d.Broker.Resolve(pending[0].ID, "david", "", "once"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("signed with replacement key")
	}
	if a := e.expect("deny", "error"); a.Detail != "key changed during signing" {
		t.Errorf("unexpected audit: %+v", a)
	}
}

func TestUnknownHostKeyIsRecorded(t *testing.T) {
	e := start(t, gitPolicy, "agent-forgejo")
	srv := testutil.StartSSHD(t, e.dir)
	sock := e.session("claude", "1h")
	key := e.keys["agent-forgejo"]
	sid := bytes.Repeat([]byte{0x42}, 32)
	sign := func() error {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		c := agent.NewClient(conn)
		if _, err := c.Extension("session-bind@openssh.com", bind(t, srv.Signer, sid, false)); err != nil {
			t.Fatal(err)
		}
		_, err = c.Sign(key, userauth(sid, "git", key))
		return err
	}

	// A host that proved its key but has no name: the log keeps the whole
	// key, so an admin can give it a name later without reaching the host.
	if sign() == nil {
		t.Fatal("request to an unnamed host was signed")
	}
	fp := ssh.FingerprintSHA256(srv.HostKey)
	want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.HostKey)))
	if a := e.last(); a.Host != "unknown host "+fp || a.HostKey != fp || a.HostPublicKey != want {
		t.Fatalf("audit for an unnamed host: %+v", a)
	}

	// A named host needs no key in the log.
	e.trust("git.test", srv)
	if err := sign(); err != nil {
		t.Fatal("request to a named host was refused")
	}
	if a := e.last(); a.Host != "git.test" || a.HostPublicKey != "" {
		t.Fatalf("audit for a named host: %+v", a)
	}
}

func TestClientContextIsOnlyAHint(t *testing.T) {
	e := start(t, gitPolicy, "agent-forgejo")
	srv := testutil.StartSSHD(t, e.dir)
	sock := e.session("claude", "1h")
	key := e.keys["agent-forgejo"]
	sid := bytes.Repeat([]byte{0x42}, 32)
	said := sshwire.ClientContext{Host: "git.test", Process: []string{"claimed"}, Cwd: "/claimed"}.Marshal()
	sign := func(forwarded bool, context []byte) error {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		c := agent.NewClient(conn)
		if context != nil {
			if _, err := c.Extension(sshwire.ClientContextExt, context); err != nil {
				t.Fatal("client context refused:", err)
			}
		}
		if _, err := c.Extension("session-bind@openssh.com", bind(t, srv.Signer, sid, forwarded)); err != nil {
			t.Fatal(err)
		}
		_, err = c.Sign(key, userauth(sid, "git", key))
		return err
	}

	// The client names the host a rule would allow. Saying so changes nothing:
	// the request is still refused, and the name is only noted for the admin.
	// On a local socket the daemon sees the process itself and keeps its own view.
	if sign(false, said) == nil {
		t.Fatal("a claimed host name matched a host rule")
	}
	if a := e.last(); a.HostHint != "git.test" || !strings.HasPrefix(a.Host, "unknown host ") || slices.Contains(a.Process, "claimed") {
		t.Fatalf("audit with a client context: %+v", a)
	}

	// No context, no hint. A forwarded request comes from another machine than
	// the one that named the host, so its hint is dropped.
	sign(false, nil)
	if a := e.last(); a.HostHint != "" {
		t.Errorf("hint without a context: %q", a.HostHint)
	}
	sign(true, said)
	if a := e.last(); a.HostHint != "" || !a.Forwarded {
		t.Errorf("forwarded request kept the hint: %+v", a)
	}

	// A named host needs no hint, and a context that does not parse is
	// refused without ending the connection's standing.
	e.trust("git.test", srv)
	if err := sign(false, said); err != nil {
		t.Fatal("request to a named host was refused")
	}
	if a := e.last(); a.HostHint != "" {
		t.Errorf("hint for a named host: %q", a.HostHint)
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := agent.NewClient(conn)
	if _, err := c.Extension(sshwire.ClientContextExt, []byte("not json")); err == nil {
		t.Error("malformed client context accepted")
	}
	c.Extension("session-bind@openssh.com", bind(t, srv.Signer, sid, false))
	if _, err := c.Sign(key, userauth(sid, "git", key)); err != nil {
		t.Error("a malformed client context poisoned the connection")
	}
}
