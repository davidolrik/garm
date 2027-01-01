package sshwire_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"go.olrik.dev/garm/internal/policy"
	"go.olrik.dev/garm/internal/sshwire"
	"go.olrik.dev/garm/internal/testutil"
)

// recorder is a plain agent that keeps what OpenSSH sends it, so the parsers
// are tested on the real thing rather than on blobs built from the spec.
type recorder struct {
	agent.Agent
	mu    sync.Mutex
	signs [][]byte
	binds [][]byte
}

func (r *recorder) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return r.SignWithFlags(key, data, 0)
}
func (r *recorder) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	r.mu.Lock()
	r.signs = append(r.signs, append([]byte(nil), data...))
	r.mu.Unlock()
	return r.Agent.Sign(key, data)
}
func (r *recorder) Extension(t string, c []byte) ([]byte, error) {
	if t != sshwire.SessionBindExt {
		return nil, agent.ErrExtensionUnsupported
	}
	r.mu.Lock()
	r.binds = append(r.binds, append([]byte(nil), c...))
	r.mu.Unlock()
	return nil, nil
}

func startRecorder(t *testing.T, dir string) (*recorder, ssh.PublicKey, string) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	rec := &recorder{Agent: kr}
	sock := filepath.Join(dir, "rec.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { agent.ServeAgent(rec, c); c.Close() }()
		}
	}()
	return rec, signer.PublicKey(), sock
}

func TestOpenSSHUserauthAndSessionBind(t *testing.T) {
	testutil.NeedTools(t, "ssh")
	dir := testutil.ShortTemp(t)
	rec, pub, sock := startRecorder(t, dir)
	srv := testutil.StartSSHD(t, dir, pub)
	args := append(srv.SSHArgs(sock, srv.ClientKnownHosts(t, dir)), "deploy@127.0.0.1", "true")
	if out, err := exec.Command("ssh", args...).CombinedOutput(); err != nil {
		t.Fatalf("ssh: %v\n%s", err, out)
	}
	if len(rec.signs) != 1 {
		t.Fatalf("recorded %d sign requests, want 1", len(rec.signs))
	}
	info := sshwire.Classify(rec.signs[0])
	if info.Kind != policy.KindSSHAuth || info.RemoteUser != "deploy" {
		t.Fatalf("classified as %+v", info)
	}
	if !bytes.Equal(info.PubKey, pub.Marshal()) {
		t.Error("public key in the request is not the key that signed")
	}
	if len(rec.binds) != 1 {
		t.Fatalf("ssh sent %d session-binds, want 1 (OpenSSH 8.9+)", len(rec.binds))
	}
	b, err := sshwire.ParseSessionBind(rec.binds[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.HostKey.Marshal(), srv.HostKey.Marshal()) || b.Forwarding {
		t.Errorf("binding = host %s forwarding %v", ssh.FingerprintSHA256(b.HostKey), b.Forwarding)
	}
	dest, err := sshwire.Resolve(info, []sshwire.Binding{b})
	if err != nil || dest.HostKey == nil || dest.Forwarded {
		t.Fatalf("resolve: %+v, %v", dest, err)
	}

	// Tampering with any part of the real binding must break it.
	for i := range rec.binds[0] {
		bad := append([]byte(nil), rec.binds[0]...)
		bad[i] ^= 0x01
		got, err := sshwire.ParseSessionBind(bad)
		if err != nil {
			continue
		}
		// The only byte that may change without failing is the forwarding
		// flag, which is the client's own claim and not signed.
		if !got.Forwarding || i != len(bad)-1 {
			t.Fatalf("binding still verified after flipping byte %d", i)
		}
	}

	// A binding for one session must not vouch for a request from another.
	other := info
	other.SessionID = append([]byte(nil), info.SessionID...)
	other.SessionID[0] ^= 0xff
	if _, err := sshwire.Resolve(other, []sshwire.Binding{b}); err == nil {
		t.Error("request for a different session resolved against the binding")
	}
	// Two bindings on one connection mean a forwarded agent.
	if d, _ := sshwire.Resolve(sshwire.SignInfo{Kind: policy.KindSSHSig}, []sshwire.Binding{b, b}); !d.Forwarded {
		t.Error("two bindings not treated as forwarding")
	}
}

func TestOpenSSHSig(t *testing.T) {
	testutil.NeedTools(t, "ssh-keygen")
	dir := testutil.ShortTemp(t)
	rec, pub, sock := startRecorder(t, dir)
	pubFile := filepath.Join(dir, "id.pub")
	os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(pub), 0o600)
	msg := filepath.Join(dir, "msg")
	os.WriteFile(msg, []byte("hello"), 0o600)
	for _, ns := range []string{"git", "file"} {
		os.Remove(msg + ".sig")
		cmd := exec.Command("ssh-keygen", "-Y", "sign", "-f", pubFile, "-n", ns, msg)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v\n%s", err, out)
		}
		info := sshwire.Classify(rec.signs[len(rec.signs)-1])
		if info.Kind != policy.KindSSHSig || info.Namespace != ns {
			t.Fatalf("namespace %s classified as %+v", ns, info)
		}
	}
}

func TestClassifyUnknown(t *testing.T) {
	userauth := func(mutate func(*authReq)) []byte {
		r := authReq{SessionID: bytes.Repeat([]byte{7}, 32), Type: 50, User: "git", Service: "ssh-connection",
			Method: "publickey", HasSig: true, Algo: "ssh-ed25519", PubKey: []byte("blob")}
		if mutate != nil {
			mutate(&r)
		}
		return ssh.Marshal(r)
	}
	if k := sshwire.Classify(userauth(nil)).Kind; k != policy.KindSSHAuth {
		t.Fatalf("baseline userauth classified as %s", k)
	}
	cases := map[string][]byte{
		"empty":                   nil,
		"random":                  []byte("please sign this"),
		"wrong message type":      userauth(func(r *authReq) { r.Type = 51 }),
		"wrong service":           userauth(func(r *authReq) { r.Service = "ssh-userauth" }),
		"query without signature": userauth(func(r *authReq) { r.HasSig = false }),
		"other auth method":       userauth(func(r *authReq) { r.Method = "hostbased" }),
		"trailing data":           append(userauth(nil), 0, 0, 0, 1, 'x'),
		"hostbound without host":  userauth(func(r *authReq) { r.Method = "publickey-hostbound-v00@openssh.com" }),
		"sshsig truncated":        []byte("SSHSIG\x00\x00\x00\x03git"),
		"sshsig empty namespace": append([]byte("SSHSIG"), ssh.Marshal(struct {
			A, B, C string
			D       []byte
		}{"", "", "sha512", []byte("h")})...),
		"sshsig odd hash": append([]byte("SSHSIG"), ssh.Marshal(struct {
			A, B, C string
			D       []byte
		}{"git", "", "md5", []byte("h")})...),
		"certificate-like prefix": []byte("\x00\x00\x00\x1cssh-ed25519-cert-v01@openssh.com rest"),
	}
	for name, data := range cases {
		if k := sshwire.Classify(data).Kind; k != policy.KindUnknown {
			t.Errorf("%s: classified as %s, want unknown", name, k)
		}
	}
}

type authReq struct {
	SessionID []byte
	Type      byte
	User      string
	Service   string
	Method    string
	HasSig    bool
	Algo      string
	PubKey    []byte
}
