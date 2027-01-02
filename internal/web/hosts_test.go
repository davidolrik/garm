package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"html"
	"strconv"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/store"
	"go.olrik.dev/garm/internal/testutil"
)

func TestWebHostKeys(t *testing.T) {
	st := newSite(t)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	user, _ := st.d.Store.AddUser("user", store.RoleUser, -1)
	p := st.enroll(admin)
	other := st.enroll(user)
	srv := testutil.StartSSHD(t, t.TempDir())
	fp := ssh.FingerprintSHA256(srv.HostKey)
	port, _ := strconv.Atoi(srv.Port)
	add := map[string]any{"action": "add", "host": "127.0.0.1", "port": port}
	remove := map[string]any{"action": "remove", "host": "127.0.0.1", "fingerprint": fp}
	const begin = "/api/hosts/begin"
	const finish = "/api/hosts/finish?id="
	for _, path := range []string{"/hosts", begin, finish} {
		method := "POST"
		if path == "/hosts" {
			method = "GET"
		}
		if code, _, _ := st.do(method, path, other.cookie, add); code != 403 {
			t.Fatalf("non-admin %s: %d", path, code)
		}
	}
	if code, b, _ := st.do("GET", "/settings", p.cookie, nil); code != 200 || !strings.Contains(string(b), `href="/hosts"`) {
		t.Fatal("missing host management link")
	}
	if code, b, _ := st.do("GET", "/hosts", p.cookie, nil); code != 200 || !strings.Contains(string(b), "Fetch host key") {
		t.Fatal("missing host form")
	}
	prepare := func(body any) (string, string) {
		t.Helper()
		code, b, _ := st.do("POST", begin, p.cookie, body)
		if code != 200 || !strings.Contains(string(b), fp) {
			t.Fatalf("begin: %d %s", code, b)
		}
		id, opts := options(t, b)
		ao, err := virtualwebauthn.ParseAssertionOptions(opts)
		if err != nil {
			t.Fatal(err)
		}
		return id, virtualwebauthn.CreateAssertionResponse(st.rp, p.auth, p.cred, *ao)
	}
	id, response := prepare(add)
	wrong, _ := prepare(add)
	if code, _, _ := st.do("POST", finish+wrong, p.cookie, response); code != 401 {
		t.Fatalf("wrong challenge: %d", code)
	}
	if len(st.d.HostInfos()) != 0 {
		t.Fatal("changed before confirmation")
	}
	if code, b, _ := st.do("POST", finish+id, p.cookie, response); code != 200 {
		t.Fatalf("add: %d %s", code, b)
	}
	if code, _, _ := st.do("POST", finish+id, p.cookie, response); code != 410 {
		t.Fatalf("replay: %d", code)
	}
	if code, b, _ := st.do("GET", "/hosts", p.cookie, nil); code != 200 || !strings.Contains(html.UnescapeString(string(b)), fp) || !strings.Contains(string(b), "host-remove") {
		t.Fatalf("list: %s", b)
	}
	replacement := testutil.StartSSHD(t, t.TempDir())
	add["port"], _ = strconv.Atoi(replacement.Port)
	if code, b, _ := st.do("POST", begin, p.cookie, add); code != 409 || !strings.Contains(string(b), "changed") {
		t.Fatalf("replacement: %d %s", code, b)
	}
	id, response = prepare(remove)
	if code, b, _ := st.do("POST", finish+id, p.cookie, response); code != 200 || len(st.d.HostInfos()) != 0 {
		t.Fatalf("remove: %d %s", code, b)
	}
}

func TestTrustHostKeyFromLog(t *testing.T) {
	st := newSite(t)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	user, _ := st.d.Store.AddUser("user", store.RoleUser, -1)
	p, other := st.enroll(admin), st.enroll(user)
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(key)
	fp := ssh.FingerprintSHA256(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	// Both accounts were refused at a host Garm has no name for.
	for _, name := range []string{"admin", "user"} {
		st.d.Audit.Append(audit.Entry{Event: "sign", User: name, Kind: "ssh-auth", Host: "unknown host " + fp, HostKey: fp,
			HostPublicKey: line, Decision: "deny", DecidedBy: "policy"})
	}
	const begin = "/api/hosts/begin"
	button := `data-action="host-trust" data-fp="` + fp + `" data-type="ssh-ed25519" data-host=""`
	logPage := func(cookie string) string {
		_, b, _ := st.do("GET", "/log", cookie, nil)
		return html.UnescapeString(string(b))
	}

	// Admins can name the key straight from the log. Others cannot.
	if !strings.Contains(logPage(p.cookie), button) || !strings.Contains(logPage(p.cookie), `<dialog id="host-trust"`) {
		t.Fatal("admin log lacks the trust button or dialog")
	}
	if b := logPage(other.cookie); strings.Contains(b, "host-trust") {
		t.Fatal("non-admin log offers to trust a host key")
	}
	trust := map[string]any{"action": "trust", "host": "pve01.test", "fingerprint": fp}
	if code, _, _ := st.do("POST", begin, other.cookie, trust); code != 403 {
		t.Fatalf("non-admin trust: %d", code)
	}

	// Only a key the log holds can be trusted this way, and only under a valid name.
	if code, _, _ := st.do("POST", begin, p.cookie, map[string]any{"action": "trust", "host": "pve01.test", "fingerprint": "SHA256:unseen"}); code != 409 {
		t.Errorf("trusting a key the log does not hold: %d", code)
	}
	if code, _, _ := st.do("POST", begin, p.cookie, map[string]any{"action": "trust", "host": "not a host", "fingerprint": fp}); code != 400 {
		t.Errorf("trusting under an invalid name: %d", code)
	}

	// Nothing changes until the passkey confirms this exact key and name.
	code, b, _ := st.do("POST", begin, p.cookie, trust)
	if code != 200 || !strings.Contains(string(b), fp) || !strings.Contains(string(b), "ssh-ed25519") {
		t.Fatalf("begin: %d %s", code, b)
	}
	if len(st.d.HostInfos()) != 0 {
		t.Fatal("trusted before confirmation")
	}
	id, opts := options(t, b)
	ao, err := virtualwebauthn.ParseAssertionOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	if code, b, _ := st.do("POST", "/api/hosts/finish?id="+id, p.cookie, virtualwebauthn.CreateAssertionResponse(st.rp, p.auth, p.cred, *ao)); code != 200 {
		t.Fatalf("finish: %d %s", code, b)
	}
	if hosts := st.d.HostInfos(); len(hosts) != 1 || hosts[0].Host != "pve01.test" || hosts[0].Fingerprint != fp || !hosts[0].Managed {
		t.Fatalf("trusted hosts: %+v", hosts)
	}

	// A key that has a name is no longer offered, and the same name is refused.
	if strings.Contains(logPage(p.cookie), button) {
		t.Error("log still offers a key that is trusted")
	}
	if code, _, _ := st.do("POST", begin, p.cookie, trust); code != 409 {
		t.Errorf("trusting the same key and name twice: %d", code)
	}

	// When the client said which host it was connecting to, the dialog starts
	// from that name and the log shows it as the client's word.
	hinted, _, _ := ed25519.GenerateKey(rand.Reader)
	hintedPub, _ := ssh.NewPublicKey(hinted)
	hintedFP := ssh.FingerprintSHA256(hintedPub)
	st.d.Audit.Append(audit.Entry{Event: "sign", User: "admin", Host: "unknown host " + hintedFP, HostKey: hintedFP, HostHint: "zero.test",
		HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hintedPub))), Decision: "deny", DecidedBy: "policy"})
	page := logPage(p.cookie)
	for _, want := range []string{
		`data-action="host-trust" data-fp="` + hintedFP + `" data-type="ssh-ed25519" data-host="zero.test"`,
		`client says zero.test`, `<p class="meta" id="trust-hint" hidden>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("log page lacks %s", want)
		}
	}

	// An entry whose key does not match its fingerprint is not usable.
	other2, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _ := ssh.NewPublicKey(other2)
	st.d.Audit.Append(audit.Entry{Event: "sign", User: "admin", Host: "unknown host SHA256:forged", HostKey: "SHA256:forged",
		HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub2))), Decision: "deny", DecidedBy: "policy"})
	if code, _, _ := st.do("POST", begin, p.cookie, map[string]any{"action": "trust", "host": "forged.test", "fingerprint": "SHA256:forged"}); code != 409 {
		t.Errorf("trusting a key that does not match its fingerprint: %d", code)
	}
}
