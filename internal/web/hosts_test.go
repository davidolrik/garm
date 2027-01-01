package web

import (
	"html"
	"strconv"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	"golang.org/x/crypto/ssh"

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
