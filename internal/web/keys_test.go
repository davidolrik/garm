package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"html"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/store"
)

func TestWebSSHKeys(t *testing.T) {
	st := newSite(t)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	user, _ := st.d.Store.AddUser("user", store.RoleUser, -1)
	a, p := st.enroll(admin), st.enroll(user)
	const begin = "/api/keys/begin"
	const finish = "/api/keys/finish?id="
	create := map[string]any{"action": "new", "name": "deploy", "owner": "user"}
	for _, path := range []string{"/keys?owner=admin", begin} {
		method := "GET"
		if path == begin {
			method = "POST"
		}
		if code, _, _ := st.do(method, path, p.cookie, map[string]string{"action": "new", "owner": "admin", "name": "bad"}); code != 403 {
			t.Fatalf("cross-owner %s: %d", path, code)
		}
	}
	if code, b, _ := st.do("GET", "/settings", p.cookie, nil); code != 200 || !strings.Contains(string(b), `href="/keys"`) {
		t.Fatal("missing keys link")
	}
	prepare := func(phone *phone, body any) (string, json.RawMessage) {
		t.Helper()
		code, b, _ := st.do("POST", begin, phone.cookie, body)
		if code != 200 {
			t.Fatalf("begin: %d %s", code, b)
		}
		id, opts := options(t, b)
		ao, err := virtualwebauthn.ParseAssertionOptions(opts)
		if err != nil {
			t.Fatal(err)
		}
		return id, json.RawMessage(virtualwebauthn.CreateAssertionResponse(st.rp, phone.auth, phone.cred, *ao))
	}
	apply := func(phone *phone, id string, assertion json.RawMessage, data []byte, want int) {
		t.Helper()
		code, b, _ := st.do("POST", finish+id, phone.cookie, map[string]any{"assertion": assertion, "key": data})
		if code != want || strings.Contains(string(b), "PRIVATE KEY") {
			t.Fatalf("finish: got %d, want %d", code, want)
		}
	}
	id, assertion := prepare(p, create)
	if _, err := st.d.Store.KeyByName(user.ID, "deploy"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("key created before confirmation")
	}
	apply(p, id, assertion, nil, 200)
	apply(p, id, assertion, nil, 410)
	k, err := st.d.Store.KeyByName(user.ID, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	for _, phone := range []*phone{a, p} {
		code, b, _ := st.do("GET", "/keys?owner=user", phone.cookie, nil)
		page := html.UnescapeString(string(b))
		if code != 200 || !strings.Contains(page, k.PublicKey) || !strings.Contains(page, k.Fingerprint) || strings.Contains(page, "PRIVATE KEY") {
			t.Fatalf("wrong key page: %d", code)
		}
	}
	if code, _, _ := st.do("POST", begin, p.cookie, create); code != 409 {
		t.Fatal("allowed duplicate")
	}
	remove := map[string]any{"action": "remove", "owner": "user", "name": "deploy", "fingerprint": k.Fingerprint}
	stale, old := prepare(a, remove)
	id, assertion = prepare(p, remove)
	apply(p, id, assertion, nil, 200)
	if _, err := st.d.Keys.Signer("user", "deploy"); err == nil {
		t.Fatal("private key remains")
	}
	id, assertion = prepare(a, create)
	apply(a, id, assertion, nil, 200)
	apply(a, stale, old, nil, 409)
	if _, err := st.d.Store.KeyByName(user.ID, "deploy"); err != nil {
		t.Fatal("stale removal deleted replacement")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "test")
	data := pem.EncodeToMemory(block)
	digest := sha256.Sum256(data)
	imp := map[string]any{"action": "import", "name": "existing", "digest": digest[:]}
	id, assertion = prepare(p, imp)
	apply(p, id, assertion, append(data, ' '), 409)
	id, assertion = prepare(p, imp)
	apply(p, id, assertion, data, 200)
	want, _ := ssh.NewPublicKey(pub)
	got, err := st.d.Store.KeyByName(user.ID, "existing")
	if err != nil || got.Fingerprint != ssh.FingerprintSHA256(want) {
		t.Fatal("import fingerprint mismatch")
	}
}
