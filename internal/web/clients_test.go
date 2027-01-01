package web

import (
	"crypto/ed25519"
	"crypto/rand"

	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/policy"
	"go.olrik.dev/garm/internal/store"
)

func TestWebClients(t *testing.T) {
	st := newSite(t)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	owner, _ := st.d.Store.AddUser("david", store.RoleUser, -1)
	a, p := st.enroll(admin), st.enroll(owner)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(pub)
	fp := ssh.FingerprintSHA256(key)
	const begin = "/api/clients/begin"
	const finish = "/api/clients/finish?id="
	add := map[string]string{"action": "add", "owner": "david", "name": "marklar", "publicKey": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " original comment"}
	if code, _, _ := st.do("POST", begin, p.cookie, add); code != 403 {
		t.Fatal("non-admin could register")
	}
	if code, b, _ := st.do("GET", "/users", a.cookie, nil); code != 200 || !strings.Contains(string(b), "Local UID on Garm server") {
		t.Fatal("missing UID explanation")
	}
	apply := func(body map[string]string, want int) {
		t.Helper()
		code, b, _ := st.do("POST", begin, a.cookie, body)
		if code != 200 || !strings.Contains(string(b), fp) {
			t.Fatalf("begin: %d %s", code, b)
		}
		if list, _ := st.d.Store.Clients(owner.ID); len(list) != want {
			t.Fatal("changed before confirmation")
		}
		id, opts := options(t, b)
		ao, err := virtualwebauthn.ParseAssertionOptions(opts)
		if err != nil {
			t.Fatal(err)
		}
		response := virtualwebauthn.CreateAssertionResponse(st.rp, a.auth, a.cred, *ao)
		if code, b, _ = st.do("POST", finish+id, a.cookie, response); code != 200 {
			t.Fatalf("finish: %d %s", code, b)
		}
		if code, _, _ := st.do("POST", finish+id, a.cookie, response); code != 410 {
			t.Fatal("replayed client change")
		}
	}
	apply(add, 0)
	if code, _, _ := st.do("POST", begin, a.cookie, add); code != 409 {
		t.Fatal("duplicate accepted")
	}
	for _, path := range []string{"/clients", "/rules"} {
		if code, b, _ := st.do("GET", path, a.cookie, nil); code != 200 || !strings.Contains(string(b), "marklar") {
			t.Fatalf("%s: %d", path, code)
		}
	}
	set := policy.WebRules{Rules: []policy.WebRule{{Name: "trusted", Owner: "david", Client: "marklar", Kind: "ssh-auth", Action: "allow"}}}
	if err := st.d.SaveRules(set, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"", "shelly", "marklar"} {
		dec := st.d.Policy().Evaluate(policy.Request{Owner: "david", Session: "marklar", Client: client, Kind: "ssh-auth"})
		if (dec.Action == policy.Allow) != (client == "marklar") {
			t.Fatalf("unexpected match for %q", client)
		}
	}
	apply(map[string]string{"action": "remove", "owner": "david", "name": "marklar", "fingerprint": fp}, 1)
	if list, _ := st.d.Store.Clients(0); len(list) != 0 {
		t.Fatal("registration remains")
	}
}
