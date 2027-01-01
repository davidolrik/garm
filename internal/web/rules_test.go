package web

import (
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"go.olrik.dev/garm/internal/policy"
	"go.olrik.dev/garm/internal/store"
)

func TestWebRules(t *testing.T) {
	st := newSite(t)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	user, _ := st.d.Store.AddUser("user", store.RoleUser, -1)
	p := st.enroll(admin)
	other := st.enroll(user)
	const begin = "/api/rules/begin"
	const finish = "/api/rules/finish?id="
	for _, path := range []string{"/rules", begin, finish} {
		method := "POST"
		if path == "/rules" {
			method = "GET"
		}
		if code, _, _ := st.do(method, path, other.cookie, nil); code != 403 {
			t.Fatalf("non-admin %s: %d", path, code)
		}
	}
	if code, b, _ := st.do("GET", "/settings", p.cookie, nil); code != 200 || !strings.Contains(string(b), `href="/rules"`) {
		t.Fatal("missing rules link")
	}
	rule := policy.WebRule{Name: "lab", Owner: "admin", Kind: "ssh-auth", Key: "test-key", Host: "shelly, *.test", Action: "ask", Scope: "session+host", TTL: "5m"}
	prepare := func(action string, index int) (string, string) {
		t.Helper()
		code, b, _ := st.do("POST", begin, p.cookie, map[string]any{"action": action, "index": index, "revision": st.d.Policy().Web.Revision, "rule": rule})
		if code != 200 {
			t.Fatalf("begin: %d %s", code, b)
		}
		id, opts := options(t, b)
		ao, err := virtualwebauthn.ParseAssertionOptions(opts)
		if err != nil {
			t.Fatal(err)
		}
		return id, virtualwebauthn.CreateAssertionResponse(st.rp, p.auth, p.cred, *ao)
	}
	apply := func(id, response string) {
		t.Helper()
		if code, b, _ := st.do("POST", finish+id, p.cookie, response); code != 200 {
			t.Fatalf("save: %d %s", code, b)
		}
	}
	q := policy.Request{Owner: "admin", Kind: "ssh-auth", Key: "test-key", Hosts: []string{"shelly"}}
	if code, _, _ := st.do("POST", begin, p.cookie, map[string]any{"action": "add", "rule": map[string]string{"name": "typo", "kind": "ssh-auth", "owner": "admin", "action": "allow", "hots": "bad"}}); code != 400 {
		t.Fatal("accepted misspelled field")
	}
	id, response := prepare("add", 0)
	stale, staleResponse := prepare("add", 0)
	if st.d.Policy().Evaluate(q).Action != policy.Deny {
		t.Fatal("applied without assertion")
	}
	apply(id, response)
	if code, _, _ := st.do("POST", finish+id, p.cookie, response); code != 410 {
		t.Fatal("replay accepted")
	}
	if code, _, _ := st.do("POST", finish+stale, p.cookie, staleResponse); code != 409 {
		t.Fatalf("stale edit: %d", code)
	}
	if err := st.d.Reload(); err != nil {
		t.Fatal(err)
	}
	if d := st.d.Policy().Evaluate(q); d.Action != policy.Ask || d.GrantTTL != 5*time.Minute || d.GrantScope != "session+host" {
		t.Fatalf("after reload: %+v", d)
	}
	if code, b, _ := st.do("GET", "/rules", p.cookie, nil); code != 200 || !strings.Contains(string(b), "shelly, *.test") || !strings.Contains(string(b), "rule-edit") {
		t.Fatalf("rules page: %d %s", code, b)
	}
	rule = policy.WebRule{Name: "fallback", Owner: "*", Kind: "ssh-auth", Action: "deny"}
	apply(prepare("add", 0))
	apply(prepare("up", 1))
	if st.d.Policy().Evaluate(q).Action != policy.Deny {
		t.Fatal("order not applied")
	}
	rule.Action = "allow"
	apply(prepare("edit", 0))
	if st.d.Policy().Evaluate(q).Action != policy.Allow {
		t.Fatal("edit not applied")
	}
	apply(prepare("remove", 0))
	if st.d.Policy().Evaluate(q).Action != policy.Ask {
		t.Fatal("removal not applied")
	}
}
