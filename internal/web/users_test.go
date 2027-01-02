package web

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"go.olrik.dev/garm/internal/store"
)

func TestWebUsers(t *testing.T) {
	st := newSite(t)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	user, _ := st.d.Store.AddUser("other", store.RoleUser, -1)
	a, p := st.enroll(admin), st.enroll(user)
	const begin = "/api/users/begin"
	const finish = "/api/users/finish?id="
	for _, path := range []string{"/users", begin, finish} {
		method := "POST"
		if path == "/users" {
			method = "GET"
		}
		if code, _, _ := st.do(method, path, p.cookie, nil); code != 403 {
			t.Fatalf("non-admin %s: %d", path, code)
		}
	}
	if code, b, _ := st.do("GET", "/settings", a.cookie, nil); code != 200 || !strings.Contains(string(b), `href="/users"`) {
		t.Fatal("missing users link")
	}
	prepare := func(body any) (string, string) {
		t.Helper()
		code, b, _ := st.do("POST", begin, a.cookie, body)
		if code != 200 {
			t.Fatalf("begin: %d %s", code, b)
		}
		id, opts := options(t, b)
		ao, err := virtualwebauthn.ParseAssertionOptions(opts)
		if err != nil {
			t.Fatal(err)
		}
		return id, virtualwebauthn.CreateAssertionResponse(st.rp, a.auth, a.cred, *ao)
	}
	apply := func(id, response string) string {
		t.Helper()
		code, b, _ := st.do("POST", finish+id, a.cookie, response)
		if code != 200 {
			t.Fatalf("finish: %d %s", code, b)
		}
		var result struct{ Link string }
		if err := json.Unmarshal(b, &result); err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(result.Link, origin+"/enroll/")
	}
	id, assertion := prepare(map[string]any{"action": "add", "name": "new", "role": "user", "uid": 12345})
	if _, err := st.d.Store.UserByName("new"); err == nil {
		t.Fatal("created without approval")
	}
	token := apply(id, assertion)
	if code, _, _ := st.do("POST", finish+id, a.cookie, assertion); code != 410 {
		t.Fatal("replayed creation")
	}
	u, err := st.d.Store.PeekEnrollToken(token)
	if err != nil || u.UID != 12345 || u.Name != "new" || u.Admin() {
		t.Fatalf("new account: %+v %v", u, err)
	}
	if code, b, _ := st.do("GET", "/users", a.cookie, nil); code != 200 || !strings.Contains(string(b), userVersion(u)) || strings.Contains(string(b), token) {
		t.Fatalf("users page: %d %s", code, b)
	}
	next := apply(prepare(map[string]any{"action": "invite", "name": "new", "version": userVersion(u)}))
	if _, err := st.d.Store.PeekEnrollToken(token); err == nil {
		t.Fatal("old invite still usable")
	}
	if _, err := st.d.Store.PeekEnrollToken(next); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := st.do("POST", begin, a.cookie, map[string]any{"action": "add", "name": "duplicate", "role": "user", "uid": 12345}); code != 409 {
		t.Fatal("duplicate UID accepted")
	}
	if code, _, _ := st.do("POST", begin, a.cookie, map[string]any{"action": "remove", "name": "admin", "version": userVersion(admin)}); code != 403 {
		t.Fatal("self-removal accepted")
	}
	if _, err := st.d.ChangeUser("edit", admin, "user", -1, store.Profile{}, "admin"); err == nil {
		t.Fatal("last admin demoted")
	}
	if _, err := st.d.ChangeUser("invite", user, "", -1, store.Profile{}, "admin"); err == nil {
		t.Fatal("issued first invite for enrolled account")
	}
	_, socket, err := st.d.NewSession(u, "work", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stale, response := prepare(map[string]any{"action": "remove", "name": "new", "version": userVersion(u)})
	apply(prepare(map[string]any{"action": "edit", "name": "new", "version": userVersion(u), "role": "admin", "uid": nil}))
	if _, err := st.d.Store.PeekEnrollToken(next); err == nil {
		t.Fatal("invitation survived promotion")
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatal("UID change left socket open")
	}
	if code, _, _ := st.do("POST", finish+stale, a.cookie, response); code != 409 {
		t.Fatal("stale removal accepted")
	}
	u, err = st.d.Store.UserByName("new")
	if err != nil || !u.Admin() || u.UID != -1 {
		t.Fatal("edit not applied")
	}
	if _, err := st.d.CreateKey(u, "deploy", false, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	_, socket, err = st.d.NewSession(u, "again", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	apply(prepare(map[string]any{"action": "remove", "name": "new", "version": userVersion(u)}))
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatal("deleted user's socket remains")
	}
	if _, err := st.d.Store.UserByName("new"); err == nil {
		t.Fatal("deleted user remains")
	}
	if _, err := st.d.Keys.Signer("new", "deploy"); err == nil {
		t.Fatal("private key remains")
	}
}
