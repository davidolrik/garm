package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"

	"go.olrik.dev/garm/internal/store"
)

func TestManageOwnPasskeys(t *testing.T) {
	st := newSite(t)
	u, _ := st.d.Store.AddUser("user", store.RoleUser, -1)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	p := st.enroll(u)
	other := st.enroll(admin)
	const begin = "/api/passkeys/begin"
	const finish = "/api/passkeys/finish?id="
	keys := func() []store.Passkey {
		t.Helper()
		list, err := st.d.Store.Passkeys(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	target := keys()[0]
	req := func(action string) map[string]any {
		return map[string]any{"action": action, "id": target.ID, "version": passkeyVersion(target), "name": "Laptop"}
	}
	if code, _, _ := st.do("GET", "/passkeys", "", nil); code != 303 {
		t.Fatal("anonymous access")
	}
	if code, b, _ := st.do("GET", "/passkeys", p.cookie, nil); code != 200 || !strings.Contains(string(b), passkeyVersion(target)) || strings.Contains(string(b), "passkey-remove") {
		t.Fatalf("single credential page: %d %s", code, b)
	}
	if code, _, _ := st.do("POST", begin, other.cookie, req("rename")); code != 409 {
		t.Fatal("admin could rename another user's credential")
	}
	if code, _, _ := st.do("POST", begin, p.cookie, req("remove")); code != 409 {
		t.Fatal("last credential removable")
	}
	prepare := func(action string, device *phone) (string, string) {
		t.Helper()
		code, b, _ := st.do("POST", begin, p.cookie, req(action))
		if code != 200 {
			t.Fatalf("begin %d %s", code, b)
		}
		id, opts := options(t, b)
		ao, err := virtualwebauthn.ParseAssertionOptions(opts)
		if err != nil {
			t.Fatal(err)
		}
		return id, virtualwebauthn.CreateAssertionResponse(st.rp, device.auth, device.cred, *ao)
	}
	apply := func(id, response string) string {
		t.Helper()
		code, b, _ := st.do("POST", finish+id, p.cookie, response)
		if code != 200 {
			t.Fatalf("finish %d %s", code, b)
		}
		var result struct{ Link string }
		if err := json.Unmarshal(b, &result); err != nil {
			t.Fatal(err)
		}
		return result.Link
	}
	id, response := prepare("rename", p)
	if keys()[0].Name == "Laptop" {
		t.Fatal("renamed without confirmation")
	}
	apply(id, response)
	if code, _, _ := st.do("POST", finish+id, p.cookie, response); code != 410 {
		t.Fatal("replayed rename")
	}
	if keys()[0].Name != "Laptop" {
		t.Fatal("rename failed")
	}
	if code, _, _ := st.do("POST", begin, p.cookie, req("rename")); code != 409 {
		t.Fatal("stale edit accepted")
	}
	target = keys()[0]
	link := apply(prepare("enroll", p))
	second := st.enrollWithLink(u, link)
	if len(keys()) != 2 {
		t.Fatal("second credential not saved")
	}
	unused := apply(prepare("enroll", p))
	id, response = prepare("remove", p)
	if code, _, _ := st.do("POST", finish+id, p.cookie, response); code != 401 {
		t.Fatalf("credential approved its own removal: %d", code)
	}
	apply(prepare("remove", second))
	remaining := keys()
	if len(remaining) != 1 || remaining[0].ID == target.ID {
		t.Fatal("wrong credential removed")
	}
	for _, device := range []*phone{p, second} {
		if code, _, _ := st.do("GET", "/passkeys", device.cookie, nil); code != 303 {
			t.Fatal("session survived removal")
		}
	}
	if code, _, _ := st.do("GET", strings.TrimPrefix(unused, origin), "", nil); code != 410 {
		t.Fatal("unused link still active")
	}
	if err := st.d.Store.RemoveWebPasskey(remaining[0]); err == nil {
		t.Fatal("store removed final credential")
	}
}
