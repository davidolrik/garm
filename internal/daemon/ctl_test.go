package daemon_test

import (
	"strings"
	"testing"

	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/store"
)

// An agent runs under its user's UID, so on the control socket it looks
// exactly like the user. Anything that would widen its own access must
// therefore need the user's tap, not just the UID.
func TestAgentCannotWidenItsOwnAccess(t *testing.T) {
	e := start(t, gitPolicy, "agent-hosts")
	e.cfg.Web.Origin = "https://garm.test"
	// Approvals for control commands use the global ask timeout.
	if err := writeFile(e.dir+"/etc/policy.toml", "[defaults]\nask_timeout = \"1s\"\n"); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Reload(); err != nil {
		t.Fatal(err)
	}
	david, _ := e.d.Store.UserByName("david")
	e.d.DemoteCallers()
	try := func(req control.Request) (*control.Response, error) {
		return control.Call(e.cfg.ControlSocket(), req, nil)
	}

	// No passkey yet: there is nobody to ask, so the answer is no. (An agent
	// must not be able to enrol the very first passkey either.)
	if _, err := try(control.Request{Cmd: "web.enroll"}); err == nil || !strings.Contains(err.Error(), "passkey") {
		t.Fatalf("enrolment link issued without approval: %v", err)
	}

	if err := e.d.Store.AddPasskey(david.ID, "phone", []byte("cred"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	gated := []control.Request{
		{Cmd: "web.enroll"},
		{Cmd: "passkeys.remove", ID: 1},
		{Cmd: "keys.remove", Name: "agent-hosts"},
		{Cmd: "user.add", Name: "mallory", Admin: true},
		{Cmd: "user.remove", Name: "david"},
	}
	// Silence and an explicit deny both refuse, and nothing changes.
	for _, answer := range []string{"deny", ""} {
		e.phone.set(answer)
		for _, req := range gated {
			if req.Cmd == "user.remove" {
				continue // refused earlier: david is the last admin
			}
			before := e.phone.count()
			if _, err := try(req); err == nil {
				t.Fatalf("%s went through with answer %q", req.Cmd, answer)
			}
			if e.phone.count() != before+1 {
				t.Fatalf("%s did not ask the phone", req.Cmd)
			}
		}
	}
	if p := e.phone.seen[0]; p.Type != "admin" || p.Owner != "david" || p.CanGrant() {
		t.Errorf("admin approval request: %+v", p)
	}
	if _, err := e.d.Store.UserByName("mallory"); err == nil {
		t.Fatal("user was created despite the denial")
	}
	if keys, _ := e.d.Store.Keys(david.ID); len(keys) != 1 {
		t.Fatal("key was removed despite the denial")
	}
	if pks, _ := e.d.Store.Passkeys(david.ID); len(pks) != 1 {
		t.Fatal("passkey was removed despite the denial")
	}

	// With the tap, it works.
	e.phone.set("once")
	r, err := try(control.Request{Cmd: "web.enroll"})
	if err != nil || !strings.HasPrefix(r.URL, "https://garm.test/enroll/") {
		t.Fatalf("approved enrolment: %v %+v", err, r)
	}

	// Things that cannot widen access stay un-gated.
	before := e.phone.count()
	for _, req := range []control.Request{{Cmd: "session.new", Name: "s1"}, {Cmd: "session.list"},
		{Cmd: "keys.list"}, {Cmd: "keys.new", Name: "fresh"}, {Cmd: "session.revoke", Name: "s1"}, {Cmd: "reload"}} {
		if _, err := try(req); err != nil {
			t.Errorf("%s: %v", req.Cmd, err)
		}
	}
	if e.phone.count() != before {
		t.Error("a harmless command asked the phone")
	}

	// A plain user is not an admin and cannot act for others.
	if _, err := e.d.Store.AddUser("erik", store.RoleUser, -1); err != nil {
		t.Fatal(err)
	}
	for _, req := range []control.Request{{Cmd: "session.new", Name: "x", User: "erik"}, {Cmd: "web.enroll", User: "erik"},
		{Cmd: "passkeys.list", User: "erik"}} {
		if _, err := try(req); err == nil {
			t.Errorf("%s for another user went through", req.Cmd)
		}
	}
}

func TestSessionCreationCanNeedApproval(t *testing.T) {
	e := start(t, gitPolicy, "agent-hosts")
	if err := writeFile(e.dir+"/etc/policy.toml", "[defaults]\nsession_create = \"ask\"\nask_timeout = \"1s\"\n"); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Reload(); err != nil {
		t.Fatal(err)
	}
	david, _ := e.d.Store.UserByName("david")
	e.d.Store.AddPasskey(david.ID, "phone", []byte("cred"), []byte("{}"))
	e.d.DemoteCallers()
	if _, err := control.Call(e.cfg.ControlSocket(), control.Request{Cmd: "session.new", Name: "sneaky"}, nil); err == nil {
		t.Fatal("session created without the approval the policy demands")
	}
	e.phone.set("once")
	if _, err := control.Call(e.cfg.ControlSocket(), control.Request{Cmd: "session.new", Name: "ok"}, nil); err != nil {
		t.Fatal(err)
	}
}
