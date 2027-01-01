package policy

import (
	"os"
	"testing"
)

func TestWebRulePrecedence(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(dir+"/users", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/policy.toml", []byte(`[[rule]]
final=true
remote_user="root"
action="deny"
[[rule]]
action="deny"
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/users/djo.toml", []byte(`[[rule]]
remote_user="git"
action="ask"
`), 0600); err != nil {
		t.Fatal(err)
	}
	base, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	rule := WebRule{Name: "lab", Owner: "djo", Action: Allow, Kind: KindSSHAuth, Host: "shelly"}
	p, err := base.WithWeb(WebRules{Rules: []WebRule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		owner, user string
		want        Action
	}{{"djo", "root", Deny}, {"djo", "git", Ask}, {"djo", "djo", Allow}, {"other", "djo", Deny}} {
		q := Request{Owner: c.owner, RemoteUser: c.user, Kind: KindSSHAuth, Hosts: []string{"shelly"}}
		if got := p.Evaluate(q).Action; got != c.want {
			t.Errorf("%+v got %s", c, got)
		}
	}
	for _, bad := range []WebRule{
		{Name: "bad", Owner: "*", Action: Allow, Kind: KindSSHAuth, Host: "["},
		{Name: "bad", Owner: "*", Action: Ask, Kind: KindSSHAuth, Scope: "session", TTL: "-1h"},
		{Name: "bad", Owner: "*", Action: Ask, Kind: KindSSHAuth, Approvers: "group:missing"},
		{Name: "bad", Action: Allow, Kind: KindSSHAuth},
	} {
		if _, err := base.WithWeb(WebRules{Rules: []WebRule{bad}}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
