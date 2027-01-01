package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The policy from the design brief, split the way Garm stores it: one global
// file and one file per user.
const globalTOML = `
[defaults]
action = "deny"
ask_timeout = "90s"

[groups]
leads = ["anna", "bo"]

# nobody signs as root on production, whatever their own rules say
[[rule]]
name = "no-root-prod"
final = true
kind = "ssh-auth"
host = "prod-*"
remote_user = "root"
action = "deny"

# a default users may override: unknown ssh logins need a lead
[[rule]]
name = "leads-approve"
kind = "ssh-auth"
action = "ask"
approvers = ["group:leads"]
`

const davidTOML = `
[[rule]]
kind = "ssh-auth"
host = "git.olrik.dk"
remote_user = "git"
key = "agent-forgejo"
action = "allow"

[[rule]]
kind = "sshsig"
namespace = "git"
key = "agent-signing"
action = "allow"

[[rule]]
name = "sign-as-me"
kind = "sshsig"
namespace = "git"
key = "david-signing"
action = "ask"
grant = { scope = "session", ttl = "15m" }

[[rule]]
name = "homelab"
kind = "ssh-auth"
host = ["*.olrik.it", "p-pve0?"]
key = "agent-hosts"
action = "ask"
grant = { scope = "session+host", ttl = "30m" }

[[rule]]
name = "anything-else"
kind = "ssh-auth"
key = "agent-*"
action = "ask"
grant = { scope = "once" }
`

func load(t *testing.T, global string, users map[string]string) *Policy {
	t.Helper()
	dir := t.TempDir()
	if global != "" {
		os.WriteFile(filepath.Join(dir, "policy.toml"), []byte(global), 0o600)
	}
	os.MkdirAll(filepath.Join(dir, "users"), 0o700)
	for n, body := range users {
		os.WriteFile(filepath.Join(dir, "users", n+".toml"), []byte(body), 0o600)
	}
	p, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEvaluate(t *testing.T) {
	p := load(t, globalTOML, map[string]string{"david": davidTOML})
	auth := func(key, host, user string) Request {
		r := Request{Owner: "david", Session: "claude", Kind: KindSSHAuth, Key: key, RemoteUser: user}
		if host != "" {
			r.Hosts = []string{host}
		}
		return r
	}
	sig := func(key, ns string) Request {
		return Request{Owner: "david", Session: "claude", Kind: KindSSHSig, Key: key, Namespace: ns}
	}
	fwd := auth("agent-forgejo", "git.olrik.dk", "git")
	fwd.Forwarded = true
	other := auth("agent-forgejo", "git.olrik.dk", "git")
	other.Owner = "erik"

	tests := []struct {
		name  string
		req   Request
		want  Action
		rule  string
		scope string
		ttl   time.Duration
	}{
		{"git over ssh is allowed", auth("agent-forgejo", "git.olrik.dk", "git"), Allow, "david#1", "", 0},
		{"same key, other remote user falls through to ask", auth("agent-forgejo", "git.olrik.dk", "root"), Ask, "anything-else", ScopeOnce, 0},
		{"commit as agent", sig("agent-signing", "git"), Allow, "david#2", "", 0},
		{"commit as me asks, remembers per session", sig("david-signing", "git"), Ask, "sign-as-me", ScopeSession, 15 * time.Minute},
		{"signing in another namespace is denied", sig("agent-signing", "file"), Deny, "", "", 0},
		{"homelab glob", auth("agent-hosts", "nas.olrik.it", "root"), Ask, "homelab", ScopeSessionHost, 30 * time.Minute},
		{"homelab ? glob", auth("agent-hosts", "p-pve03", "root"), Ask, "homelab", ScopeSessionHost, 30 * time.Minute},
		{"? matches exactly one character", auth("agent-hosts", "p-pve010", "root"), Ask, "anything-else", ScopeOnce, 0},
		{"unverified host never matches a host rule", auth("agent-forgejo", "", "git"), Ask, "anything-else", ScopeOnce, 0},
		{"final global rule beats the user's rules", auth("agent-hosts", "prod-db1", "root"), Deny, "no-root-prod", "", 0},
		{"final rule is specific", auth("agent-hosts", "prod-db1", "deploy"), Ask, "anything-else", ScopeOnce, 0},
		{"global default applies after user rules", auth("david-signing", "example.com", "x"), Ask, "leads-approve", ScopeOnce, 0},
		{"unknown data is denied without an explicit rule", Request{Owner: "david", Kind: KindUnknown, Key: "agent-forgejo"}, Deny, "", "", 0},
		{"forwarded agent use is denied by default", fwd, Deny, "", "", 0},
		{"a user's rules do not apply to anyone else", other, Ask, "leads-approve", ScopeOnce, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Evaluate(tc.req)
			if d.Action != tc.want {
				t.Fatalf("action = %s (%s), want %s", d.Action, d.Reason, tc.want)
			}
			if got := d.Rule.Label(); got != tc.rule {
				t.Errorf("rule = %q, want %q", got, tc.rule)
			}
			if d.GrantScope != tc.scope || d.GrantTTL != tc.ttl {
				t.Errorf("grant = %q/%s, want %q/%s", d.GrantScope, d.GrantTTL, tc.scope, tc.ttl)
			}
			if tc.want == Ask && d.AskTimeout != 90*time.Second {
				t.Errorf("ask timeout = %s", d.AskTimeout)
			}
		})
	}

	d := p.Evaluate(auth("david-signing", "example.com", "x"))
	if strings.Join(d.Approvers, ",") != "anna,bo" {
		t.Errorf("approvers = %v, want the leads group", d.Approvers)
	}
}

func TestForwardedOptIn(t *testing.T) {
	p := load(t, "", map[string]string{"david": `
[[rule]]
kind = "ssh-auth"
host = "jump"
forwarded = true
action = "ask"
[[rule]]
kind = "ssh-auth"
action = "allow"
`})
	q := Request{Owner: "david", Kind: KindSSHAuth, Hosts: []string{"jump"}, Forwarded: true}
	if d := p.Evaluate(q); d.Action != Ask {
		t.Fatalf("forwarded + opt-in rule: %s", d.Action)
	}
	q.Hosts = []string{"elsewhere"}
	if d := p.Evaluate(q); d.Action != Deny {
		t.Fatalf("forwarded request matched a rule that did not opt in: %s", d.Action)
	}
}

func TestEmptyPolicyDenies(t *testing.T) {
	p := load(t, "", nil)
	if d := p.Evaluate(Request{Owner: "x", Kind: KindSSHAuth, Key: "k"}); d.Action != Deny {
		t.Fatalf("empty policy: %s", d.Action)
	}
}

func TestRuleIDChangesWithContent(t *testing.T) {
	a := load(t, "", map[string]string{"d": "[[rule]]\nkind=\"ssh-auth\"\nhost=\"a\"\naction=\"ask\"\n"})
	b := load(t, "", map[string]string{"d": "[[rule]]\nkind=\"ssh-auth\"\nhost=\"*\"\naction=\"ask\"\n"})
	if a.Rules("d")[0].ID == b.Rules("d")[0].ID {
		t.Fatal("a widened rule kept its ID, so old grants would carry over")
	}
}

func TestLoadRejects(t *testing.T) {
	bad := map[string][2]string{
		"misspelled field":       {"", "[[rule]]\nhots = \"x\"\naction = \"allow\"\n"},
		"unknown action":         {"", "[[rule]]\naction = \"permit\"\n"},
		"unknown kind":           {"", "[[rule]]\nkind = \"ssh\"\naction = \"allow\"\n"},
		"bad grant scope":        {"", "[[rule]]\naction = \"ask\"\ngrant = { scope = \"forever\" }\n"},
		"grant on allow":         {"", "[[rule]]\naction = \"allow\"\ngrant = { scope = \"once\" }\n"},
		"final in user file":     {"", "[[rule]]\nfinal = true\naction = \"deny\"\n"},
		"owner in user file":     {"", "[[rule]]\nowner = \"x\"\naction = \"deny\"\n"},
		"default allow":          {"[defaults]\naction = \"allow\"\n", ""},
		"keys table":             {"[[keys]]\nname = \"a\"\n", ""},
		"empty host list":        {"", "[[rule]]\nhost = []\naction = \"allow\"\n"},
		"user sets global knobs": {"", "[defaults]\nsession_create = \"allow\"\n"},
	}
	for name, files := range bad {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			os.MkdirAll(filepath.Join(dir, "users"), 0o700)
			if files[0] != "" {
				os.WriteFile(filepath.Join(dir, "policy.toml"), []byte(files[0]), 0o600)
			}
			if files[1] != "" {
				os.WriteFile(filepath.Join(dir, "users", "u.toml"), []byte(files[1]), 0o600)
			}
			if _, err := Load(dir); err == nil {
				t.Fatal("loaded without error")
			}
		})
	}
}
