package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// WebRule is the editable form of a rule. Durations use Go duration syntax,
// and match fields accept comma-separated globs.
type WebRule struct {
	Name, Owner, Client, Kind, Key, Host, RemoteUser, Session, Namespace, Process string
	Forwarded                                                                     bool
	Action                                                                        Action
	Scope, TTL, Timeout, Approvers                                                string
}

type WebRules struct {
	Revision string
	Rules    []WebRule
}

func patterns(text string) (Strings, error) {
	if text == "" {
		return nil, nil
	}
	var values []any
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty pattern")
		}
		values = append(values, part)
	}
	var s Strings
	err := s.UnmarshalTOML(values)
	return s, err
}

func (w WebRule) compile(p *Policy) (Rule, error) {
	r := Rule{Name: strings.TrimSpace(w.Name), Action: w.Action, Forwarded: w.Forwarded}
	if r.Name == "" || w.Owner == "" || w.Kind == "" {
		return r, fmt.Errorf("name, owner and kind are required")
	}
	for _, f := range []struct {
		name, value string
		dest        *Strings
	}{
		{"owner", w.Owner, &r.Owner}, {"client", w.Client, &r.Client}, {"kind", w.Kind, &r.Kind}, {"key", w.Key, &r.Key}, {"host", w.Host, &r.Host},
		{"remote user", w.RemoteUser, &r.RemoteUser}, {"session", w.Session, &r.Session}, {"namespace", w.Namespace, &r.Namespace}, {"process", w.Process, &r.Process},
	} {
		v, err := patterns(f.value)
		if err != nil {
			return r, fmt.Errorf("%s: %w", f.name, err)
		}
		*f.dest = v
	}
	if len(r.Kind) != 1 {
		return r, fmt.Errorf("choose one request kind")
	}
	if w.Kind != KindSSHAuth && (w.Host != "" || w.RemoteUser != "") {
		return r, fmt.Errorf("host and remote user require ssh-auth")
	}
	if w.Kind != KindSSHSig && w.Namespace != "" {
		return r, fmt.Errorf("namespace requires sshsig")
	}
	if w.Action != Ask {
		if w.Scope != "" || w.TTL != "" || w.Timeout != "" || w.Approvers != "" {
			return r, fmt.Errorf("approval settings require ask")
		}
		return r, nil
	}
	if w.Timeout != "" {
		if err := r.AskTimeout.UnmarshalText([]byte(w.Timeout)); err != nil || r.AskTimeout == 0 {
			return r, fmt.Errorf("enter a positive timeout such as 90s")
		}
	}
	if w.Scope != "" && w.Scope != ScopeOnce {
		if w.Scope == ScopeSessionHost && w.Kind != KindSSHAuth {
			return r, fmt.Errorf("host grants require ssh-auth")
		}
		r.Grant = &Grant{Scope: w.Scope}
		if w.TTL != "" {
			if err := r.Grant.TTL.UnmarshalText([]byte(w.TTL)); err != nil || r.Grant.TTL == 0 {
				return r, fmt.Errorf("enter a positive grant lifetime such as 15m")
			}
		}
	} else if w.TTL != "" {
		return r, fmt.Errorf("one-time approvals have no grant lifetime")
	}
	if w.Approvers != "" {
		for _, a := range strings.Split(w.Approvers, ",") {
			a = strings.TrimSpace(a)
			if len(p.ResolveApprovers([]string{a})) == 0 {
				return r, fmt.Errorf("empty or unknown approver group %q", a)
			}
			r.Approvers = append(r.Approvers, a)
		}
	}
	return r, nil
}

// WithWeb returns a fresh immutable policy. File rules are never modified.
func (p *Policy) WithWeb(set WebRules) (*Policy, error) {
	var rules []Rule
	seen := map[string]bool{}
	for i, w := range set.Rules {
		r, err := w.compile(p)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("duplicate rule name %q", r.Name)
		}
		seen[r.Name] = true
		rules = append(rules, r)
	}
	ready, err := prepare(rules, "web:admin")
	if err != nil {
		return nil, err
	}
	next := *p
	next.Web = set
	next.web = ready
	return &next, nil
}

// FileRules groups the read-only rules around the web-managed layer.
func (p *Policy) FileRules() (before, after []*Rule) {
	before = append(before, p.final...)
	for _, owner := range slices.Sorted(maps.Keys(p.users)) {
		before = append(before, p.users[owner]...)
	}
	return before, p.fallback
}
