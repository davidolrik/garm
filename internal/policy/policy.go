// Package policy holds the rule engine: every sign request is matched against
// an ordered rule list and ends in allow, deny or ask.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type Action string

const (
	Allow Action = "allow"
	Deny  Action = "deny"
	Ask   Action = "ask"
)

const (
	KindSSHAuth = "ssh-auth"
	KindSSHSig  = "sshsig"
	KindUnknown = "unknown"
)

const (
	ScopeOnce        = "once"
	ScopeSessionHost = "session+host"
	ScopeSession     = "session"
)

// Duration is a time.Duration that reads "90s", "15m" from TOML.
type Duration time.Duration

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	if v < 0 {
		return fmt.Errorf("negative duration %q", b)
	}
	*d = Duration(v)
	return nil
}

func (d Duration) D() time.Duration { return time.Duration(d) }

// Strings accepts either a single string or a list of strings. Each entry is a
// glob (* and ?). An empty Strings matches anything.
type Strings []string

func (s *Strings) UnmarshalTOML(v any) error {
	switch t := v.(type) {
	case string:
		*s = Strings{t}
	case []any:
		out := make(Strings, 0, len(t))
		for _, e := range t {
			str, ok := e.(string)
			if !ok {
				return fmt.Errorf("expected string, got %T", e)
			}
			out = append(out, str)
		}
		if len(out) == 0 {
			return errors.New("empty list would match nothing; remove the field or list values")
		}
		*s = out
	default:
		return fmt.Errorf("expected string or list of strings, got %T", v)
	}
	for _, p := range *s {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("bad pattern %q: %w", p, err)
		}
	}
	return nil
}

func (s Strings) matchOne(v string) bool {
	for _, p := range s {
		if ok, _ := path.Match(p, v); ok {
			return true
		}
	}
	return false
}

// match: unset matches anything; set never matches an empty value.
func (s Strings) match(v string) bool {
	if len(s) == 0 {
		return true
	}
	return v != "" && s.matchOne(v)
}

type Grant struct {
	Scope string   `toml:"scope" json:"scope"`
	TTL   Duration `toml:"ttl" json:"ttl"`
}

type Rule struct {
	Client     Strings  `toml:"client" json:"client,omitempty"`
	Name       string   `toml:"name" json:"name,omitempty"`
	Final      bool     `toml:"final" json:"final,omitempty"`
	Owner      Strings  `toml:"owner" json:"owner,omitempty"`
	Session    Strings  `toml:"session" json:"session,omitempty"`
	Key        Strings  `toml:"key" json:"key,omitempty"`
	Kind       Strings  `toml:"kind" json:"kind,omitempty"`
	Host       Strings  `toml:"host" json:"host,omitempty"`
	RemoteUser Strings  `toml:"remote_user" json:"remote_user,omitempty"`
	Namespace  Strings  `toml:"namespace" json:"namespace,omitempty"`
	Process    Strings  `toml:"process" json:"process,omitempty"`
	Forwarded  bool     `toml:"forwarded" json:"forwarded,omitempty"`
	Action     Action   `toml:"action" json:"action"`
	Grant      *Grant   `toml:"grant" json:"grant,omitempty"`
	Approvers  []string `toml:"approvers" json:"approvers,omitempty"`
	AskTimeout Duration `toml:"ask_timeout" json:"ask_timeout,omitempty"`

	// Set while loading.
	Layer string `toml:"-" json:"layer"` // "global" or the user name
	Index int    `toml:"-" json:"-"`     // 1-based position in its file
	ID    string `toml:"-" json:"-"`     // content hash; grants are tied to it
}

// Label names the rule in logs and on the approval page.
func (r *Rule) Label() string {
	if r == nil {
		return ""
	}
	if r.Name != "" {
		return r.Name
	}
	return fmt.Sprintf("%s#%d", r.Layer, r.Index)
}

type Defaults struct {
	Action        Action   `toml:"action"`
	AskTimeout    Duration `toml:"ask_timeout"`
	GrantTTL      Duration `toml:"grant_ttl"`
	SessionCreate Action   `toml:"session_create"`
	SessionTTL    Duration `toml:"session_ttl"`
	MaxSessionTTL Duration `toml:"max_session_ttl"`
}

type File struct {
	Defaults Defaults            `toml:"defaults"`
	Groups   map[string][]string `toml:"groups"`
	Rules    []Rule              `toml:"rule"`
}

// Policy is an immutable, loaded rule set.
type Policy struct {
	Web      WebRules
	web      []*Rule
	Defaults Defaults
	Groups   map[string][]string
	final    []*Rule            // global rules marked final
	fallback []*Rule            // global rules users may override
	users    map[string][]*Rule // per-user rules
	userAsk  map[string]Duration
}

// Request is what a rule can match on.
type Request struct {
	Client     string
	Owner      string
	Session    string
	Key        string
	Kind       string
	Hosts      []string // names for the verified destination host key; empty = unknown
	RemoteUser string
	Namespace  string
	Process    string
	Forwarded  bool
}

type Decision struct {
	Action     Action
	Rule       *Rule // nil when nothing matched
	Reason     string
	AskTimeout time.Duration
	GrantScope string
	GrantTTL   time.Duration
	Approvers  []string // user names; empty = the session owner
}

func (r *Rule) matches(q Request) bool {
	// Unknown sign data needs a rule that names the kind explicitly.
	if len(r.Kind) == 0 && q.Kind == KindUnknown {
		return false
	}
	// A forwarded agent is only usable through rules that opt in. Deny rules
	// still apply.
	if q.Forwarded && !r.Forwarded && r.Action != Deny {
		return false
	}
	if !r.Client.match(q.Client) || !r.Owner.match(q.Owner) || !r.Session.match(q.Session) || !r.Key.match(q.Key) ||
		!r.Kind.match(q.Kind) || !r.RemoteUser.match(q.RemoteUser) ||
		!r.Namespace.match(q.Namespace) || !r.Process.match(q.Process) {
		return false
	}
	if len(r.Host) > 0 {
		ok := false
		for _, h := range q.Hosts {
			if r.Host.matchOne(h) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// Evaluate walks final global rules, then the owner's rules, web rules, and the
// remaining global rules. First match wins; no match is a deny.
func (p *Policy) Evaluate(q Request) Decision {
	for _, set := range [][]*Rule{p.final, p.users[q.Owner], p.web, p.fallback} {
		for _, r := range set {
			if r.matches(q) {
				return p.decide(r, q)
			}
		}
	}
	reason := "no rule matched"
	if q.Forwarded {
		reason = "forwarded agent use and no rule allows it"
	}
	// The built-in default is deny; "ask" is the only other safe default.
	if p.Defaults.Action == Ask && q.Kind != KindUnknown && !q.Forwarded {
		return Decision{Action: Ask, Reason: "default", AskTimeout: p.askTimeout(nil, q.Owner), GrantScope: ScopeOnce}
	}
	return Decision{Action: Deny, Reason: reason}
}

func (p *Policy) askTimeout(r *Rule, owner string) time.Duration {
	if r != nil && r.AskTimeout > 0 {
		return r.AskTimeout.D()
	}
	if r != nil && r.Layer != "global" {
		if d := p.userAsk[owner]; d > 0 {
			return d.D()
		}
	}
	if p.Defaults.AskTimeout > 0 {
		return p.Defaults.AskTimeout.D()
	}
	return 90 * time.Second
}

func (p *Policy) decide(r *Rule, q Request) Decision {
	d := Decision{Action: r.Action, Rule: r, Reason: "rule " + r.Label()}
	if r.Action != Ask {
		return d
	}
	d.AskTimeout = p.askTimeout(r, q.Owner)
	d.GrantScope = ScopeOnce
	if r.Grant != nil && r.Grant.Scope != "" {
		d.GrantScope = r.Grant.Scope
		d.GrantTTL = r.Grant.TTL.D()
		if d.GrantScope != ScopeOnce && d.GrantTTL == 0 {
			d.GrantTTL = p.Defaults.GrantTTL.D()
			if d.GrantTTL == 0 {
				d.GrantTTL = 15 * time.Minute
			}
		}
	}
	d.Approvers = p.ResolveApprovers(r.Approvers)
	return d
}

// ResolveApprovers expands "group:x", "user:x" and bare names to user names.
func (p *Policy) ResolveApprovers(in []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, a := range in {
		switch {
		case strings.HasPrefix(a, "group:"):
			for _, m := range p.Groups[strings.TrimPrefix(a, "group:")] {
				add(m)
			}
		case strings.HasPrefix(a, "user:"):
			add(strings.TrimPrefix(a, "user:"))
		default:
			add(a)
		}
	}
	return out
}

// Rules returns the rules that could apply to owner, in evaluation order.
func (p *Policy) Rules(owner string) []*Rule {
	var out []*Rule
	out = append(out, p.final...)
	out = append(out, p.users[owner]...)
	out = append(out, p.web...)
	out = append(out, p.fallback...)
	return out
}

func validAction(a Action) bool { return a == Allow || a == Deny || a == Ask }

func prepare(rules []Rule, layer string) ([]*Rule, error) {
	out := make([]*Rule, 0, len(rules))
	for i := range rules {
		r := &rules[i]
		r.Layer, r.Index = layer, i+1
		where := fmt.Sprintf("rule %d", r.Index)
		if !validAction(r.Action) {
			return nil, fmt.Errorf("%s: action must be allow, deny or ask, got %q", where, r.Action)
		}
		for _, k := range r.Kind {
			if k != KindSSHAuth && k != KindSSHSig && k != KindUnknown {
				return nil, fmt.Errorf("%s: unknown kind %q", where, k)
			}
		}
		if r.Grant != nil {
			if r.Action != Ask {
				return nil, fmt.Errorf("%s: grant only makes sense with action = \"ask\"", where)
			}
			switch r.Grant.Scope {
			case ScopeOnce, ScopeSession, ScopeSessionHost:
			default:
				return nil, fmt.Errorf("%s: grant scope must be once, session+host or session, got %q", where, r.Grant.Scope)
			}
		}
		if layer != "global" && layer != "web:admin" {
			if r.Final {
				return nil, fmt.Errorf("%s: only global rules can be final", where)
			}
			if len(r.Owner) > 0 {
				return nil, fmt.Errorf("%s: owner is implied in a user's file; remove it", where)
			}
		}
		// The ID covers everything that decides what a grant stands for, so an
		// edited rule drops the grants given under its old wording.
		b, _ := json.Marshal(r)
		sum := sha256.Sum256(b)
		r.ID = hex.EncodeToString(sum[:8])
		out = append(out, r)
	}
	return out, nil
}

func decodeStrict(file string, into *File) error {
	md, err := toml.DecodeFile(file, into)
	if err != nil {
		return err
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		hint := ""
		if strings.HasPrefix(keys[0], "keys") {
			hint = " (keys are managed with `garm keys`, not in the policy file)"
		}
		// A misspelled match field would silently widen a rule, so refuse.
		return fmt.Errorf("unknown setting(s): %s%s", strings.Join(keys, ", "), hint)
	}
	return nil
}

// Load reads <dir>/policy.toml and <dir>/users/<name>.toml. A missing global
// file gives an empty policy, which denies everything.
func Load(dir string) (*Policy, error) {
	p := &Policy{users: map[string][]*Rule{}, userAsk: map[string]Duration{}, Groups: map[string][]string{}}
	global := filepath.Join(dir, "policy.toml")
	var gf File
	if _, err := os.Stat(global); err == nil {
		if err := decodeStrict(global, &gf); err != nil {
			return nil, fmt.Errorf("%s: %w", global, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	d := gf.Defaults
	if d.Action == "" {
		d.Action = Deny
	}
	if d.Action == Allow {
		return nil, fmt.Errorf("%s: defaults.action may be deny or ask, never allow", global)
	}
	if !validAction(d.Action) {
		return nil, fmt.Errorf("%s: bad defaults.action %q", global, d.Action)
	}
	if d.SessionCreate == "" {
		d.SessionCreate = Allow
	}
	if !validAction(d.SessionCreate) {
		return nil, fmt.Errorf("%s: bad defaults.session_create %q", global, d.SessionCreate)
	}
	p.Defaults = d
	if gf.Groups != nil {
		p.Groups = gf.Groups
	}
	rules, err := prepare(gf.Rules, "global")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", global, err)
	}
	for _, r := range rules {
		if r.Final {
			p.final = append(p.final, r)
		} else {
			p.fallback = append(p.fallback, r)
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "users", "*.toml"))
	sort.Strings(files)
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".toml")
		var uf File
		if err := decodeStrict(f, &uf); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if len(uf.Groups) > 0 {
			return nil, fmt.Errorf("%s: groups belong in the global policy", f)
		}
		ud := uf.Defaults
		if ud.Action != "" || ud.SessionCreate != "" || ud.SessionTTL != 0 || ud.MaxSessionTTL != 0 {
			return nil, fmt.Errorf("%s: a user file may only set defaults.ask_timeout and defaults.grant_ttl", f)
		}
		rules, err := prepare(uf.Rules, name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		p.users[name] = rules
		p.userAsk[name] = ud.AskTimeout
	}
	return p, nil
}
