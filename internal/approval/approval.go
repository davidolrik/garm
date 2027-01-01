// Package approval holds requests that wait for a person: it blocks the
// caller, tells the notifier, and resolves on an answer, a timeout or a revoke.
package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

const (
	DecisionOnce  = "once"  // allow this request only
	DecisionGrant = "grant" // allow and remember, as far as the rule permits
	DecisionDeny  = "deny"
)

// Pending is a request waiting for an answer. Fields are fixed once it is
// submitted, except Count.
type Pending struct {
	Client string
	ID     string
	Nonce  []byte // 128 bits, single-use, never leaves the daemon unhashed

	Type      string   // "sign" or "admin"
	Owner     string   // the user whose session or action this is
	Approvers []string // who may answer; empty = Owner

	Title      string // one line for the list and the push
	Session    string
	SessionID  int64
	Kind       string
	Host       string
	RemoteUser string
	Key        string
	KeyFP      string
	Namespace  string
	Process    []string
	Cwd        string
	Rule       string
	Forwarded  bool
	Detail     string

	GrantScope string        // "once" = no remembering offered
	GrantTTL   time.Duration // for the "Allow 30 min" button

	Created time.Time
	Expires time.Time
	Count   int // identical requests collapsed into this entry

	collapse string
	waiters  []chan Result
	timer    *time.Timer
}

// CanGrant reports whether the rule lets an approval be remembered.
func (p *Pending) CanGrant() bool {
	return p.GrantScope != "" && p.GrantScope != "once" && p.GrantTTL > 0
}

// MayApprove reports whether user may see and answer this request.
func (p *Pending) MayApprove(user string) bool {
	if len(p.Approvers) == 0 {
		return user == p.Owner
	}
	for _, a := range p.Approvers {
		if a == user {
			return true
		}
	}
	return false
}

// Audience is everyone who should be notified.
func (p *Pending) Audience() []string {
	if len(p.Approvers) == 0 {
		return []string{p.Owner}
	}
	return p.Approvers
}

// Challenge is the WebAuthn challenge for one decision on this request:
// SHA-256(nonce ‖ decision ‖ grant scope). An assertion over it proves the
// passkey holder chose exactly this answer to exactly this request.
func (p *Pending) Challenge(decision string) []byte {
	scope := "once"
	if decision == DecisionGrant {
		scope = p.GrantScope
	}
	h := sha256.New()
	h.Write(p.Nonce)
	h.Write([]byte{0})
	h.Write([]byte(decision))
	h.Write([]byte{0})
	h.Write([]byte(scope))
	return h.Sum(nil)
}

type Result struct {
	Allowed  bool
	Grant    bool   // remember the approval
	By       string // passkey, timeout, revoked, error
	Approver string
	Passkey  string // name of the passkey that answered, when known
	Took     time.Duration
}

// Notifier tells people about a new request and withdraws the notice later.
// Both are called without locks held and must not block for long.
type Notifier interface {
	Notify(p Pending)
	Clear(p Pending)
}

type Broker struct {
	mu       sync.Mutex
	pending  map[string]*Pending
	notifier Notifier
	subs     map[chan struct{}]struct{}
}

func NewBroker() *Broker {
	return &Broker{pending: map[string]*Pending{}, subs: map[chan struct{}]struct{}{}}
}

func (b *Broker) SetNotifier(n Notifier) {
	b.mu.Lock()
	b.notifier = n
	b.mu.Unlock()
}

func randHex(n int) (raw []byte, s string) {
	raw = make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return raw, hex.EncodeToString(raw)
}

// changed wakes every live page. Callers hold b.mu.
func (b *Broker) changed() {
	for ch := range b.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Subscribe returns a channel that ticks whenever the pending list changes.
func (b *Broker) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
	}
}

// Changed lets other parts (sessions, grants) refresh live pages.
func (b *Broker) Changed() {
	b.mu.Lock()
	b.changed()
	b.mu.Unlock()
}

// Ask blocks until the request is answered, times out, is revoked, or ctx
// ends. collapseKey groups identical requests into one entry: a looping agent
// produces one notification and a counter, not a flood. Any outcome other
// than an explicit allow is a deny.
func (b *Broker) Ask(ctx context.Context, p Pending, collapseKey string, timeout time.Duration) Result {
	wait := make(chan Result, 1)
	b.mu.Lock()
	var entry *Pending
	if collapseKey != "" {
		for _, e := range b.pending {
			if e.collapse == collapseKey {
				entry = e
				break
			}
		}
	}
	fresh := entry == nil
	if fresh {
		entry = &p
		entry.Nonce, _ = randHex(16)
		_, entry.ID = randHex(12)
		entry.collapse = collapseKey
		entry.Created = time.Now()
		entry.Expires = entry.Created.Add(timeout)
		id := entry.ID
		entry.timer = time.AfterFunc(timeout, func() { b.finish(id, Result{By: "timeout"}) })
		b.pending[id] = entry
	}
	entry.Count++
	entry.waiters = append(entry.waiters, wait)
	snapshot := *entry
	notifier := b.notifier
	b.changed()
	b.mu.Unlock()

	if fresh && notifier != nil {
		go notifier.Notify(snapshot)
	}
	select {
	case r := <-wait:
		return r
	case <-ctx.Done():
		b.abandon(snapshot.ID, wait)
		return Result{By: "error"}
	}
}

// abandon removes one waiter (its client went away). The entry goes with the
// last waiter, so nobody is asked to approve a request nothing waits for.
func (b *Broker) abandon(id string, wait chan Result) {
	b.mu.Lock()
	e := b.pending[id]
	if e == nil {
		b.mu.Unlock()
		return
	}
	for i, w := range e.waiters {
		if w == wait {
			e.waiters = append(e.waiters[:i], e.waiters[i+1:]...)
			break
		}
	}
	if len(e.waiters) > 0 {
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()
	b.finish(id, Result{By: "error"})
}

// finish resolves a request exactly once and returns it; nil if it is gone.
func (b *Broker) finish(id string, r Result) *Pending {
	b.mu.Lock()
	e := b.pending[id]
	if e == nil {
		b.mu.Unlock()
		return nil
	}
	delete(b.pending, id)
	e.timer.Stop()
	r.Took = time.Since(e.Created)
	for _, w := range e.waiters {
		w <- r
	}
	e.waiters = nil
	snapshot := *e
	notifier := b.notifier
	b.changed()
	b.mu.Unlock()
	if notifier != nil {
		go notifier.Clear(snapshot)
	}
	return &snapshot
}

var (
	ErrGone       = errors.New("request is no longer pending")
	ErrNotAllowed = errors.New("you may not answer this request")
	ErrNoGrant    = errors.New("the rule does not permit remembering this approval")
)

// Get returns a copy of a pending request.
func (b *Broker) Get(id string) (Pending, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.pending[id]
	if e == nil {
		return Pending{}, false
	}
	return *e, true
}

// List returns what user may answer, oldest first. An empty user lists all.
func (b *Broker) List(user string) []Pending {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Pending
	for _, e := range b.pending {
		if user == "" || e.MayApprove(user) {
			out = append(out, *e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// Resolve records a person's answer. The caller must already have verified
// who is answering — and, for an allow, the passkey assertion over
// Challenge(decision). Removing the entry is what makes the nonce single-use.
func (b *Broker) Resolve(id, user, passkey, decision string) (*Pending, error) {
	b.mu.Lock()
	e := b.pending[id]
	if e == nil {
		b.mu.Unlock()
		return nil, ErrGone
	}
	if !e.MayApprove(user) {
		b.mu.Unlock()
		return nil, ErrNotAllowed
	}
	if decision == DecisionGrant && !e.CanGrant() {
		b.mu.Unlock()
		return nil, ErrNoGrant
	}
	b.mu.Unlock()
	r := Result{By: "passkey", Approver: user, Passkey: passkey}
	switch decision {
	case DecisionOnce:
		r.Allowed = true
	case DecisionGrant:
		r.Allowed, r.Grant = true, true
	case DecisionDeny:
	default:
		return nil, errors.New("bad decision")
	}
	p := b.finish(id, r)
	if p == nil {
		return nil, ErrGone
	}
	return p, nil
}

// CancelSession denies everything pending for a session that just ended.
func (b *Broker) CancelSession(sessionID int64) {
	b.mu.Lock()
	var ids []string
	for id, e := range b.pending {
		if e.SessionID == sessionID && e.Type == "sign" {
			ids = append(ids, id)
		}
	}
	b.mu.Unlock()
	for _, id := range ids {
		b.finish(id, Result{By: "revoked"})
	}
}
