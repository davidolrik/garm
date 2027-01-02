// Package audit writes one JSON line per decision, append-only, rotated by size.
package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type Entry struct {
	Client     string    `json:"client,omitempty"`
	ClientFP   string    `json:"client_fingerprint,omitempty"`
	Time       time.Time `json:"time"`
	Event      string    `json:"event"` // sign, session, admin, web
	User       string    `json:"user,omitempty"`
	Session    string    `json:"session,omitempty"`
	PID        int       `json:"pid,omitempty"`
	Process    []string  `json:"process,omitempty"`
	Kind       string    `json:"kind,omitempty"`
	Host       string    `json:"host,omitempty"`
	HostKey    string    `json:"host_key,omitempty"`
	RemoteUser string    `json:"remote_user,omitempty"`
	Key        string    `json:"key,omitempty"`
	KeyFP      string    `json:"key_fingerprint,omitempty"`
	Namespace  string    `json:"namespace,omitempty"`
	Forwarded  bool      `json:"forwarded,omitempty"`
	Rule       string    `json:"rule,omitempty"`
	Decision   string    `json:"decision"`             // allow, deny; start, end for sessions
	DecidedBy  string    `json:"decided_by,omitempty"` // policy, grant, passkey (phone in older entries), timeout, error, revoked
	Approver   string    `json:"approver,omitempty"`
	Passkey    string    `json:"passkey,omitempty"` // name of the passkey that answered
	PhoneMS    int64     `json:"phone_ms,omitempty"`
	Detail     string    `json:"detail,omitempty"`

	// The whole key of a host Garm has no name for, in authorized_keys
	// format, so an admin can name it later. A fingerprint cannot be turned
	// back into a key.
	HostPublicKey string `json:"host_public_key,omitempty"`
	// The name the client says it was connecting to when the host has none.
	// Unverified: a suggestion for the admin naming the key.
	HostHint string `json:"host_hint,omitempty"`
}

type Log struct {
	path    string
	maxSize int64
	keep    int

	mu   sync.Mutex
	f    *os.File
	size int64
	subs map[chan Entry]struct{}
}

func Open(path string, maxSize int64, keep int) (*Log, error) {
	if maxSize <= 0 {
		maxSize = 10 << 20
	}
	if keep <= 0 {
		keep = 5
	}
	l := &Log{path: path, maxSize: maxSize, keep: keep, subs: map[chan Entry]struct{}{}}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) open() error {
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, st.Size()
	return nil
}

func (l *Log) rotate() error {
	l.f.Close()
	os.Remove(fmt.Sprintf("%s.%d", l.path, l.keep))
	for i := l.keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", l.path, i), fmt.Sprintf("%s.%d", l.path, i+1))
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		return err
	}
	return l.open()
}

func (l *Log) Append(e Entry) error {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC().Truncate(time.Millisecond)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size+int64(len(b)) > l.maxSize && l.size > 0 {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	for ch := range l.subs {
		select {
		case ch <- e:
		default: // a slow follower misses entries rather than stalling signing
		}
	}
	return err
}

// Tail returns up to n of the newest entries accepted by keep, oldest first.
// It reads the current file and the previous one.
func (l *Log) Tail(n int, keep func(Entry) bool) []Entry {
	var all []Entry
	for _, p := range []string{l.path + ".1", l.path} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			var e Entry
			if json.Unmarshal(sc.Bytes(), &e) == nil && (keep == nil || keep(e)) {
				all = append(all, e)
			}
		}
		f.Close()
	}
	if n > 0 && len(all) > n {
		all = all[len(all)-n:]
	}
	return all
}

func (l *Log) Subscribe() (<-chan Entry, func()) {
	ch := make(chan Entry, 64)
	l.mu.Lock()
	l.subs[ch] = struct{}{}
	l.mu.Unlock()
	return ch, func() {
		l.mu.Lock()
		delete(l.subs, ch)
		l.mu.Unlock()
	}
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
