// Package control is the wire format between the garm CLI and the daemon:
// one JSON request, then JSON lines back, the last one marked Done.
package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/store"
)

type Request struct {
	Client   string `json:"client,omitempty"`
	ClientFP string `json:"client_fp,omitempty"`
	Cmd      string `json:"cmd"`
	User     string `json:"user,omitempty"` // act for this user (operators and admins)

	Name    string   `json:"name,omitempty"`
	TTL     string   `json:"ttl,omitempty"`
	Keys    []string `json:"keys,omitempty"`
	All     bool     `json:"all,omitempty"`
	Replace bool     `json:"replace,omitempty"`
	Admin   bool     `json:"admin,omitempty"`
	UID     *int     `json:"uid,omitempty"`
	ID      int64    `json:"id,omitempty"`
	Data    []byte   `json:"data,omitempty"`

	Follow bool `json:"follow,omitempty"`
	N      int  `json:"n,omitempty"`

	Session    string `json:"session,omitempty"`
	Host       string `json:"host,omitempty"`
	Kind       string `json:"kind,omitempty"`
	RemoteUser string `json:"remote_user,omitempty"`
	Key        string `json:"key,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Process    string `json:"process,omitempty"`
}

type SessionInfo struct {
	Client    string      `json:"client,omitempty"`
	ClientFP  string      `json:"client_fp,omitempty"`
	ServerKey []byte      `json:"server_key,omitempty"`
	ID        int64       `json:"id"`
	Name      string      `json:"name"`
	Owner     string      `json:"owner"`
	Socket    string      `json:"socket"`
	Keys      []string    `json:"keys"`
	AllKeys   bool        `json:"all_keys"`
	Created   time.Time   `json:"created"`
	Expires   time.Time   `json:"expires"`
	Grants    []GrantInfo `json:"grants,omitempty"`
}

type GrantInfo struct {
	Rule    string    `json:"rule"`
	Scope   string    `json:"scope"`
	Host    string    `json:"host,omitempty"`
	Expires time.Time `json:"expires"`
	By      string    `json:"by,omitempty"`
}

type KeyInfo struct {
	Name        string `json:"name"`
	Owner       string `json:"owner"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

type UserInfo struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	UID      int    `json:"uid"`
	Passkeys int    `json:"passkeys"`
	Sessions int    `json:"sessions"`
}

type PasskeyInfo struct {
	ID      int64     `json:"id"`
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
}

type TestResult struct {
	Action     string   `json:"action"`
	Rule       string   `json:"rule,omitempty"`
	Reason     string   `json:"reason"`
	Grant      string   `json:"grant,omitempty"` // a live grant that would answer the ask
	GrantScope string   `json:"grant_scope,omitempty"`
	GrantTTL   string   `json:"grant_ttl,omitempty"`
	AskTimeout string   `json:"ask_timeout,omitempty"`
	Approvers  []string `json:"approvers,omitempty"`
}

type HostInfo struct {
	Host        string `json:"host"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Managed     bool   `json:"managed"`
}

type Response struct {
	// Notice and Entry lines may precede the final line.
	Notice string       `json:"notice,omitempty"`
	Entry  *audit.Entry `json:"entry,omitempty"`

	Done  bool   `json:"done,omitempty"`
	Error string `json:"error,omitempty"`

	Message  string         `json:"message,omitempty"`
	Socket   string         `json:"socket,omitempty"`
	URL      string         `json:"url,omitempty"`
	Clients  []store.Client `json:"clients,omitempty"`
	Hosts    []HostInfo     `json:"hosts,omitempty"`
	Sessions []SessionInfo  `json:"sessions,omitempty"`
	Keys     []KeyInfo      `json:"keys,omitempty"`
	Users    []UserInfo     `json:"users,omitempty"`
	Passkeys []PasskeyInfo  `json:"passkeys,omitempty"`
	Entries  []audit.Entry  `json:"entries,omitempty"`
	Test     *TestResult    `json:"test,omitempty"`
}

// Call sends req and returns the final response. Notices go to stderr and
// streamed log entries to onEntry.
func Call(socket string, req Request, onEntry func(audit.Entry)) (*Response, error) {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the garm daemon at %s: %w", socket, err)
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		var r Response
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, err
		}
		switch {
		case r.Done:
			if r.Error != "" {
				return nil, errors.New(r.Error)
			}
			return &r, nil
		case r.Entry != nil:
			if onEntry != nil {
				onEntry(*r.Entry)
			}
		case r.Notice != "":
			fmt.Fprintln(os.Stderr, r.Notice)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("daemon closed the connection without answering")
}

// SSHSession contains the only session options accepted from a remote peer.
// The authenticated public key determines both owner and client.
type SSHSession struct {
	Name, TTL string
	Keys      []string
	Existing  bool
}

// A stock OpenSSH client is enough to reach the embedded server. The session
// options travel as the remote command, each agent connection is a Unix
// socket forward to SSHAgentPath, and SSHReady is the line confirming the
// session.
const (
	SSHAgentPath = "/garm/agent"
	SSHReady     = "ready"
)

// Command is the remote command asking for s.
func (s SSHSession) Command() []string {
	cmd := []string{"session", "--name", s.Name}
	if s.TTL != "" {
		cmd = append(cmd, "--ttl", s.TTL)
	}
	if len(s.Keys) > 0 {
		cmd = append(cmd, "--keys", strings.Join(s.Keys, ","))
	}
	if s.Existing {
		cmd = append(cmd, "--existing")
	}
	return cmd
}

// ParseSSHCommand reads a command in the form Command builds. Names, key
// names and lifetimes never contain spaces, so words need no quoting.
func ParseSSHCommand(cmd string) (SSHSession, error) {
	var s SSHSession
	words := strings.Fields(cmd)
	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&s.Name, "name", "", "")
	fs.StringVar(&s.TTL, "ttl", "", "")
	keys := fs.String("keys", "", "")
	fs.BoolVar(&s.Existing, "existing", false, "")
	if len(words) == 0 || words[0] != "session" || fs.Parse(words[1:]) != nil || fs.NArg() != 0 || s.Name == "" {
		return s, errors.New("usage: session --name N [--ttl 4h] [--keys a,b] [--existing]")
	}
	for k := range strings.SplitSeq(*keys, ",") {
		if k != "" {
			s.Keys = append(s.Keys, k)
		}
	}
	return s, nil
}
