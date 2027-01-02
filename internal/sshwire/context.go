package sshwire

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"

	"go.olrik.dev/garm/internal/hostkey"
)

// ClientContextExt is the agent extension a Garm client sends ahead of the
// requests on a connection, to say who is asking and for which host.
const ClientContextExt = "client-context@garm.olrik.dev"

// ClientContext is what the client machine knows about a requester and the
// agent protocol does not carry. None of it is verified: it is context for
// the person approving and a suggestion when naming a host, never an input to
// a rule.
type ClientContext struct {
	Host    string   `json:"host,omitempty"`    // the name ssh resolved for its destination
	Process []string `json:"process,omitempty"` // the requesting process and its ancestors, nearest first
	Cwd     string   `json:"cwd,omitempty"`
}

func (c ClientContext) Empty() bool { return c.Host == "" && len(c.Process) == 0 && c.Cwd == "" }

func (c ClientContext) Marshal() []byte {
	b, _ := json.Marshal(c)
	return b
}

// ParseClientContext reads the extension payload and drops every part that
// could not be what it claims: a host that is no host name, names and paths
// with control characters, and all but a short process chain.
func ParseClientContext(contents []byte) (ClientContext, error) {
	var c ClientContext
	if len(contents) > 4096 {
		return c, errors.New("client context too large")
	}
	if err := json.Unmarshal(contents, &c); err != nil {
		return ClientContext{}, errors.New("malformed client context")
	}
	plain := func(s string, max int) bool {
		return s != "" && len(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
	}
	if !hostkey.ValidHost(c.Host) {
		c.Host = ""
	}
	if !plain(c.Cwd, 512) {
		c.Cwd = ""
	}
	var chain []string
	for _, name := range c.Process {
		if plain(name, 64) && len(chain) < 6 {
			chain = append(chain, name)
		}
	}
	c.Process = chain
	return c, nil
}
