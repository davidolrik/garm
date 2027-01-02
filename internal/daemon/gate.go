package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"go.olrik.dev/garm/internal/approval"
	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/policy"
	"go.olrik.dev/garm/internal/procinfo"
	"go.olrik.dev/garm/internal/sshwire"
	"go.olrik.dev/garm/internal/store"
)

var errRefused = errors.New("garm: refused")

// gate is the ssh-agent seen by one client connection on a session socket.
type gate struct {
	channelCtx context.Context
	d          *Daemon
	sess       *store.Session
	conn       *net.UnixConn
	peer       procinfo.Peer

	// What a Garm client said about the requester. It is unverified, so it is
	// shown to people and never handed to the policy.
	client sshwire.ClientContext

	bindings []sshwire.Binding
	poisoned bool // a session-bind failed to verify; trust nothing after it
}

var _ agent.ExtendedAgent = (*gate)(nil)

func (g *gate) List() ([]*agent.Key, error) {
	if !g.d.alive(g.sess.ID) {
		return nil, errRefused
	}
	keys, err := g.d.sessionKeys(g.sess)
	if err != nil {
		return nil, err
	}
	out := make([]*agent.Key, 0, len(keys))
	for _, k := range keys {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
		if err != nil {
			continue
		}
		out = append(out, &agent.Key{Format: pk.Type(), Blob: pk.Marshal(), Comment: k.Name})
	}
	return out, nil
}

func (g *gate) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return g.SignWithFlags(key, data, 0)
}

func (g *gate) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	chain := procinfo.Chain(g.peer.PID)
	// Without a local peer the daemon sees no process. Show what the client
	// reported instead, and keep the policy on what the daemon saw itself.
	shown, cwd := chain, procinfo.Cwd(g.peer.PID)
	if g.peer.PID == 0 {
		shown, cwd = g.client.Process, g.client.Cwd
	}
	e := audit.Entry{Event: "sign", Client: g.sess.Client, ClientFP: g.sess.ClientFP, User: g.sess.Owner, Session: g.sess.Name, PID: g.peer.PID,
		Process: shown, KeyFP: ssh.FingerprintSHA256(key), Decision: "deny", DecidedBy: "error"}
	deny := func(by, detail string) (*ssh.Signature, error) {
		e.Decision, e.DecidedBy, e.Detail = "deny", by, detail
		g.d.Audit.Append(e)
		return nil, errRefused
	}

	if !g.d.alive(g.sess.ID) {
		return deny("revoked", "session has ended")
	}
	keys, err := g.d.sessionKeys(g.sess)
	if err != nil {
		return deny("error", err.Error())
	}
	var k *store.Key
	for _, c := range keys {
		if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.PublicKey)); err == nil && bytes.Equal(pk.Marshal(), key.Marshal()) {
			k = c
			break
		}
	}
	if k == nil {
		return deny("error", "key is not available to this session")
	}
	e.Key = k.Name

	info := sshwire.Classify(data)
	if info.Kind == policy.KindSSHAuth && !bytes.Equal(info.PubKey, key.Marshal()) {
		// The request names another key than the one asked to sign it.
		info = sshwire.SignInfo{Kind: policy.KindUnknown}
	}
	e.Kind, e.RemoteUser, e.Namespace = info.Kind, info.RemoteUser, info.Namespace
	if g.poisoned {
		return deny("error", "an earlier session-bind on this connection failed verification")
	}
	dest, err := sshwire.Resolve(info, g.bindings)
	if err != nil {
		return deny("error", err.Error())
	}
	e.Forwarded = dest.Forwarded

	var hosts []string
	hostFP, hostLabel := "", ""
	if dest.HostKey != nil {
		hostFP = ssh.FingerprintSHA256(dest.HostKey)
		hosts = g.d.hosts.Load().Names(dest.HostKey)
		e.HostKey = hostFP
		if len(hosts) > 0 {
			hostLabel = strings.Join(hosts, ", ")
		} else {
			hostLabel = "unknown host " + hostFP
			e.HostPublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(dest.HostKey)))
			// A forwarded request comes from another machine than the client
			// that named its own destination.
			if !dest.Forwarded {
				e.HostHint = g.client.Host
			}
		}
		e.Host = hostLabel
	}

	proc := ""
	if len(chain) > 0 {
		proc = chain[0]
	}
	pol := g.d.Policy()
	dec := pol.Evaluate(policy.Request{Client: g.sess.Client, Owner: g.sess.Owner, Session: g.sess.Name, Key: k.Name,
		Kind: info.Kind, Hosts: hosts, RemoteUser: info.RemoteUser, Namespace: info.Namespace,
		Process: proc, Forwarded: dest.Forwarded})
	e.Rule = dec.Rule.Label()

	switch dec.Action {
	case policy.Allow:
		e.DecidedBy = "policy"
	case policy.Ask:
		// A grant is tied to the rule's content; a host-scoped one also to
		// the proven host key. Without a proven host there is nothing to
		// scope it to, so the approval covers this request only.
		scope := dec.GrantScope
		if scope == policy.ScopeSessionHost && hostFP == "" {
			scope = policy.ScopeOnce
		}
		ruleID := "default"
		if dec.Rule != nil {
			ruleID = dec.Rule.ID
		}
		if gr, _ := g.d.Store.FindGrant(g.sess.ID, ruleID, hostFP); gr != nil {
			e.DecidedBy, e.Approver = "grant", gr.By
			break
		}
		p := approval.Pending{
			Type: "sign", Client: g.sess.Client, Owner: g.sess.Owner, Approvers: dec.Approvers,
			Session: g.sess.Name, SessionID: g.sess.ID, Kind: info.Kind, Host: hostLabel,
			RemoteUser: info.RemoteUser, Key: k.Name, KeyFP: e.KeyFP, Namespace: info.Namespace,
			Process: shown, Cwd: cwd, Rule: e.Rule, Forwarded: dest.Forwarded,
			GrantScope: scope, GrantTTL: dec.GrantTTL,
		}
		p.Title = title(p)
		collapse := strings.Join([]string{fmt.Sprint(g.sess.ID), info.Kind, hostFP, info.RemoteUser,
			e.KeyFP, info.Namespace, ruleID}, "\x00")
		ctx := g.channelCtx
		if ctx == nil {
			var cancel context.CancelFunc
			ctx, cancel = watchHangup(g.conn)
			defer cancel()
		}
		res := g.d.Broker.Ask(ctx, p, collapse, dec.AskTimeout)
		e.DecidedBy, e.Approver, e.Passkey, e.PhoneMS = res.By, res.Approver, res.Passkey, res.Took.Milliseconds()
		if !res.Allowed {
			detail := ""
			if res.By == "error" {
				detail = "client went away while waiting for approval"
			}
			return deny(res.By, detail)
		}
		if !g.d.alive(g.sess.ID) {
			return deny("revoked", "session ended while waiting for approval")
		}
		if res.Grant && scope != policy.ScopeOnce {
			exp := time.Now().Add(dec.GrantTTL)
			if exp.After(g.sess.Expires) {
				exp = g.sess.Expires // a grant never outlives its session
			}
			gr := store.Grant{SessionID: g.sess.ID, RuleID: ruleID, Rule: e.Rule, Scope: scope,
				Expires: exp, By: res.Approver}
			if scope == policy.ScopeSessionHost {
				gr.HostFP, gr.Host = hostFP, hostLabel
			}
			if err := g.d.Store.AddGrant(gr); err != nil {
				g.d.Log.Error("store grant", "err", err)
			}
			e.Detail = fmt.Sprintf("granted %s until %s", scope, exp.Format("15:04:05"))
			g.d.Broker.Changed()
		}
	default:
		return deny("policy", dec.Reason)
	}

	signer, err := g.d.Keys.Signer(k.Owner, k.Name)
	if err != nil {
		return deny("error", "cannot load key: "+err.Error())
	}
	// An approval may have waited while the key was removed and replaced.
	if !bytes.Equal(signer.PublicKey().Marshal(), key.Marshal()) {
		return deny("error", "key changed during signing")
	}
	var sig *ssh.Signature
	switch {
	case flags == 0:
		sig, err = signer.Sign(nil, data)
	default:
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return deny("error", "key cannot sign with the requested algorithm")
		}
		alg := ""
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			alg = ssh.KeyAlgoRSASHA512
		case flags&agent.SignatureFlagRsaSha256 != 0:
			alg = ssh.KeyAlgoRSASHA256
		}
		sig, err = as.SignWithAlgorithm(nil, data, alg)
	}
	if err != nil {
		return deny("error", "signing failed: "+err.Error())
	}
	e.Decision = "allow"
	g.d.Audit.Append(e)
	return sig, nil
}

func title(p approval.Pending) string {
	switch p.Kind {
	case policy.KindSSHAuth:
		host := p.Host
		if host == "" {
			host = "an unverified host"
		}
		return fmt.Sprintf("SSH login as %s to %s", p.RemoteUser, host)
	case policy.KindSSHSig:
		if p.Namespace == "git" {
			return "Sign a git commit or tag with " + p.Key
		}
		return fmt.Sprintf("Sign data (%s) with %s", p.Namespace, p.Key)
	}
	return "Sign unrecognised data with " + p.Key
}

func (g *gate) Extension(extType string, contents []byte) ([]byte, error) {
	if extType == sshwire.ClientContextExt {
		c, err := sshwire.ParseClientContext(contents)
		if err != nil {
			return nil, errRefused
		}
		g.client = c
		return nil, nil
	}
	if extType != sshwire.SessionBindExt {
		return nil, agent.ErrExtensionUnsupported
	}
	if len(g.bindings) >= 16 {
		g.poisoned = true
		return nil, errRefused
	}
	b, err := sshwire.ParseSessionBind(contents)
	if err != nil {
		g.poisoned = true
		g.d.Audit.Append(audit.Entry{Event: "sign", Client: g.sess.Client, ClientFP: g.sess.ClientFP, User: g.sess.Owner, Session: g.sess.Name, PID: g.peer.PID,
			Process: procinfo.Chain(g.peer.PID), Decision: "deny", DecidedBy: "error", Detail: err.Error()})
		return nil, errRefused
	}
	g.bindings = append(g.bindings, b)
	return nil, nil
}

// Key management never happens on a session socket.
func (g *gate) refuse(what string) error {
	g.d.Audit.Append(audit.Entry{Event: "sign", Client: g.sess.Client, ClientFP: g.sess.ClientFP, User: g.sess.Owner, Session: g.sess.Name, PID: g.peer.PID,
		Process: procinfo.Chain(g.peer.PID), Decision: "deny", DecidedBy: "policy",
		Detail: what + " is not allowed on a session socket"})
	return errRefused
}

func (g *gate) Add(agent.AddedKey) error       { return g.refuse("adding a key") }
func (g *gate) Remove(ssh.PublicKey) error     { return g.refuse("removing a key") }
func (g *gate) RemoveAll() error               { return g.refuse("removing keys") }
func (g *gate) Lock([]byte) error              { return g.refuse("locking the agent") }
func (g *gate) Unlock([]byte) error            { return g.refuse("unlocking the agent") }
func (g *gate) Signers() ([]ssh.Signer, error) { return nil, errRefused }
