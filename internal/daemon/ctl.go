package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"go.olrik.dev/garm/internal/approval"
	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/policy"
	"go.olrik.dev/garm/internal/procinfo"
	"go.olrik.dev/garm/internal/store"
)

// caller is who is on the other end of the control socket.
type caller struct {
	peer procinfo.Peer
	// operator: root or the daemon's own account. They already own the keys
	// and the policy files, so nothing here is gated for them.
	operator bool
	user     *store.User // the Garm user for the caller's UID; may be nil
}

type ctlConn struct {
	remoteCtx context.Context
	d         *Daemon
	conn      *net.UnixConn
	enc       *json.Encoder
	c         caller
}

func (d *Daemon) serveControl(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go d.handleControl(conn.(*net.UnixConn))
	}
}

func (d *Daemon) handleControl(conn *net.UnixConn) {
	defer conn.Close()
	cc := &ctlConn{d: d, conn: conn, enc: json.NewEncoder(conn)}
	peer, err := procinfo.PeerOf(conn)
	if err != nil {
		cc.enc.Encode(control.Response{Done: true, Error: "cannot identify caller"})
		return
	}
	cc.c = caller{peer: peer, operator: d.isOperator(peer.UID)}
	if u, err := d.Store.UserByUID(peer.UID); err == nil {
		cc.c.user = u
	}
	var req control.Request
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewDecoder(io.LimitReader(conn, 4<<20)).Decode(&req); err != nil {
		cc.enc.Encode(control.Response{Done: true, Error: "bad request"})
		return
	}
	conn.SetReadDeadline(time.Time{})
	resp, err := cc.dispatch(req)
	if resp == nil {
		resp = &control.Response{}
	}
	resp.Done = true
	if err != nil {
		resp.Error = err.Error()
	}
	cc.enc.Encode(resp)
}

// target is the user a command acts on. Naming someone else takes an
// operator, or an admin where the brief gives admins that reach.
func (cc *ctlConn) target(req control.Request, adminMay bool) (*store.User, error) {
	if req.User == "" || (cc.c.user != nil && req.User == cc.c.user.Name) {
		if cc.c.user == nil {
			if cc.c.operator {
				return nil, errors.New("your account maps to no Garm user; name one with --user")
			}
			return nil, fmt.Errorf("uid %d is not a Garm user", cc.c.peer.UID)
		}
		return cc.c.user, nil
	}
	if !cc.c.operator && !(adminMay && cc.c.user.Admin()) {
		return nil, errors.New("only an admin may act for another user")
	}
	u, err := cc.d.Store.UserByName(req.User)
	if err != nil {
		return nil, fmt.Errorf("no user named %q", req.User)
	}
	return u, nil
}

func (cc *ctlConn) admin() error {
	if cc.c.operator || cc.c.user.Admin() {
		return nil
	}
	return errors.New("admins only")
}

func (cc *ctlConn) who() string {
	if cc.c.user != nil {
		return cc.c.user.Name
	}
	return fmt.Sprintf("uid:%d", cc.c.peer.UID)
}

// confirm guards the control commands that would let an agent widen its own
// access. Agents run under their user's UID, so the UID alone cannot tell the
// user from their agent: these commands need the user's tap on the phone,
// exactly like a sign request. Operators are exempt.
func (cc *ctlConn) confirm(title, detail string) error {
	if cc.c.operator {
		return nil
	}
	u := cc.c.user
	if u == nil {
		return errors.New("not a Garm user")
	}
	pks, err := cc.d.Store.Passkeys(u.ID)
	if err != nil {
		return err
	}
	if len(pks) == 0 {
		return errors.New("this requires approval on your phone; enrol a passkey first")
	}
	ctx := cc.remoteCtx
	if ctx == nil {
		cc.enc.Encode(control.Response{Notice: "Waiting for approval on your phone: " + title})
		var cancel context.CancelFunc
		ctx, cancel = watchHangup(cc.conn)
		defer cancel()
	}
	res := cc.d.Broker.Ask(ctx, approval.Pending{Type: "admin", Owner: u.Name, Title: title, Detail: detail,
		Kind: "admin", Process: procinfo.Chain(cc.c.peer.PID), GrantScope: policy.ScopeOnce},
		"", askTimeout(cc.d.Policy()))
	e := audit.Entry{Event: "admin", User: u.Name, PID: cc.c.peer.PID, Process: procinfo.Chain(cc.c.peer.PID),
		Decision: "deny", DecidedBy: res.By, Approver: res.Approver, Passkey: res.Passkey, PhoneMS: res.Took.Milliseconds(), Detail: title}
	if res.Allowed {
		e.Decision = "allow"
	}
	cc.d.Audit.Append(e)
	if !res.Allowed {
		return fmt.Errorf("not approved (%s)", res.By)
	}
	return nil
}

func askTimeout(p *policy.Policy) time.Duration {
	if d := p.Defaults.AskTimeout.D(); d > 0 {
		return d
	}
	return 90 * time.Second
}

func (cc *ctlConn) sessionInfo(s *store.Session) control.SessionInfo {
	si := control.SessionInfo{Client: s.Client, ClientFP: s.ClientFP, ID: s.ID, Name: s.Name, Owner: s.Owner, Keys: s.Keys, AllKeys: len(s.Keys) == 0,
		Socket: cc.d.sessionSocket(s), Created: s.Created, Expires: s.Expires}
	if s.ClientFP != "" && !s.Remote {
		si.ServerKey = cc.d.clientHost.PublicKey().Marshal()
	}
	grants, _ := cc.d.Store.Grants(s.ID)
	for _, g := range grants {
		si.Grants = append(si.Grants, control.GrantInfo{Rule: g.Rule, Scope: g.Scope, Host: g.Host, Expires: g.Expires, By: g.By})
	}
	return si
}

// createSession applies the same lifetime, key and approval checks to both transports.
func (cc *ctlConn) createSession(u *store.User, req control.Request) (*store.Session, error) {
	d := cc.d
	var err error
	def := d.Policy().Defaults
	ttl := def.SessionTTL.D()
	if ttl == 0 {
		ttl = 4 * time.Hour
	}
	if req.TTL != "" {
		if ttl, err = time.ParseDuration(req.TTL); err != nil || ttl <= 0 {
			return nil, fmt.Errorf("bad ttl %q", req.TTL)
		}
	}
	if max := def.MaxSessionTTL.D(); max > 0 && ttl > max {
		return nil, fmt.Errorf("ttl %s exceeds the maximum of %s", ttl, max)
	}
	if err := store.ValidName("session", req.Name); err != nil {
		return nil, err
	}
	client, err := d.registered(u.ID, req.ClientFP)
	if err != nil {
		return nil, err
	}
	switch def.SessionCreate {
	case policy.Deny:
		if !cc.c.operator {
			return nil, errors.New("policy lets only operators create sessions")
		}
	case policy.Ask:
		keys := "all keys"
		if len(req.Keys) > 0 {
			keys = strings.Join(req.Keys, ", ")
		}
		if err := cc.confirm(fmt.Sprintf("New agent session %q", req.Name),
			fmt.Sprintf("Lifetime %s, keys: %s, required client: %q", ttl, keys, client.Name)); err != nil {
			return nil, err
		}
	}
	if req.Replace {
		if live, _ := d.Store.LiveSessions(u.ID); live != nil {
			for _, s := range live {
				if s.Name == req.Name {
					d.EndSession(s.ID, "replaced", cc.who())
				}
			}
		}
	}
	sess, _, err := d.newSession(u, req.Name, req.Keys, ttl, req.ClientFP, cc.remoteCtx != nil)
	return sess, err
}

func (cc *ctlConn) dispatch(req control.Request) (*control.Response, error) {
	d := cc.d
	switch req.Cmd {
	case "clients.list", "clients.add", "clients.remove":
		if err := cc.admin(); err != nil {
			return nil, err
		}
		owner, err := cc.target(req, true)
		if err != nil {
			return nil, err
		}
		clients, err := d.Store.Clients(owner.ID)
		if err != nil {
			return nil, err
		}
		if req.Cmd == "clients.list" {
			return &control.Response{Clients: clients}, nil
		}
		if err = store.ValidName("client", req.Name); err != nil {
			return nil, err
		}
		remove := req.Cmd == "clients.remove"
		fp := ""
		if remove {
			for _, c := range clients {
				if c.Name == req.Name {
					fp = c.Fingerprint
				}
			}
			if fp == "" {
				return nil, errors.New("client not registered")
			}
		} else {
			fp, err = control.ClientFingerprint(string(req.Data))
			if err != nil {
				return nil, err
			}
		}
		if err = cc.confirm(fmt.Sprintf("%s %q for %s", req.Cmd, req.Name, owner.Name), fp); err != nil {
			return nil, err
		}
		if err = d.ChangeClient(owner, req.Name, fp, remove, cc.who()); err != nil {
			return nil, err
		}
		return &control.Response{Message: fmt.Sprintf("%s %s %s", owner.Name, req.Name, fp)}, nil
	case "hosts.list", "hosts.add", "hosts.remove":
		return cc.hostCommand(req)
	case "status":
		return &control.Response{Message: "ok", URL: d.Cfg.Web.Origin}, nil

	case "session.new":
		u, err := cc.target(req, false)
		if err != nil {
			return nil, err
		}
		sess, err := cc.createSession(u, req)
		if err != nil {
			return nil, err
		}
		return &control.Response{Socket: d.sessionSocket(sess), Sessions: []control.SessionInfo{cc.sessionInfo(sess)}}, nil

	case "session.list":
		var owner int64
		if !(req.All && cc.admin() == nil) {
			u, err := cc.target(req, true)
			if err != nil {
				return nil, err
			}
			owner = u.ID
		}
		ss, err := d.Store.LiveSessions(owner)
		if err != nil {
			return nil, err
		}
		r := &control.Response{}
		for _, s := range ss {
			r.Sessions = append(r.Sessions, cc.sessionInfo(s))
		}
		return r, nil

	case "session.revoke":
		u, err := cc.target(req, true)
		if err != nil {
			return nil, err
		}
		ss, err := d.Store.LiveSessions(u.ID)
		if err != nil {
			return nil, err
		}
		n := 0
		for _, s := range ss {
			if req.All || (s.Name == req.Name && (req.ID == 0 || req.ID == s.ID)) {
				if d.EndSession(s.ID, "revoked", cc.who()) {
					n++
				}
			}
		}
		if n == 0 && !req.All {
			return nil, fmt.Errorf("no live session named %q", req.Name)
		}
		return &control.Response{Message: fmt.Sprintf("revoked %d session(s)", n)}, nil

	case "keys.list":
		u, err := cc.target(req, true)
		if err != nil {
			return nil, err
		}
		keys, err := d.Store.Keys(u.ID)
		if err != nil {
			return nil, err
		}
		r := &control.Response{}
		for _, k := range keys {
			r.Keys = append(r.Keys, control.KeyInfo{Name: k.Name, Owner: k.Owner, Fingerprint: k.Fingerprint, PublicKey: k.PublicKey})
		}
		return r, nil

	case "keys.new", "keys.import":
		u, err := cc.target(req, true)
		if err != nil {
			return nil, err
		}
		key, err := d.CreateKey(u, req.Name, req.Cmd == "keys.import", req.Data, cc.who())
		if err != nil {
			return nil, err
		}
		return &control.Response{Keys: []control.KeyInfo{key}}, nil

	case "keys.remove":
		u, err := cc.target(req, true)
		if err != nil {
			return nil, err
		}
		k, err := d.Store.KeyByName(u.ID, req.Name)
		if err != nil {
			return nil, fmt.Errorf("no key named %q", req.Name)
		}
		if err := cc.confirm(fmt.Sprintf("Delete key %q", k.Name), k.Fingerprint); err != nil {
			return nil, err
		}
		if err := d.DeleteKey(u, k.Name, k.Fingerprint, cc.who()); err != nil {
			return nil, err
		}
		return &control.Response{Message: "removed " + k.Name}, nil

	case "log":
		return nil, cc.log(req)

	case "reload":
		// Anyone may ask: reloading only re-reads files the caller cannot write.
		if err := d.Reload(); err != nil {
			return nil, err
		}
		d.Log.Info("policy reloaded", "by", cc.who())
		return &control.Response{Message: "policy reloaded"}, nil

	case "test":
		return cc.test(req)

	case "user.add":
		if err := cc.admin(); err != nil {
			return nil, err
		}
		if err := store.ValidName("user", req.Name); err != nil {
			return nil, err
		}
		role := store.RoleUser
		if req.Admin {
			role = store.RoleAdmin
		}
		uid := -1
		if req.UID != nil {
			uid = *req.UID
		}
		if err := cc.confirm(fmt.Sprintf("Add user %q (%s)", req.Name, role), fmt.Sprintf("Unix uid %d", uid)); err != nil {
			return nil, err
		}
		link, err := d.ChangeUser("add", &store.User{Name: req.Name}, role, uid, store.Profile{}, cc.who())
		if err != nil {
			return nil, err
		}
		return &control.Response{Message: "created user " + req.Name, URL: link}, nil

	case "user.list":
		if err := cc.admin(); err != nil {
			return nil, err
		}
		users, err := d.Store.Users()
		if err != nil {
			return nil, err
		}
		r := &control.Response{}
		for _, u := range users {
			pks, _ := d.Store.Passkeys(u.ID)
			ss, _ := d.Store.LiveSessions(u.ID)
			r.Users = append(r.Users, control.UserInfo{Name: u.Name, Role: u.Role, UID: u.UID, Passkeys: len(pks), Sessions: len(ss)})
		}
		return r, nil

	case "user.remove":
		if err := cc.admin(); err != nil {
			return nil, err
		}
		u, err := d.Store.UserByName(req.Name)
		if err != nil {
			return nil, fmt.Errorf("no user named %q", req.Name)
		}
		if u.Admin() {
			if n, _ := d.Store.CountAdmins(); n <= 1 {
				return nil, errors.New("refusing to remove the last admin")
			}
		}
		if err := cc.confirm(fmt.Sprintf("Remove user %q", u.Name), "Their sessions are revoked and their keys deleted"); err != nil {
			return nil, err
		}
		if _, err := d.ChangeUser("remove", u, "", -1, store.Profile{}, cc.who()); err != nil {
			return nil, err
		}
		return &control.Response{Message: "removed user " + u.Name}, nil

	case "web.enroll":
		u, err := cc.target(req, false)
		if err != nil {
			return nil, err
		}
		if err := cc.confirm("Enrol a new passkey", "Whoever opens the link can approve requests as "+u.Name); err != nil {
			return nil, err
		}
		link, err := d.EnrollLink(u)
		if err != nil {
			return nil, err
		}
		d.Audit.Append(audit.Entry{Event: "admin", User: u.Name, Decision: "allow", Approver: cc.who(), Detail: "enrolment link issued"})
		return &control.Response{URL: link, Message: u.Name}, nil

	case "passkeys.list":
		u, err := cc.target(req, false)
		if err != nil {
			return nil, err
		}
		pks, err := d.Store.Passkeys(u.ID)
		if err != nil {
			return nil, err
		}
		r := &control.Response{}
		for _, p := range pks {
			r.Passkeys = append(r.Passkeys, control.PasskeyInfo{ID: p.ID, Name: p.Name, Created: p.Created})
		}
		return r, nil

	case "passkeys.remove":
		u, err := cc.target(req, false)
		if err != nil {
			return nil, err
		}
		if err := cc.confirm(fmt.Sprintf("Remove passkey #%d", req.ID), ""); err != nil {
			return nil, err
		}
		if err := d.Store.RemovePasskey(u.ID, req.ID); err != nil {
			return nil, fmt.Errorf("no passkey #%d", req.ID)
		}
		d.Store.DropWebSessions(u.ID)
		d.Audit.Append(audit.Entry{Event: "admin", User: u.Name, Decision: "allow", Approver: cc.who(), Detail: "remove passkey"})
		return &control.Response{Message: "removed"}, nil
	}
	return nil, fmt.Errorf("unknown command %q", req.Cmd)
}

// log sends recent entries and, with Follow, new ones until the client leaves.
// Admins see everything; everyone else their own entries.
func (cc *ctlConn) log(req control.Request) error {
	all := cc.admin() == nil
	me := ""
	if cc.c.user != nil {
		me = cc.c.user.Name
	}
	if req.User != "" {
		if !all && req.User != me {
			return errors.New("only an admin may read another user's log")
		}
		all, me = false, req.User
	}
	keep := func(e audit.Entry) bool {
		if !all && e.User != me {
			return false
		}
		return req.Session == "" || e.Session == req.Session
	}
	n := req.N
	if n <= 0 {
		n = 50
	}
	var ch <-chan audit.Entry
	if req.Follow {
		var stop func()
		ch, stop = cc.d.Audit.Subscribe()
		defer stop()
	}
	for _, e := range cc.d.Audit.Tail(n, keep) {
		if err := cc.enc.Encode(control.Response{Entry: &e}); err != nil {
			return nil
		}
	}
	if !req.Follow {
		return nil
	}
	ctx, cancel := watchHangup(cc.conn)
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-ch:
			if keep(e) {
				if err := cc.enc.Encode(control.Response{Entry: &e}); err != nil {
					return nil
				}
			}
		}
	}
}

// test dry-runs a request against the policy without signing anything.
func (cc *ctlConn) test(req control.Request) (*control.Response, error) {
	u, err := cc.target(req, true)
	if err != nil {
		return nil, err
	}
	kind := req.Kind
	if kind == "" {
		kind = policy.KindSSHAuth
	}
	q := policy.Request{Client: req.Client, Owner: u.Name, Session: req.Session, Key: req.Key, Kind: kind,
		RemoteUser: req.RemoteUser, Namespace: req.Namespace, Process: req.Process}
	if req.Host != "" {
		q.Hosts = []string{req.Host}
	}
	dec := cc.d.Policy().Evaluate(q)
	t := &control.TestResult{Action: string(dec.Action), Rule: dec.Rule.Label(), Reason: dec.Reason, Approvers: dec.Approvers}
	if dec.Action == policy.Ask {
		t.AskTimeout = dec.AskTimeout.String()
		t.GrantScope = dec.GrantScope
		if dec.GrantTTL > 0 {
			t.GrantTTL = dec.GrantTTL.String()
		}
		if dec.Rule != nil && req.Session != "" {
			ss, _ := cc.d.Store.LiveSessions(u.ID)
			for _, s := range ss {
				if s.Name != req.Session {
					continue
				}
				grants, _ := cc.d.Store.Grants(s.ID)
				for _, g := range grants {
					if g.RuleID == dec.Rule.ID && (g.Scope == policy.ScopeSession || g.Host == req.Host || strings.Contains(g.Host, req.Host)) {
						t.Grant = fmt.Sprintf("%s until %s", g.Scope, g.Expires.Format(time.TimeOnly))
					}
				}
			}
		}
	}
	return &control.Response{Test: t}, nil
}
