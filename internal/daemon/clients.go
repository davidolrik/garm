package daemon

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/store"
)

func (d *Daemon) registered(owner int64, fp string) (store.Client, error) {
	if fp == "" {
		return store.Client{}, nil
	}
	clients, err := d.Store.Clients(owner)
	if err != nil {
		return store.Client{}, err
	}
	for _, c := range clients {
		if c.Fingerprint == fp {
			return c, nil
		}
	}
	return store.Client{}, errors.New("client key is not registered for this owner")
}

// ChangeClient runs after admin approval. Removal is serialized with session
// creation and closes every connection pinned to the removed key.
func (d *Daemon) ChangeClient(u *store.User, name, fp string, remove bool, by string) error {
	if err := store.ValidName("client", name); err != nil {
		return err
	}
	d.usersMu.Lock()
	defer d.usersMu.Unlock()
	if err := d.checkKeyOwner(u); err != nil {
		return err
	}
	detail := "register client"
	if remove {
		sessions, err := d.Store.LiveSessions(u.ID)
		if err != nil {
			return err
		}
		if err = d.Store.RemoveClient(u.ID, name, fp); err != nil {
			return err
		}
		for _, s := range sessions {
			if s.ClientFP == fp {
				d.EndSession(s.ID, "client removed", by)
			}
		}
		detail = "remove client"
	} else if err := d.Store.RegisterClient(u.ID, name, fp); err != nil {
		return err
	}
	d.Audit.Append(audit.Entry{Event: "admin", Client: name, ClientFP: fp, User: u.Name, Approver: by, Detail: detail, Decision: "allow"})
	d.Broker.Changed()
	return nil
}

// A shared Unix UID is insufficient for a registered socket. Require an
// authenticated SSH channel, bound to this session, before serving the agent.
func (d *Daemon) serveClient(conn *net.UnixConn, g *gate) error {
	s := g.sess
	cfg := &ssh.ServerConfig{MaxAuthTries: 1, PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != strconv.FormatInt(s.ID, 10) || ssh.FingerprintSHA256(key) != s.ClientFP {
			return nil, errors.New("wrong client or session")
		}
		return nil, nil
	}}
	cfg.AddHostKey(d.clientHost)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	server, chans, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return err
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	conn.SetDeadline(time.Time{})
	serveChannels(g, chans, agentChannel)
	return nil
}

// agentChannel is how the garm client opens an agent connection on a
// registered session socket.
func agentChannel(ch ssh.NewChannel) bool { return ch.ChannelType() == "garm-agent" }

// agentForward is how OpenSSH opens one: a Unix socket forward whose only
// permitted destination is the session's agent.
func agentForward(ch ssh.NewChannel) bool {
	var dest struct {
		Path, Reserved string
		Port           uint32
	}
	return ch.ChannelType() == "direct-streamlocal@openssh.com" && ssh.Unmarshal(ch.ExtraData(), &dest) == nil && dest.Path == control.SSHAgentPath
}

func serveChannels(g *gate, chans <-chan ssh.NewChannel, isAgent func(ssh.NewChannel) bool) {
	// Each local agent connection needs independent session-bind state and
	// cancellation, even when several share one authenticated transport.
	for ch := range chans {
		if !isAgent(ch) {
			ch.Reject(ssh.UnknownChannelType, "expected a Garm agent channel")
			continue
		}
		stream, reqs, err := ch.Accept()
		if err != nil {
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			ssh.DiscardRequests(reqs)
			cancel()
		}()
		go func() {
			defer stream.Close()
			defer cancel()
			agent.ServeAgent(&gate{d: g.d, sess: g.sess, conn: g.conn, peer: g.peer, channelCtx: ctx}, stream)
		}()
	}
}
