package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/store"
)

type sshListener struct {
	net.Listener
	fingerprint string
	cancel      context.CancelFunc
	done        chan struct{}
}

func (d *Daemon) SSHInfo() (string, string) {
	if d.remote == nil {
		return "", ""
	}
	return d.remote.Addr().String(), d.remote.fingerprint
}

func loadHostKey(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(priv, "Garm SSH host")
		if err != nil {
			return nil, err
		}
		data = pem.EncodeToMemory(block)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		_, err = f.Write(data)
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	} else if err != nil {
		return nil, err
	}
	defer clear(data)
	return ssh.ParsePrivateKey(data)
}

func (d *Daemon) startSSH() error {
	path := d.Cfg.SSH.HostKey
	if path == "" {
		path = filepath.Join(d.Cfg.StateDir, "ssh_host_ed25519_key")
	}
	key, err := loadHostKey(path)
	if err != nil {
		return fmt.Errorf("SSH host key %s: %w", path, err)
	}
	cfg := &ssh.ServerConfig{MaxAuthTries: 4, PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		fp := ssh.FingerprintSHA256(key)
		if _, err := d.Store.ClientOwner(fp); err != nil {
			return nil, errors.New("unregistered client")
		}
		return &ssh.Permissions{Extensions: map[string]string{"fingerprint": fp}}, nil
	}}
	cfg.AddHostKey(key)
	ln, err := net.Listen("tcp", d.Cfg.SSH.Listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &sshListener{ln, ssh.FingerprintSHA256(key.PublicKey()), cancel, make(chan struct{})}
	d.remote = l
	d.Log.Info("Garm SSH listener", "address", ln.Addr(), "fingerprint", l.fingerprint)
	go func() {
		defer close(l.done)
		var wg sync.WaitGroup
		defer wg.Wait()
		handshakes := make(chan struct{}, 64)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case handshakes <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			wg.Go(func() {
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				conn.SetDeadline(time.Now().Add(90 * time.Second))
				server, chans, requests, err := ssh.NewServerConn(conn, cfg)
				<-handshakes
				if err != nil {
					return
				}
				defer server.Close()
				d.remoteSession(ctx, conn, server, chans, requests)
			})
		}
	}()
	return nil
}

func (l *sshListener) stop() {
	l.cancel()
	l.Close()
	<-l.done
}

func (d *Daemon) remoteSession(parent context.Context, conn net.Conn, server *ssh.ServerConn, chans <-chan ssh.NewChannel, requests <-chan *ssh.Request) {
	var req *ssh.Request
	select {
	case ch := <-chans:
		if ch != nil {
			ch.Reject(ssh.Prohibited, "Garm sessions only")
		}
		return
	case req = <-requests:
		if req == nil {
			return
		}
	}
	var opts control.SSHSession
	if req.Type != control.SSHSessionRequest || !req.WantReply || len(req.Payload) > 65536 || json.Unmarshal(req.Payload, &opts) != nil {
		req.Reply(false, nil)
		return
	}
	conn.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go func() { server.Wait(); cancel() }()
	go ssh.DiscardRequests(requests)
	fp := server.Permissions.Extensions["fingerprint"]
	s, err := d.openRemote(ctx, fp, opts)
	if err != nil {
		req.Reply(false, []byte(err.Error()))
		return
	}
	if !opts.Existing {
		defer d.EndSession(s.ID, "SSH disconnected", s.Client)
	}
	d.mu.Lock()
	l := d.live[s.ID]
	if l != nil {
		l.conns[conn] = struct{}{}
	}
	d.mu.Unlock()
	if l == nil {
		return
	}
	defer func() { d.mu.Lock(); delete(l.conns, conn); d.mu.Unlock() }()
	if req.Reply(true, nil) != nil {
		return
	}
	serveChannels(&gate{d: d, sess: s}, chans)
}

func (d *Daemon) openRemote(ctx context.Context, fp string, opts control.SSHSession) (*store.Session, error) {
	u, err := d.Store.ClientOwner(fp)
	if err != nil {
		return nil, errors.New("client registration removed")
	}
	if opts.Existing {
		sessions, err := d.Store.LiveSessions(u.ID)
		if err != nil {
			return nil, err
		}
		for _, s := range sessions {
			if s.Name == opts.Name && s.ClientFP == fp {
				return s, nil
			}
		}
		return nil, errors.New("no matching session for this client")
	}
	// Route only session creation through the same checks as a non-operator.
	cc := ctlConn{d: d, c: caller{user: u}, remoteCtx: ctx}
	return cc.createSession(u, control.Request{Name: opts.Name, Keys: opts.Keys, TTL: opts.TTL, ClientFP: fp})
}
