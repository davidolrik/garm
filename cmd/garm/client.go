package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/control"
)

func clientKey(path string) (ssh.Signer, string, error) {
	if path == "" {
		return nil, "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	defer clear(b)
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, "", fmt.Errorf("client key: %w", err)
	}
	return signer, ssh.FingerprintSHA256(signer.PublicKey()), nil
}

// Keep the ordinary SSH agent protocol on the workstation. Each connection
// to the daemon is a separate authenticated channel with its own bindings.
func clientProxy(local, upstream string, signer ssh.Signer, s control.SessionInfo) (func(), error) {
	if s.Client == "" || s.ClientFP != ssh.FingerprintSHA256(signer.PublicKey()) {
		return nil, errors.New("session does not match the client key")
	}
	host, err := ssh.ParsePublicKey(s.ServerKey)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: strconv.FormatInt(s.ID, 10), Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host)}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: local, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(local, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if err := bridgeClient(c, upstream, cfg); err != nil {
					fmt.Fprintln(os.Stderr, "garm: client authentication:", err)
				}
			}()
		}
	}()
	return func() { ln.Close() }, nil
}

func bridgeClient(local net.Conn, upstream string, cfg *ssh.ClientConfig) error {
	raw, err := net.DialTimeout("unix", upstream, 10*time.Second)
	if err != nil {
		return err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(raw, "garm:22", cfg)
	if err != nil {
		return err
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	raw.SetDeadline(time.Time{})
	return clientChannel(local, client)
}

func clientChannel(local net.Conn, client *ssh.Client) error {
	stream, requests, err := client.OpenChannel("garm-agent", nil)
	if err != nil {
		return err
	}
	defer stream.Close()
	go ssh.DiscardRequests(requests)
	go func() { io.Copy(stream, local); stream.Close() }()
	io.Copy(local, stream)
	return nil
}

func runClient(cmd []string, r *control.Response, signer ssh.Signer, revoke func()) error {
	if signer == nil {
		return runWith(cmd, r.Socket, revoke)
	}
	if len(r.Sessions) != 1 {
		return errors.New("daemon does not support registered clients")
	}
	dir, err := os.MkdirTemp("", "garm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "agent")
	closeProxy, err := clientProxy(path, r.Socket, signer, r.Sessions[0])
	if err != nil {
		return err
	}
	defer closeProxy()
	return runWith(cmd, path, revoke)
}

func clientsCmd(args []string) error {
	action, args := sub(args)
	fs := flag.NewFlagSet("clients", flag.ContinueOnError)
	user := fs.String("user", "", "Garm owner")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	req := control.Request{Cmd: "clients." + action, User: *user}
	switch {
	case action == "list" && len(pos) == 0:
	case action == "remove" && len(pos) == 1:
		req.Name = pos[0]
	case action == "add" && len(pos) == 2:
		req.Name = pos[0]
		req.Data, err = os.ReadFile(pos[1])
		if err != nil {
			return err
		}
		if _, err = control.ClientFingerprint(string(req.Data)); err != nil {
			return err
		}
	default:
		return errors.New("usage: garm clients list | add NAME FILE.pub | remove NAME [--user USER]")
	}
	r, err := call(req)
	if err != nil {
		return err
	}
	for _, c := range r.Clients {
		fmt.Printf("%s\t%s\t%s\n", c.Owner, c.Name, c.Fingerprint)
	}
	if r.Message != "" {
		fmt.Println(r.Message)
	}
	return nil
}
