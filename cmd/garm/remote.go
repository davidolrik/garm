package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"go.olrik.dev/garm/internal/control"
)

type remoteOptions struct {
	host, identity, knownHosts, pin string
	port                            int
}

func sshPath(path string) string {
	home, _ := os.UserHomeDir()
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return os.ExpandEnv(path)
}

// Resolve simple Host aliases without starting an SSH connection. No account
// on the server is needed, and Garm never consults a personal SSH agent.
func (o *remoteOptions) resolve() error {
	if _, host, ok := strings.Cut(o.host, "@"); ok {
		o.host = host
	}
	if host, p, err := net.SplitHostPort(o.host); err == nil {
		o.host = host
		if o.port == 0 {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 {
				return errors.New("invalid SSH port")
			}
			o.port = n
		}
	}
	if o.host == "" || strings.HasPrefix(o.host, "-") || strings.ContainsAny(o.host, " \t\r\n/") {
		return errors.New("invalid Garm host")
	}
	if _, err := os.Stat(sshPath("~/.ssh/config")); err == nil {
		out, err := exec.Command("ssh", "-G", o.host).Output()
		if err != nil {
			return fmt.Errorf("resolve SSH configuration: %w", err)
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			k, v, _ := strings.Cut(line, " ")
			switch k {
			case "hostname":
				o.host = v
			case "port":
				if o.port == 0 && v != "22" {
					o.port, _ = strconv.Atoi(v)
				}
			case "identityfile":
				// Skip OpenSSH's implicit personal keys. An explicit --client-key always wins.
				switch v {
				case "none", "~/.ssh/id_rsa", "~/.ssh/id_dsa", "~/.ssh/id_ecdsa", "~/.ssh/id_ecdsa_sk", "~/.ssh/id_ed25519", "~/.ssh/id_ed25519_sk", "~/.ssh/id_xmss":
					continue
				}
				if o.identity == "" {
					o.identity = v
				}
			case "userknownhostsfile":
				if files := strings.Fields(v); o.knownHosts == "" && len(files) > 0 {
					o.knownHosts = files[0]
				}
			}
		}
	}
	if o.port == 0 {
		o.port = 2222
	}
	if o.port < 1 || o.port > 65535 {
		return errors.New("invalid SSH port")
	}
	if o.identity == "" {
		o.identity = "~/.ssh/garm-client"
	}
	if o.knownHosts == "" {
		o.knownHosts = "~/.ssh/known_hosts"
	}
	o.identity = sshPath(o.identity)
	o.knownHosts = sshPath(o.knownHosts)
	return nil
}

func (o remoteOptions) verifyHost(addr string, remote net.Addr, key ssh.PublicKey) error {
	fp := ssh.FingerprintSHA256(key)
	if o.pin != "" {
		if o.pin != fp {
			return fmt.Errorf("Garm SSH host key mismatch for %s (received %s)", addr, fp)
		}
		return nil
	}
	check, err := knownhosts.New(o.knownHosts)
	if err == nil {
		err = check(addr, remote, key)
		if err == nil {
			return nil
		}
		var ke *knownhosts.KeyError
		if !errors.As(err, &ke) || len(ke.Want) > 0 {
			return fmt.Errorf("Garm SSH host %s (%s): %w", addr, fp, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("unknown Garm SSH host %s (%s), verify in Registered clients and supply --host-key", addr, fp)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Garm SSH host %s\n%s\nCompare with Registered clients. Trust and save this key (yes/no)? ", addr, fp)
	answer, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil || strings.TrimSpace(answer) != "yes" {
		return errors.New("host key not accepted")
	}
	if err = os.MkdirAll(filepath.Dir(o.knownHosts), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(o.knownHosts, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, knownhosts.Line([]string{addr}, key))
	return err
}

func connectSSH(o remoteOptions, path string, req control.SSHSession, cmdline []string) error {
	if err := o.resolve(); err != nil {
		return err
	}
	signer, _, err := clientKey(o.identity)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(o.host, strconv.Itoa(o.port))
	cfg := &ssh.ClientConfig{User: "garm", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: o.verifyHost, Timeout: 10 * time.Second}
	raw, err := net.DialTimeout("tcp", addr, cfg.Timeout)
	if err != nil {
		return err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(90 * time.Second))
	c, chans, requests, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		return fmt.Errorf("connect to Garm at %s: %w", addr, err)
	}
	raw.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, requests)
	defer client.Close()
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ok, reason, err := client.SendRequest(control.SSHSessionRequest, true, data)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("Garm session refused: %s", reason)
	}
	if path == "" {
		dir, err := os.MkdirTemp("", "garm-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		path = filepath.Join(dir, "agent")
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	defer ln.Close()
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { err := client.Wait(); ln.Close(); exited <- fmt.Errorf("Garm connection closed: %w", err) }()
	go func() {
		for {
			local, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer local.Close()
				if err := clientChannel(local, client); err != nil {
					fmt.Fprintln(os.Stderr, "garm:", err)
				}
			}()
		}
	}()
	if len(cmdline) > 0 {
		return runWith(cmdline, path, nil)
	}
	fmt.Printf("export SSH_AUTH_SOCK=%s\n", shellQuote(path))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	select {
	case <-sig:
		return nil
	case err := <-exited:
		return err
	}
}
