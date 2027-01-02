package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"go.olrik.dev/garm/internal/control"
)

type remoteOptions struct {
	host, identity, knownHosts string
	port                       int
	acceptNew                  bool
}

// sshConfigs are the OpenSSH client configurations a connection honours.
var sshConfigs = []string{"~/.ssh/config", "/etc/ssh/ssh_config"}

func sshPath(path string) string {
	home, _ := os.UserHomeDir()
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return os.ExpandEnv(path)
}

// sshConfig writes the configuration the whole connection runs on. OpenSSH
// hands it to every jump it starts and keeps the first value it reads for an
// option, so the leading block holds on all hops: the client key file is
// offered first, no agent is asked or forwarded, and no shared connection is
// created for others to pick up. An existing one is still reused. Everything
// else, jumps and proxy commands included, follows the user's configuration.
// With acceptNew, ssh saves the key of a host it has not seen before without
// asking, which an unattended runner cannot answer. A changed key still fails.
func sshConfig(dir, identity string, acceptNew bool) (string, error) {
	var b strings.Builder
	b.WriteString("Host *\n  IdentityAgent none\n  IdentitiesOnly yes\n  ForwardAgent no\n  ControlMaster no\n")
	if acceptNew {
		b.WriteString("  StrictHostKeyChecking accept-new\n")
	}
	option := func(line, path string) error {
		if strings.ContainsAny(path, "\"\r\n") {
			return fmt.Errorf("unusable path for SSH configuration: %q", path)
		}
		fmt.Fprintf(&b, "%s \"%s\"\n", line, path)
		return nil
	}
	if err := option("  IdentityFile", identity); err != nil {
		return "", err
	}
	for _, c := range sshConfigs {
		// A relative Include would be looked up in ~/.ssh.
		if err := option("Include", sshPath(c)); err != nil {
			return "", err
		}
	}
	path := filepath.Join(dir, "ssh_config")
	return path, os.WriteFile(path, []byte(b.String()), 0600)
}

// resolve settles the destination and port to hand to ssh. Garm listens on
// 2222, so that is the port unless the command line or the SSH configuration
// names another.
func (o *remoteOptions) resolve(config string) error {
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
	if o.port == 0 {
		out, err := exec.Command("ssh", "-F", config, "-G", "--", o.host).Output()
		if err != nil {
			return fmt.Errorf("resolve SSH configuration: %w", err)
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			if v, ok := strings.CutPrefix(line, "port "); ok && v != "22" {
				o.port, _ = strconv.Atoi(v)
			}
		}
	}
	if o.port == 0 {
		o.port = 2222
	}
	if o.port < 1 || o.port > 65535 {
		return errors.New("invalid SSH port")
	}
	return nil
}

// connectSSH lets OpenSSH make the connection, so reaching Garm works
// wherever ssh does. The remote command creates the session, and a forwarded
// Unix socket is the agent that path offers locally.
func connectSSH(o remoteOptions, path string, req control.SSHSession, cmdline []string) error {
	dir, err := os.MkdirTemp("", "garm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if o.identity == "" {
		o.identity = "~/.ssh/garm-client"
	}
	config, err := sshConfig(dir, sshPath(o.identity), o.acceptNew)
	if err != nil {
		return err
	}
	if err = o.resolve(config); err != nil {
		return err
	}
	if path == "" {
		path = filepath.Join(dir, "agent")
	}
	args := []string{"-F", config, "-T", "-o", "ExitOnForwardFailure=yes", "-p", strconv.Itoa(o.port)}
	if o.knownHosts != "" {
		args = append(args, "-o", "UserKnownHostsFile="+sshPath(o.knownHosts))
	}
	// ssh forwards the agent to a socket of our own, and the relay serves the
	// path programs use, so it can tell Garm who is asking.
	forwarded := filepath.Join(dir, "forwarded")
	local, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer local.Close()
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	args = append(args, "-L", forwarded+":"+control.SSHAgentPath, "--", o.host)
	ssh := exec.Command("ssh", append(args, req.Command()...)...)
	ssh.Stderr = os.Stderr
	out, err := ssh.StdoutPipe()
	if err != nil {
		return err
	}
	if err = ssh.Start(); err != nil {
		return err
	}
	ready, exited := make(chan bool, 1), make(chan struct{})
	var exit error
	go func() {
		r := bufio.NewReader(out)
		line, _ := r.ReadString('\n')
		ready <- line == control.SSHReady+"\n"
		io.Copy(io.Discard, r)
		exit = ssh.Wait()
		close(exited)
	}()
	defer func() {
		ssh.Process.Signal(syscall.SIGTERM)
		<-exited
	}()
	if !<-ready {
		// ssh or the server has already said why on standard error.
		ssh.Process.Signal(syscall.SIGTERM)
		<-exited
		if exit == nil {
			return errors.New("Garm did not confirm the session")
		}
		return exit
	}
	go relay(local, forwarded, describeRequester)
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
	case <-exited:
		return errors.New("Garm connection closed")
	}
}
