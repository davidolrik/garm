package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/hostkey"
	"go.olrik.dev/garm/internal/procinfo"
	"go.olrik.dev/garm/internal/sshwire"
)

// relay serves the local agent socket and passes each connection on to the
// one forwarded to Garm. The agent protocol never says who is asking or for
// which host, and Garm cannot see this machine, so the relay tells it first.
// What it says is a hint for people: Garm does not decide anything on it.
func relay(l net.Listener, upstream string, describe func(pid int) sshwire.ClientContext) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go relayConn(c.(*net.UnixConn), upstream, describe)
	}
}

func relayConn(local *net.UnixConn, upstream string, describe func(pid int) sshwire.ClientContext) {
	defer local.Close()
	up, err := net.Dial("unix", upstream)
	if err != nil {
		return
	}
	defer up.Close()
	// Only describe our own processes: the command line of one is run again below.
	if peer, err := procinfo.PeerOf(local); err == nil && peer.UID == os.Getuid() {
		if c := describe(peer.PID); !c.Empty() {
			if err := sendContext(up, c); err != nil {
				return
			}
		}
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, local); done <- struct{}{} }()
	go func() { io.Copy(local, up); done <- struct{}{} }()
	<-done
}

// sendContext writes the extension request and takes its one answer off the
// connection, so the requester only ever sees answers to its own requests. A
// server that does not know the extension answers with a failure, which
// changes nothing for what follows. The message is framed here because the
// agent package's client keeps reading from a connection it has been given.
func sendContext(up net.Conn, c sshwire.ClientContext) error {
	const agentcExtension = 27
	body := ssh.Marshal(struct {
		Type byte
		Name string
	}{agentcExtension, sshwire.ClientContextExt})
	body = append(body, c.Marshal()...)
	up.SetDeadline(time.Now().Add(10 * time.Second))
	defer up.SetDeadline(time.Time{})
	if _, err := up.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)); err != nil {
		return err
	}
	var size [4]byte
	if _, err := io.ReadFull(up, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > 1<<16 {
		return errors.New("oversized answer to the client context")
	}
	_, err := io.CopyN(io.Discard, up, int64(n))
	return err
}

// describeRequester gathers what this machine knows about the process behind
// an agent connection.
func describeRequester(pid int) sshwire.ClientContext {
	c := sshwire.ClientContext{Cwd: procinfo.Cwd(pid)}
	var wg sync.WaitGroup
	wg.Go(func() { c.Process = procinfo.Chain(pid) })
	wg.Go(func() { c.Host = sshDestination(procinfo.Args(pid), c.Cwd) })
	wg.Wait()
	return c
}

// sshDestination returns the host name an ssh process with these arguments
// connects to, as ssh itself resolves it: aliases, HostName and HostKeyAlias
// from the configuration apply. It asks ssh by running the same command line
// with -G, which prints the resulting configuration and exits.
func sshDestination(args []string, dir string) string {
	if len(args) < 2 || filepath.Base(args[0]) != "ssh" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", append([]string{"-G"}, args[1:]...)...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	var host, alias string
	for line := range strings.SplitSeq(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "hostname "); ok {
			host = v
		} else if v, ok := strings.CutPrefix(line, "hostkeyalias "); ok {
			alias = v
		}
	}
	// known_hosts files a host key under the alias when one is set.
	if alias != "" {
		host = alias
	}
	if !hostkey.ValidHost(host) {
		return ""
	}
	return host
}
