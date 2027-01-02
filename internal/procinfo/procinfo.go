// Package procinfo identifies the process on the other end of a Unix socket.
//
// Only the UID is a security input. The PID, the process names and the working
// directory are context for the person approving: a client can name itself
// anything, and none of it is visible from inside a container.
package procinfo

import (
	"net"

	"golang.org/x/sys/unix"
)

type Peer struct {
	UID int
	PID int // 0 when unknown
}

func PeerOf(c *net.UnixConn) (Peer, error) { return peer(c) }

// Chain returns the process name and its ancestors, nearest first:
// ["ssh", "git", "claude"]. It stops at init and after a few levels.
func Chain(pid int) []string {
	var out []string
	for i := 0; i < 6 && pid > 1; i++ {
		name, ppid, err := stat(pid)
		if err != nil {
			break
		}
		out = append(out, name)
		pid = ppid
	}
	return out
}

// Cwd is the working directory of pid, or "" when it cannot be read (it
// usually cannot when the daemon runs as its own user).
func Cwd(pid int) string {
	if pid <= 1 {
		return ""
	}
	return cwd(pid)
}

// Args is the command line of pid, or nil when it cannot be read, as for a
// process of another user.
func Args(pid int) []string {
	if pid <= 1 {
		return nil
	}
	return args(pid)
}

// Hungup reports whether the peer has closed the connection, without
// consuming anything from it.
func Hungup(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return true
	}
	gone := false
	_ = raw.Control(func(fd uintptr) {
		var b [1]byte
		n, _, err := unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
		gone = n == 0 && err == nil
	})
	return gone
}
