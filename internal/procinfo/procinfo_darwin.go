//go:build darwin

package procinfo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func peer(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var p Peer
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		var cred *unix.Xucred
		cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if cerr != nil {
			return
		}
		p.UID = int(cred.Uid)
		// The PID is context only; ignore a failure to read it.
		p.PID, _ = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return Peer{}, err
	}
	return p, cerr
}

func stat(pid int) (name string, ppid int, err error) {
	out, err := exec.Command("/bin/ps", "-o", "ppid=,comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", 0, err
	}
	f := strings.SplitN(strings.TrimSpace(string(out)), " ", 2)
	if len(f) != 2 {
		return "", 0, fmt.Errorf("bad ps output for %d", pid)
	}
	ppid, err = strconv.Atoi(strings.TrimSpace(f[0]))
	return filepath.Base(strings.TrimSpace(f[1])), ppid, err
}

// args reads kern.procargs2: the argument count, the executable path padded
// with NULs, then the arguments, each ending in a NUL.
func args(pid int) []string {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 4 {
		return nil
	}
	argc := int(binary.NativeEndian.Uint32(b))
	b = b[4:]
	end := bytes.IndexByte(b, 0)
	if end < 0 {
		return nil
	}
	b = bytes.TrimLeft(b[end:], "\x00")
	var out []string
	for len(out) < argc {
		end := bytes.IndexByte(b, 0)
		if end < 0 {
			return nil
		}
		out = append(out, string(b[:end]))
		b = b[end+1:]
	}
	return out
}

func cwd(pid int) string { return "" }
