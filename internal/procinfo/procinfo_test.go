package procinfo_test

import (
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"

	"go.olrik.dev/garm/internal/procinfo"
)

func TestArgs(t *testing.T) {
	// Another process of this user, started with arguments we know.
	cmd := exec.Command("sleep", "30", "31")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start sleep:", err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	// Start returns as soon as the new program is being loaded, which on Linux
	// can be before its arguments are in place. Give it a moment.
	var got []string
	for range 200 {
		if got = procinfo.Args(cmd.Process.Pid); len(got) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !reflect.DeepEqual(got, []string{"sleep", "30", "31"}) {
		t.Errorf("Args of sleep = %q", got)
	}
	if got := procinfo.Args(os.Getpid()); len(got) == 0 || got[0] != os.Args[0] {
		t.Errorf("Args of this process = %q, want %q first", got, os.Args[0])
	}
	if got := procinfo.Args(0); got != nil {
		t.Errorf("Args of no process = %q", got)
	}
}
