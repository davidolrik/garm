package procinfo_test

import (
	"os"
	"os/exec"
	"reflect"
	"testing"

	"go.olrik.dev/garm/internal/procinfo"
)

func TestArgs(t *testing.T) {
	// Another process of this user, started with arguments we know.
	cmd := exec.Command("sleep", "30", "31")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start sleep:", err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	if got := procinfo.Args(cmd.Process.Pid); !reflect.DeepEqual(got, []string{"sleep", "30", "31"}) {
		t.Errorf("Args of sleep = %q", got)
	}
	if got := procinfo.Args(os.Getpid()); len(got) == 0 || got[0] != os.Args[0] {
		t.Errorf("Args of this process = %q, want %q first", got, os.Args[0])
	}
	if got := procinfo.Args(0); got != nil {
		t.Errorf("Args of no process = %q", got)
	}
}
