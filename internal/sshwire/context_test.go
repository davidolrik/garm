package sshwire_test

import (
	"reflect"
	"strings"
	"testing"

	"go.olrik.dev/garm/internal/sshwire"
)

func TestClientContext(t *testing.T) {
	sent := sshwire.ClientContext{Host: "pve01.home.example.org", Process: []string{"ssh", "zsh"}, Cwd: "/home/david"}
	got, err := sshwire.ParseClientContext(sent.Marshal())
	if err != nil || !reflect.DeepEqual(got, sent) {
		t.Fatalf("round trip gave %+v, %v", got, err)
	}
	if !(sshwire.ClientContext{}).Empty() || sent.Empty() {
		t.Error("Empty is wrong")
	}

	// The client is not trusted: what cannot be a host name, a process name or
	// a path is dropped, and the chain is kept short.
	long := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	got, err = sshwire.ParseClientContext(sshwire.ClientContext{
		Host: "not a host", Process: append([]string{"ss\x1bh", strings.Repeat("x", 65), ""}, long...), Cwd: "/tmp/\nfake",
	}.Marshal())
	if err != nil || got.Host != "" || got.Cwd != "" || !reflect.DeepEqual(got.Process, long[:6]) {
		t.Fatalf("untrusted context gave %+v, %v", got, err)
	}

	for _, bad := range [][]byte{nil, []byte("not json"), []byte(`{"host":"` + strings.Repeat("x", 5000) + `"}`)} {
		if _, err := sshwire.ParseClientContext(bad); err == nil {
			t.Errorf("context %.20q was accepted", bad)
		}
	}
}
