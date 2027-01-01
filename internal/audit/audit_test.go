package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestRotationKeepsEveryLineWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, 2000, 3)
	if err != nil {
		t.Fatal(err)
	}
	const n = 200
	for i := 0; i < n; i++ {
		if err := l.Append(Entry{Event: "sign", User: "david", Session: fmt.Sprint("s", i%2), Decision: "allow", Detail: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	files, _ := filepath.Glob(path + "*")
	if len(files) != 4 { // current + 3 kept
		t.Fatalf("%d log files, want 4: %v", len(files), files)
	}
	for _, f := range files {
		st, _ := os.Stat(f)
		if st.Size() > 2000 {
			t.Errorf("%s is %d bytes, over the limit", f, st.Size())
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s is mode %o", f, st.Mode().Perm())
		}
		fh, _ := os.Open(f)
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			var e Entry
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil || e.Time.IsZero() {
				t.Fatalf("%s: bad line %q", f, sc.Text())
			}
		}
		fh.Close()
	}
	// Tail filters, and returns the newest entries oldest-first.
	l, _ = Open(path, 2000, 3)
	defer l.Close()
	got := l.Tail(3, func(e Entry) bool { return e.Session == "s1" })
	if len(got) != 3 || got[2].Detail != fmt.Sprint(n-1) || got[0].Detail != fmt.Sprint(n-5) {
		t.Fatalf("tail = %+v", got)
	}
	// A follower gets new entries.
	ch, stop := l.Subscribe()
	defer stop()
	l.Append(Entry{Event: "sign", Decision: "deny", Detail: "live"})
	if e := <-ch; e.Detail != "live" {
		t.Fatalf("follower got %+v", e)
	}
}
