package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestUserProfile(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "garm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	u, err := st.AddUser("david", RoleAdmin, -1)
	if err != nil {
		t.Fatal(err)
	}

	// A new account has no profile and shows its username.
	if u.FullName != "" || u.Email != "" || u.DisplayName() != "david" {
		t.Fatalf("new user has profile %q %q, shown as %q", u.FullName, u.Email, u.DisplayName())
	}

	if err := st.SetProfile(u.ID, "David Olrik", "david@example.org"); err != nil {
		t.Fatal(err)
	}
	u, _ = st.UserByName("david")
	if u.FullName != "David Olrik" || u.Email != "david@example.org" || u.DisplayName() != "David Olrik" {
		t.Fatalf("saved profile reads %q %q, shown as %q", u.FullName, u.Email, u.DisplayName())
	}

	// Clearing the name falls back to the username.
	if err := st.SetProfile(u.ID, "", ""); err != nil {
		t.Fatal(err)
	}
	if u, _ = st.UserByID(u.ID); u.DisplayName() != "david" || u.Email != "" {
		t.Fatalf("cleared profile reads %q %q", u.DisplayName(), u.Email)
	}
	if err := st.SetProfile(u.ID+1, "Nobody", ""); err != ErrNotFound {
		t.Fatalf("profile of a missing user: %v", err)
	}
}

func TestOpenAddsProfileColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "garm.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// The users table as databases without profiles have it.
	for _, q := range []string{
		`CREATE TABLE users (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
  uid INTEGER UNIQUE, handle BLOB NOT NULL, created INTEGER NOT NULL)`,
		`INSERT INTO users(name, role, handle, created) VALUES('david','admin',x'01',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	u, err := st.UserByName("david")
	if err != nil || u.FullName != "" || u.Email != "" {
		t.Fatalf("existing user reads %+v, %v", u, err)
	}
	if err := st.SetProfile(u.ID, "David Olrik", "david@example.org"); err != nil {
		t.Fatal(err)
	}
}

func TestValidProfile(t *testing.T) {
	p, err := ValidProfile(" David Olrik ", " David@Example.org ")
	if err != nil || p.FullName != "David Olrik" || p.Email != "David@Example.org" {
		t.Fatalf("valid profile gave %+v, %v", p, err)
	}
	if p, err := ValidProfile("", ""); err != nil || p != (Profile{}) {
		t.Fatalf("empty profile gave %+v, %v", p, err)
	}
	for _, bad := range []Profile{
		{"David Olrik", "not an address"},
		{"David Olrik", "David <david@example.org>"},
		{strings.Repeat("x", 81), ""},
		{"David\nOlrik", ""},
		{"", strings.Repeat("x", 250) + "@example.org"},
	} {
		if _, err := ValidProfile(bad.FullName, bad.Email); err == nil {
			t.Errorf("profile %q %q was accepted", bad.FullName, bad.Email)
		}
	}
}
