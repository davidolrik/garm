// Package store keeps users, passkeys, key metadata, sessions and grants in
// SQLite. Private keys are never stored here.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

var nameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// ValidName guards every name that ends up in a path or a socket name.
func ValidName(kind, n string) error {
	if !nameRE.MatchString(n) || strings.Contains(n, "..") {
		return fmt.Errorf("bad %s name %q: use letters, digits, '.', '_' and '-' (max 64)", kind, n)
	}
	return nil
}

const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

type User struct {
	ID      int64
	Name    string
	Role    string
	UID     int // Unix account; -1 = none
	Handle  []byte
	Created time.Time
	// The profile is only for display. Name stays the identity everywhere else.
	FullName string
	Email    string
}

func (u *User) Admin() bool { return u != nil && u.Role == RoleAdmin }

// DisplayName is the full name when the user has set one, else the username.
func (u *User) DisplayName() string {
	if u.FullName != "" {
		return u.FullName
	}
	return u.Name
}

type Passkey struct {
	ID      int64
	UserID  int64
	Name    string
	CredID  []byte
	Data    []byte // JSON of webauthn.Credential
	Created time.Time
}

type Key struct {
	ID          int64
	OwnerID     int64
	Owner       string
	Name        string
	Fingerprint string
	PublicKey   string // authorized_keys line
	Created     time.Time
}

type Session struct {
	Remote           bool
	Client, ClientFP string
	ID               int64
	Name             string
	OwnerID          int64
	Owner            string
	Keys             []string // empty = all of the owner's keys
	Created          time.Time
	Expires          time.Time
}

type Grant struct {
	ID        int64
	SessionID int64
	RuleID    string
	Rule      string
	Scope     string
	HostFP    string
	Host      string
	Expires   time.Time
	By        string
}

type PushSub struct {
	ID       int64
	UserID   int64
	Endpoint string
	P256dh   string
	Auth     string
}

type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS web_rules (
 id INTEGER PRIMARY KEY CHECK(id=1),
 data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS host_keys (
 host TEXT PRIMARY KEY,
 public_key BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
  uid INTEGER UNIQUE, handle BLOB NOT NULL, created INTEGER NOT NULL,
  full_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS passkeys (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, cred_id BLOB NOT NULL UNIQUE, data BLOB NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS keys (
  id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, fingerprint TEXT NOT NULL, pubkey TEXT NOT NULL, created INTEGER NOT NULL,
  UNIQUE(owner_id, name));
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  keys TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, expires INTEGER NOT NULL, ended INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS sessions_live ON sessions(owner_id, name) WHERE ended IS NULL;
CREATE TABLE IF NOT EXISTS clients (
 owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, PRIMARY KEY(owner_id,name));
CREATE TABLE IF NOT EXISTS remote_sessions (session_id INTEGER PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS session_clients (
 session_id INTEGER PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
 name TEXT NOT NULL, fingerprint TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS grants (
  id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL, rule TEXT NOT NULL, scope TEXT NOT NULL, host_fp TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '', expires INTEGER NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS enroll_tokens (
  hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS web_sessions (
  hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS push_subs (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	// One writer keeps SQLite simple and is plenty for this workload.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	// Older databases lack the column. The error for an existing one is expected.
	db.Exec(`ALTER TABLE web_sessions ADD COLUMN cred_id BLOB`)
	db.Exec(`ALTER TABLE users ADD COLUMN full_name TEXT NOT NULL DEFAULT ''`)
	db.Exec(`ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''`)
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func unix(t time.Time) int64 { return t.Unix() }
func ts(v int64) time.Time   { return time.Unix(v, 0) }

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func NewToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---- users

const userCols = `id, name, role, COALESCE(uid, -1), handle, created, full_name, email`

func scanUser(r interface{ Scan(...any) error }) (*User, error) {
	var u User
	var c int64
	if err := r.Scan(&u.ID, &u.Name, &u.Role, &u.UID, &u.Handle, &c, &u.FullName, &u.Email); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.Created = ts(c)
	return &u, nil
}

func (s *Store) AddUser(name, role string, uid int) (*User, error) {
	if err := ValidName("user", name); err != nil {
		return nil, err
	}
	handle := make([]byte, 16)
	rand.Read(handle)
	var u any
	if uid >= 0 {
		u = uid
	}
	res, err := s.db.Exec(`INSERT INTO users(name, role, uid, handle, created) VALUES(?,?,?,?,?)`,
		name, role, u, handle, unix(time.Now()))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("user %q or uid %d already exists", name, uid)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.UserByID(id)
}

func (s *Store) UserByID(id int64) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id=?`, id))
}
func (s *Store) UserByName(n string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE name=?`, n))
}
func (s *Store) UserByUID(uid int) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE uid=?`, uid))
}
func (s *Store) UserByHandle(h []byte) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE handle=?`, h))
}

func (s *Store) Users() ([]*User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) RemoveUser(id int64) error {
	_, err := s.db.Exec(`DELETE FROM users WHERE id=?`, id)
	return err
}

func (s *Store) CountAdmins() (n int, err error) {
	err = s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE role=?`, RoleAdmin).Scan(&n)
	return
}

// ---- passkeys

func (s *Store) AddPasskey(userID int64, name string, credID, data []byte) error {
	_, err := s.db.Exec(`INSERT INTO passkeys(user_id, name, cred_id, data, created) VALUES(?,?,?,?,?)`,
		userID, name, credID, data, unix(time.Now()))
	return err
}

func (s *Store) Passkeys(userID int64) ([]Passkey, error) {
	rows, err := s.db.Query(`SELECT id, user_id, name, cred_id, data, created FROM passkeys WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		var c int64
		if err := rows.Scan(&p.ID, &p.UserID, &p.Name, &p.CredID, &p.Data, &c); err != nil {
			return nil, err
		}
		p.Created = ts(c)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) UpdatePasskey(credID, data []byte) error {
	_, err := s.db.Exec(`UPDATE passkeys SET data=? WHERE cred_id=?`, data, credID)
	return err
}

func (s *Store) RemovePasskey(userID, id int64) error {
	res, err := s.db.Exec(`DELETE FROM passkeys WHERE user_id=? AND id=?`, userID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- keys

const keyCols = `k.id, k.owner_id, u.name, k.name, k.fingerprint, k.pubkey, k.created`

func scanKey(r interface{ Scan(...any) error }) (*Key, error) {
	var k Key
	var c int64
	if err := r.Scan(&k.ID, &k.OwnerID, &k.Owner, &k.Name, &k.Fingerprint, &k.PublicKey, &c); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	k.Created = ts(c)
	return &k, nil
}

func (s *Store) AddKey(ownerID int64, name, fp, pub string) error {
	_, err := s.db.Exec(`INSERT INTO keys(owner_id, name, fingerprint, pubkey, created) VALUES(?,?,?,?,?)`,
		ownerID, name, fp, pub, unix(time.Now()))
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return fmt.Errorf("key %q already exists", name)
	}
	return err
}

func (s *Store) Keys(ownerID int64) ([]*Key, error) {
	rows, err := s.db.Query(`SELECT `+keyCols+` FROM keys k JOIN users u ON u.id=k.owner_id WHERE k.owner_id=? ORDER BY k.name`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Key
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) KeyByName(ownerID int64, name string) (*Key, error) {
	return scanKey(s.db.QueryRow(`SELECT `+keyCols+` FROM keys k JOIN users u ON u.id=k.owner_id WHERE k.owner_id=? AND k.name=?`, ownerID, name))
}

func (s *Store) RemoveKey(id int64) error {
	_, err := s.db.Exec(`DELETE FROM keys WHERE id=?`, id)
	return err
}

// ---- sessions

const sessCols = `s.id, s.name, s.owner_id, u.name, s.keys, s.created, s.expires,
 COALESCE((SELECT name FROM session_clients WHERE session_id=s.id),''),
 COALESCE((SELECT fingerprint FROM session_clients WHERE session_id=s.id),''), EXISTS(SELECT 1 FROM remote_sessions WHERE session_id=s.id)`

func scanSession(r interface{ Scan(...any) error }) (*Session, error) {
	var x Session
	var keys string
	var c, e int64
	if err := r.Scan(&x.ID, &x.Name, &x.OwnerID, &x.Owner, &keys, &c, &e, &x.Client, &x.ClientFP, &x.Remote); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if keys != "" {
		x.Keys = strings.Split(keys, ",")
	}
	x.Created, x.Expires = ts(c), ts(e)
	return &x, nil
}

func (s *Store) AddSession(ownerID int64, name string, keys []string, expires time.Time, client Client, remote bool) (*Session, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO sessions(name, owner_id, keys, created, expires) VALUES(?,?,?,?,?)`,
		name, ownerID, strings.Join(keys, ","), unix(time.Now()), unix(expires))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("session %q already exists", name)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	if remote {
		if _, err = tx.Exec("INSERT INTO remote_sessions(session_id) VALUES(?)", id); err != nil {
			return nil, err
		}
	}
	if client.Name != "" {
		if _, err = tx.Exec("INSERT INTO session_clients(session_id,name,fingerprint) VALUES(?,?,?)", id, client.Name, client.Fingerprint); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return s.SessionByID(id)
}

func (s *Store) SessionByID(id int64) (*Session, error) {
	return scanSession(s.db.QueryRow(`SELECT `+sessCols+` FROM sessions s JOIN users u ON u.id=s.owner_id WHERE s.id=? AND s.ended IS NULL`, id))
}

// LiveSessions lists sessions that have not ended; ownerID 0 means everyone's.
func (s *Store) LiveSessions(ownerID int64) ([]*Session, error) {
	rows, err := s.db.Query(`SELECT `+sessCols+` FROM sessions s JOIN users u ON u.id=s.owner_id
		WHERE s.ended IS NULL AND (?=0 OR s.owner_id=?) ORDER BY s.created`, ownerID, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		x, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// EndSession marks the session over and drops its grants.
func (s *Store) EndSession(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE sessions SET ended=? WHERE id=? AND ended IS NULL`, unix(time.Now()), id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM grants WHERE session_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- grants

func (s *Store) AddGrant(g Grant) error {
	_, err := s.db.Exec(`INSERT INTO grants(session_id, rule_id, rule, scope, host_fp, host, expires, by) VALUES(?,?,?,?,?,?,?,?)`,
		g.SessionID, g.RuleID, g.Rule, g.Scope, g.HostFP, g.Host, unix(g.Expires), g.By)
	return err
}

// FindGrant reports a live grant for this session and rule. A session+host
// grant only counts for the host key it was given for.
func (s *Store) FindGrant(sessionID int64, ruleID, hostFP string) (*Grant, error) {
	rows, err := s.db.Query(`SELECT id, scope, host_fp, host, expires, by, rule FROM grants
		WHERE session_id=? AND rule_id=? AND expires>?`, sessionID, ruleID, unix(time.Now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		g := Grant{SessionID: sessionID, RuleID: ruleID}
		var e int64
		if err := rows.Scan(&g.ID, &g.Scope, &g.HostFP, &g.Host, &e, &g.By, &g.Rule); err != nil {
			return nil, err
		}
		g.Expires = ts(e)
		if g.Scope == "session" || (g.Scope == "session+host" && hostFP != "" && g.HostFP == hostFP) {
			return &g, nil
		}
	}
	return nil, rows.Err()
}

func (s *Store) Grants(sessionID int64) ([]Grant, error) {
	rows, err := s.db.Query(`SELECT id, rule_id, rule, scope, host_fp, host, expires, by FROM grants
		WHERE session_id=? AND expires>? ORDER BY id`, sessionID, unix(time.Now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		g := Grant{SessionID: sessionID}
		var e int64
		if err := rows.Scan(&g.ID, &g.RuleID, &g.Rule, &g.Scope, &g.HostFP, &g.Host, &e, &g.By); err != nil {
			return nil, err
		}
		g.Expires = ts(e)
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) PruneExpired() {
	now := unix(time.Now())
	s.db.Exec(`DELETE FROM grants WHERE expires<=?`, now)
	s.db.Exec(`DELETE FROM enroll_tokens WHERE expires<=?`, now)
	s.db.Exec(`DELETE FROM web_sessions WHERE expires<=?`, now)
}

// ---- one-time enrolment links

func (s *Store) NewEnrollToken(u *User, ttl time.Duration) (string, error) {
	t := NewToken()
	res, err := s.db.Exec(`INSERT INTO enroll_tokens(hash, user_id, expires)
 SELECT ?,id,? FROM users WHERE id=? AND handle=? AND role=?`,
		hashToken(t), unix(time.Now().Add(ttl)), u.ID, u.Handle, u.Role)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", ErrNotFound
	}
	return t, nil
}

// PeekEnrollToken returns the user a valid token is for, without using it up.
func (s *Store) PeekEnrollToken(t string) (*User, error) {
	var uid int64
	err := s.db.QueryRow(`SELECT user_id FROM enroll_tokens WHERE hash=? AND expires>?`,
		hashToken(t), unix(time.Now())).Scan(&uid)
	if err != nil {
		return nil, ErrNotFound
	}
	return s.UserByID(uid)
}

// EnrollPasskey consumes the invitation and saves the credential atomically.
// A concurrent replacement must see either the unused token or the passkey.
func (s *Store) EnrollPasskey(token string, u *User, name string, credID, data []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM enroll_tokens WHERE hash=? AND expires>? AND user_id=?
 AND EXISTS(SELECT 1 FROM users WHERE id=? AND handle=?)`, hashToken(token), unix(time.Now()), u.ID, u.ID, u.Handle)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`INSERT INTO passkeys(user_id,name,cred_id,data,created) VALUES(?,?,?,?,?)`, u.ID, name, credID, data, unix(time.Now())); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- web sign-in sessions

// NewWebSession records the passkey that signed in, so later answers can name it.
func (s *Store) NewWebSession(userID int64, credID []byte, ttl time.Duration) (string, error) {
	t := NewToken()
	_, err := s.db.Exec(`INSERT INTO web_sessions(hash, user_id, expires, cred_id) VALUES(?,?,?,?)`,
		hashToken(t), userID, unix(time.Now().Add(ttl)), credID)
	return t, err
}

func (s *Store) WebSessionUser(t string) (*User, error) {
	var uid int64
	err := s.db.QueryRow(`SELECT user_id FROM web_sessions WHERE hash=? AND expires>?`,
		hashToken(t), unix(time.Now())).Scan(&uid)
	if err != nil {
		return nil, ErrNotFound
	}
	return s.UserByID(uid)
}

// PasskeyName returns the current name of a credential, or "" if unknown.
func (s *Store) PasskeyName(credID []byte) string {
	var name string
	s.db.QueryRow(`SELECT name FROM passkeys WHERE cred_id=?`, credID).Scan(&name)
	return name
}

// WebSessionPasskey names the passkey a web session signed in with, or "".
func (s *Store) WebSessionPasskey(t string) string {
	var name string
	s.db.QueryRow(`SELECT p.name FROM web_sessions w JOIN passkeys p ON p.cred_id=w.cred_id AND p.user_id=w.user_id
 WHERE w.hash=? AND w.expires>?`, hashToken(t), unix(time.Now())).Scan(&name)
	return name
}

func (s *Store) DropWebSession(t string) {
	s.db.Exec(`DELETE FROM web_sessions WHERE hash=?`, hashToken(t))
}

func (s *Store) DropWebSessions(userID int64) {
	s.db.Exec(`DELETE FROM web_sessions WHERE user_id=?`, userID)
}

// ---- web push

func (s *Store) SavePushSub(p PushSub) error {
	_, err := s.db.Exec(`INSERT INTO push_subs(user_id, endpoint, p256dh, auth) VALUES(?,?,?,?)
		ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id, p256dh=excluded.p256dh, auth=excluded.auth`,
		p.UserID, p.Endpoint, p.P256dh, p.Auth)
	return err
}

func (s *Store) PushSubs(userID int64) ([]PushSub, error) {
	rows, err := s.db.Query(`SELECT id, user_id, endpoint, p256dh, auth FROM push_subs WHERE user_id=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PushSub
	for rows.Next() {
		var p PushSub
		if err := rows.Scan(&p.ID, &p.UserID, &p.Endpoint, &p.P256dh, &p.Auth); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DropPushSub(endpoint string) {
	s.db.Exec(`DELETE FROM push_subs WHERE endpoint=?`, endpoint)
}

// ---- settings

func (s *Store) Setting(key string) string {
	var v string
	s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}
