// Package daemon is `garm serve`: it owns the keys, one socket per agent
// session, the control socket and the policy.
package daemon

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"go.olrik.dev/garm/internal/approval"
	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/config"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/keystore"
	"go.olrik.dev/garm/internal/policy"
	"go.olrik.dev/garm/internal/procinfo"
	"go.olrik.dev/garm/internal/store"
)

type liveSession struct {
	s        *store.Session
	ownerUID int
	path     string
	ln       *net.UnixListener
	timer    *time.Timer
	conns    map[net.Conn]struct{}
}

type Daemon struct {
	remote     *sshListener
	clientHost ssh.Signer
	usersMu    sync.Mutex
	Cfg        *config.Config
	Store      *store.Store
	Keys       *keystore.Store
	Audit      *audit.Log
	Broker     *approval.Broker
	Log        *slog.Logger

	euid int
	// isOperator: root and the daemon's own account already own the keys and
	// the policy files, so the control socket gates nothing for them.
	isOperator func(uid int) bool
	pol        atomic.Pointer[policy.Policy]
	hosts      atomic.Pointer[knownHosts]
	keysMu     sync.Mutex
	configMu   sync.Mutex // serialize reloads and confirmed host and policy changes

	mu   sync.Mutex
	live map[int64]*liveSession
	ctl  net.Listener
}

// New opens state and loads policy. It creates no sockets yet.
func New(cfg *config.Config, log *slog.Logger) (*Daemon, error) {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	// The state directory holds the keys: keep it to the daemon's account
	// whatever the umask was. SQLite gives its journal files the mode of the
	// database file, so creating that file privately covers them too.
	if err := os.Chmod(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(cfg.StateDir, "garm.db")
	if f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, err
	} else {
		f.Chmod(0o600)
		f.Close()
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	ks, err := keystore.Open(filepath.Join(cfg.StateDir, "keys"))
	if err != nil {
		return nil, err
	}
	al, err := audit.Open(filepath.Join(cfg.StateDir, "audit.log"), int64(cfg.Audit.MaxSizeMB)<<20, cfg.Audit.Keep)
	if err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	host, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	d := &Daemon{clientHost: host, Cfg: cfg, Store: st, Keys: ks, Audit: al, Broker: approval.NewBroker(), Log: log,
		euid: os.Geteuid(), live: map[int64]*liveSession{}}
	d.isOperator = func(uid int) bool { return uid == 0 || uid == d.euid }
	if err := d.Reload(); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Daemon) Policy() *policy.Policy { return d.pol.Load() }

// Reload re-reads policy and known_hosts. On error the old ones stay active.
func (d *Daemon) Reload() error {
	p, err := policy.Load(d.Cfg.PolicyDir)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	d.configMu.Lock()
	defer d.configMu.Unlock()
	kh, err := loadKnownHosts(d.Cfg.KnownHosts)
	if err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	managed, err := d.Store.HostKeys()
	if err != nil {
		return err
	}
	if err = kh.merge(managed); err != nil {
		return err
	}
	web, err := d.Store.WebRules()
	if err != nil {
		return err
	}
	p, err = p.WithWeb(web)
	if err != nil {
		return fmt.Errorf("web rules: %w", err)
	}
	d.pol.Store(p)
	d.hosts.Store(kh)
	return nil
}

// Start creates the runtime directory, restores live sessions and opens the
// control socket.
func (d *Daemon) Start() error {
	for _, dir := range []string{d.Cfg.RuntimeDir, d.Cfg.SessionDir()} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		os.Chmod(dir, 0o755)
	}
	// Sockets left by a previous run are dead; clear them before restoring.
	os.RemoveAll(d.Cfg.SessionDir())
	if err := os.MkdirAll(d.Cfg.SessionDir(), 0o755); err != nil {
		return err
	}
	os.Chmod(d.Cfg.SessionDir(), 0o755)

	sessions, err := d.Store.LiveSessions(0)
	if err != nil {
		return err
	}
	for _, s := range sessions {
		client, err := d.registered(s.OwnerID, s.ClientFP)
		if s.Remote || err != nil || client.Name != s.Client || !s.Expires.After(time.Now()) {
			d.Store.EndSession(s.ID)
			continue
		}
		if _, err := d.listen(s); err != nil {
			d.Log.Error("cannot restore session", "session", s.Name, "err", err)
			d.Store.EndSession(s.ID)
		}
	}

	path := d.Cfg.ControlSocket()
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	// Anyone may connect; the caller's UID decides what they can do.
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return err
	}
	if d.Cfg.SSH.Listen != "" {
		if err := d.startSSH(); err != nil {
			ln.Close()
			return err
		}
	}
	d.ctl = ln
	go d.serveControl(ln)
	go func() {
		for range time.Tick(time.Minute) {
			d.Store.PruneExpired()
		}
	}()
	return nil
}

// Shutdown closes sockets. Sessions stay in the database and come back on
// the next start if they have not expired.
func (d *Daemon) Shutdown() {
	if d.remote != nil {
		d.remote.stop()
	}
	if d.ctl != nil {
		d.ctl.Close()
		os.Remove(d.Cfg.ControlSocket())
	}
	d.mu.Lock()
	for _, l := range d.live {
		l.timer.Stop()
		if l.ln != nil {
			l.ln.Close()
			os.Remove(l.path)
		}
		for c := range l.conns {
			c.Close()
		}
	}
	d.live = map[int64]*liveSession{}
	d.mu.Unlock()
	d.Audit.Close()
	d.Store.Close()
}

// Bootstrap makes the first admin when there are no users, and returns a
// one-time enrolment link for them ("" when nothing was created).
func (d *Daemon) Bootstrap() (string, error) {
	users, err := d.Store.Users()
	if err != nil || len(users) > 0 {
		return "", err
	}
	uid := -1
	if d.Cfg.Bootstrap.UID != nil {
		uid = *d.Cfg.Bootstrap.UID
	}
	u, err := d.Store.AddUser(d.Cfg.Bootstrap.User, store.RoleAdmin, uid)
	if err != nil {
		return "", err
	}
	d.Log.Info("created bootstrap admin", "user", u.Name, "uid", uid)
	return d.EnrollLink(u)
}

func (d *Daemon) EnrollLink(u *store.User) (string, error) {
	if d.Cfg.Web.Origin == "" {
		return "", errors.New("the web app is off: set web.origin (or GARM_WEB_ORIGIN) to enrol passkeys")
	}
	t, err := d.Store.NewEnrollToken(u, 10*time.Minute)
	if err != nil {
		return "", err
	}
	return d.Cfg.Web.Origin + "/enroll/" + t, nil
}

// ---- sessions

// NewSession creates a session and its socket.
func (d *Daemon) NewSession(owner *store.User, name string, keys []string, ttl time.Duration) (*store.Session, string, error) {
	return d.newSession(owner, name, keys, ttl, "", false)
}

func (d *Daemon) newSession(owner *store.User, name string, keys []string, ttl time.Duration, fp string, remote bool) (*store.Session, string, error) {
	d.usersMu.Lock()
	defer d.usersMu.Unlock()
	client, err := d.registered(owner.ID, fp)
	if err != nil {
		return nil, "", err
	}
	current, err := d.Store.UserByHandle(owner.Handle)
	if err != nil || current.UID != owner.UID {
		return nil, "", errors.New("session owner changed")
	}
	if err := store.ValidName("session", name); err != nil {
		return nil, "", err
	}
	for _, k := range keys {
		if _, err := d.Store.KeyByName(owner.ID, k); err != nil {
			return nil, "", fmt.Errorf("no key named %q", k)
		}
	}
	s, err := d.Store.AddSession(owner.ID, name, keys, time.Now().Add(ttl), client, remote)
	if err != nil {
		return nil, "", err
	}
	path, err := d.listen(s)
	if err != nil {
		d.Store.EndSession(s.ID)
		return nil, "", err
	}
	d.Audit.Append(audit.Entry{Event: "session", Client: s.Client, User: owner.Name, Session: name, Decision: "start",
		Detail: fmt.Sprintf("created, ttl %s", ttl.Round(time.Second))})
	d.Broker.Changed()
	return s, path, nil
}

// A registered socket must stay distinct from an ordinary agent if its name is
// reused between setup and dial. '@' cannot occur in a user-supplied name.
func (d *Daemon) sessionSocket(s *store.Session) string {
	if s.Remote {
		return ""
	}
	name := s.Name
	if s.ClientFP != "" {
		name = fmt.Sprintf("@%d", s.ID)
	}
	return d.Cfg.SessionSocket(s.Owner, name)
}

func (d *Daemon) listen(s *store.Session) (string, error) {
	if s.Remote {
		d.track(&liveSession{s: s, conns: map[net.Conn]struct{}{}})
		return "", nil
	}
	owner, err := d.Store.UserByID(s.OwnerID)
	if err != nil {
		return "", err
	}
	path := d.sessionSocket(s)
	if len(path) > 100 {
		return "", fmt.Errorf("socket path too long: %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	os.Chmod(filepath.Dir(path), 0o755)
	os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return "", err
	}
	ln.SetUnlinkOnClose(false)
	// Hand the socket to the owner's account when we can (root or CAP_CHOWN).
	// When we cannot, open the file up and rely on the peer-UID check that
	// every connection gets anyway.
	mode := os.FileMode(0o600)
	if owner.UID >= 0 && owner.UID != d.euid {
		if err := os.Chown(path, owner.UID, -1); err != nil {
			mode = 0o666
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		os.Remove(path)
		return "", err
	}
	l := &liveSession{s: s, ownerUID: owner.UID, path: path, ln: ln, conns: map[net.Conn]struct{}{}}
	d.track(l)
	go d.accept(l)
	return path, nil
}

func (d *Daemon) track(l *liveSession) {
	id := l.s.ID
	d.mu.Lock()
	l.timer = time.AfterFunc(time.Until(l.s.Expires), func() { d.EndSession(id, "expired", "") })
	d.live[id] = l
	d.mu.Unlock()
}

func (d *Daemon) accept(l *liveSession) {
	for {
		conn, err := l.ln.AcceptUnix()
		if err != nil {
			return
		}
		peer, err := procinfo.PeerOf(conn)
		// The socket belongs to one Unix account. With no account on record
		// only the daemon's own account may use it.
		want := l.ownerUID
		if want < 0 {
			want = d.euid
		}
		if err != nil || peer.UID != want {
			d.Audit.Append(audit.Entry{Event: "sign", User: l.s.Owner, Session: l.s.Name, PID: peer.PID,
				Process: procinfo.Chain(peer.PID), Decision: "deny", DecidedBy: "error",
				Detail: fmt.Sprintf("connection from uid %d refused: socket belongs to uid %d", peer.UID, want)})
			conn.Close()
			continue
		}
		d.mu.Lock()
		if _, ok := d.live[l.s.ID]; !ok {
			d.mu.Unlock()
			conn.Close()
			return
		}
		l.conns[conn] = struct{}{}
		d.mu.Unlock()
		go func() {
			g := &gate{d: d, sess: l.s, conn: conn, peer: peer}
			if l.s.ClientFP != "" {
				d.serveClient(conn, g)
			} else {
				agent.ServeAgent(g, conn)
			}
			conn.Close()
			d.mu.Lock()
			delete(l.conns, conn)
			d.mu.Unlock()
		}()
	}
}

// EndSession is the kill switch: the socket goes away, open connections are
// cut, grants are dropped and pending requests are denied.
func (d *Daemon) EndSession(id int64, why, by string) bool {
	d.mu.Lock()
	l, ok := d.live[id]
	delete(d.live, id)
	var conns []net.Conn
	if ok {
		for c := range l.conns {
			conns = append(conns, c)
		}
	}
	d.mu.Unlock()
	if !ok {
		return false
	}
	l.timer.Stop()
	if l.ln != nil {
		l.ln.Close()
		os.Remove(l.path)
	}
	if err := d.Store.EndSession(id); err != nil {
		d.Log.Error("end session", "err", err)
	}
	d.Broker.CancelSession(id)
	for _, c := range conns {
		c.Close()
	}
	d.Audit.Append(audit.Entry{Event: "session", Client: l.s.Client, User: l.s.Owner, Session: l.s.Name, Decision: "end",
		Approver: by, Detail: why})
	d.Broker.Changed()
	return true
}

func (d *Daemon) alive(id int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.live[id]
	return ok
}

// sessionKeys lists the keys a session may use, read fresh each time so a
// removed key stops working at once.
func (d *Daemon) sessionKeys(s *store.Session) ([]*store.Key, error) {
	all, err := d.Store.Keys(s.OwnerID)
	if err != nil || len(s.Keys) == 0 {
		return all, err
	}
	var out []*store.Key
	for _, k := range all {
		for _, n := range s.Keys {
			if k.Name == n {
				out = append(out, k)
			}
		}
	}
	return out, nil
}

// ---- known hosts

type knownHosts struct {
	names   map[string][]string
	entries []control.HostInfo
}

// Names maps a host key to the names it is known under. Hashed entries
// cannot be turned back into names, so they are skipped: keep Garm's
// known_hosts file unhashed.
func (k *knownHosts) Names(key ssh.PublicKey) []string {
	if k == nil || key == nil {
		return nil
	}
	return k.names[string(key.Marshal())]
}

func loadKnownHosts(path string) (*knownHosts, error) {
	kh := &knownHosts{names: map[string][]string{}}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return kh, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		marker, hosts, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
		if err != nil || marker != "" {
			continue // unparsable lines, @cert-authority and @revoked
		}
		id := string(key.Marshal())
		for _, h := range hosts {
			if strings.HasPrefix(h, "|") || strings.ContainsAny(h, "*?!") {
				continue
			}
			if strings.HasPrefix(h, "[") { // [host]:port
				if i := strings.Index(h, "]"); i > 0 {
					h = h[1:i]
				}
			}
			kh.names[id] = append(kh.names[id], h)
			kh.entries = append(kh.entries, control.HostInfo{Host: h, Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)})
		}
	}
	return kh, sc.Err()
}

// watchHangup cancels the returned context when the client goes away, so a
// request nobody waits for leaves the phone.
func watchHangup(conn *net.UnixConn) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if procinfo.Hungup(conn) {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

// ---- what the web app needs

// SessionInfos lists a user's live sessions with their grants.
func (d *Daemon) SessionInfos(ownerID int64) []control.SessionInfo {
	ss, err := d.Store.LiveSessions(ownerID)
	if err != nil {
		return nil
	}
	cc := &ctlConn{d: d}
	out := make([]control.SessionInfo, 0, len(ss))
	for _, s := range ss {
		out = append(out, cc.sessionInfo(s))
	}
	return out
}

// RevokeSession ends a session, but only if it belongs to ownerID.
func (d *Daemon) RevokeSession(ownerID, id int64, by string) bool {
	s, err := d.Store.SessionByID(id)
	if err != nil || s.OwnerID != ownerID {
		return false
	}
	return d.EndSession(id, "revoked", by)
}
