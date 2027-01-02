// Package web is the approval app: a small server-rendered site, signed into
// with passkeys, that answers pending requests from a phone.
package web

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"go.olrik.dev/garm/internal/approval"
	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/config"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/policy"
	"go.olrik.dev/garm/internal/store"
)

//go:embed assets
var assets embed.FS

const (
	cookieName = "garm_session"
	signInTTL  = 12 * time.Hour
)

// Backend is what the web app needs from the daemon.
type Backend interface {
	SSHInfo() (string, string)
	ChangeClient(*store.User, string, string, bool, string) error
	EnrollLink(*store.User) (string, error)
	ChangeUser(string, *store.User, string, int, store.Profile, string) (string, error)
	CreateKey(*store.User, string, bool, []byte, string) (control.KeyInfo, error)
	DeleteKey(*store.User, string, string, string) error
	Policy() *policy.Policy
	SaveRules(policy.WebRules, string, string) error
	HostInfos() []control.HostInfo
	ChangeHost(control.Request, string, func(string, string) error) error
	SessionInfos(ownerID int64) []control.SessionInfo
	RevokeSession(ownerID, id int64, by string) bool
}

type Server struct {
	cfg     *config.Config
	store   *store.Store
	broker  *approval.Broker
	audit   *audit.Log
	backend Backend
	log     *slog.Logger
	wa      *webauthn.WebAuthn
	pages   map[string]*template.Template
	secure  bool

	vapidPub, vapidPriv string
	pushClient          httpDoer
	avatarClient        httpDoer

	mu        sync.Mutex
	ceremony  map[string]ceremony // short-lived WebAuthn state, by random ID
	avatars   map[string]avatar   // Gravatar answers, by address hash
	certMu    sync.RWMutex
	cert      *tls.Certificate
	httpSrvs  []*http.Server
	listeners []net.Listener
}

type ceremony struct {
	change  *adminChange
	data    webauthn.SessionData
	userID  int64
	name    string
	expires time.Time
}

func New(cfg *config.Config, st *store.Store, br *approval.Broker, al *audit.Log, be Backend, log *slog.Logger) (*Server, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID(),
		RPDisplayName: "Garm",
		RPOrigins:     []string{cfg.Web.Origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: %w", err)
	}
	s := &Server{cfg: cfg, store: st, broker: br, audit: al, backend: be, log: log, wa: wa,
		ceremony: map[string]ceremony{}, avatars: map[string]avatar{}, avatarClient: &http.Client{Timeout: 5 * time.Second}, secure: strings.HasPrefix(cfg.Web.Origin, "https://")}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	if err := s.initPush(); err != nil {
		return nil, err
	}
	if cfg.Web.TLSCert != "" {
		if err := s.ReloadCert(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// ReloadCert re-reads the certificate files, so a renewed certificate is
// picked up on SIGHUP without a restart.
func (s *Server) ReloadCert() error {
	if s.cfg.Web.TLSCert == "" {
		return nil
	}
	c, err := tls.LoadX509KeyPair(s.cfg.Web.TLSCert, s.cfg.Web.TLSKey)
	if err != nil {
		return fmt.Errorf("tls certificate: %w", err)
	}
	s.certMu.Lock()
	s.cert = &c
	s.certMu.Unlock()
	return nil
}

// Start listens on every configured address.
func (s *Server) Start() error {
	h := s.Handler()
	for _, addr := range s.cfg.Web.Listen {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("web listen %s: %w", addr, err)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		if s.cfg.Web.TLSCert != "" {
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12,
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					s.certMu.RLock()
					defer s.certMu.RUnlock()
					return s.cert, nil
				}}
			ln = tls.NewListener(ln, srv.TLSConfig)
		}
		s.httpSrvs = append(s.httpSrvs, srv)
		s.listeners = append(s.listeners, ln)
		go srv.Serve(ln)
		s.log.Info("web app listening", "addr", ln.Addr().String(), "tls", s.cfg.Web.TLSCert != "", "origin", s.cfg.Web.Origin)
	}
	return nil
}

func (s *Server) Shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, srv := range s.httpSrvs {
		srv.Shutdown(ctx)
		srv.Close()
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(assets, "assets/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /sw.js", s.serveFile("assets/static/sw.js", "text/javascript"))
	mux.HandleFunc("GET /manifest.webmanifest", s.serveFile("assets/static/manifest.webmanifest", "application/manifest+json"))
	mux.HandleFunc("GET /icons/{name}", s.icon)
	mux.HandleFunc("GET /favicon.ico", s.favicon)
	mux.HandleFunc("GET /favicon.svg", s.serveFile("assets/static/favicon.svg", "image/svg+xml"))
	mux.HandleFunc("GET /apple-touch-icon.png", s.appleIcon)
	mux.HandleFunc("GET /apple-touch-icon-precomposed.png", s.appleIcon)

	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /api/login/begin", s.loginBegin)
	mux.HandleFunc("POST /api/login/finish", s.loginFinish)
	mux.HandleFunc("POST /logout", s.authed(s.logout))
	mux.HandleFunc("GET /enroll/{token}", s.enrollPage)
	mux.HandleFunc("POST /api/enroll/{token}/begin", s.enrollBegin)
	mux.HandleFunc("POST /api/enroll/{token}/finish", s.enrollFinish)

	mux.HandleFunc("GET /{$}", s.authed(s.pendingPage))
	mux.HandleFunc("GET /requests/{id}", s.authed(s.requestPage))
	mux.HandleFunc("GET /api/requests/{id}", s.authed(s.requestSummary))
	mux.HandleFunc("POST /api/requests/{id}/begin", s.authed(s.approveBegin))
	mux.HandleFunc("POST /api/requests/{id}/finish", s.authed(s.approveFinish))
	mux.HandleFunc("POST /api/requests/{id}/deny", s.authed(s.deny))
	mux.HandleFunc("GET /sessions", s.authed(s.sessionsPage))
	mux.HandleFunc("POST /api/sessions/{id}/revoke", s.authed(s.revoke))
	mux.HandleFunc("GET /log", s.authed(s.logPage))
	mux.HandleFunc("GET /clients", s.adminOnly(s.clientsPage))
	mux.HandleFunc("POST /api/clients/begin", s.adminOnly(s.clientBegin))
	mux.HandleFunc("POST /api/clients/finish", s.adminOnly(s.adminFinish("clients")))
	mux.HandleFunc("GET /users", s.adminOnly(s.usersPage))
	mux.HandleFunc("POST /api/users/begin", s.adminOnly(s.userBegin))
	mux.HandleFunc("POST /api/users/finish", s.adminOnly(s.adminFinish("users")))
	mux.HandleFunc("GET /keys", s.authed(s.keysPage))
	mux.HandleFunc("POST /api/keys/begin", s.authed(s.keyBegin))
	mux.HandleFunc("POST /api/keys/finish", s.authed(s.adminFinish("keys")))
	mux.HandleFunc("GET /rules", s.adminOnly(s.rulesPage))
	mux.HandleFunc("POST /api/rules/begin", s.adminOnly(s.rulesBegin))
	mux.HandleFunc("POST /api/rules/finish", s.adminOnly(s.adminFinish("rules")))
	mux.HandleFunc("GET /hosts", s.adminOnly(s.hostsPage))
	mux.HandleFunc("POST /api/hosts/begin", s.adminOnly(s.hostBegin))
	mux.HandleFunc("POST /api/hosts/finish", s.adminOnly(s.adminFinish("hosts")))
	mux.HandleFunc("GET /passkeys", s.authed(s.passkeysPage))
	mux.HandleFunc("POST /api/passkeys/begin", s.authed(s.passkeyBegin))
	mux.HandleFunc("POST /api/passkeys/finish", s.authed(s.adminFinish("passkeys")))
	mux.HandleFunc("GET /settings", s.authed(s.settingsPage))
	mux.HandleFunc("POST /profile", s.authed(s.saveProfile))
	mux.HandleFunc("GET /avatar", s.authed(s.serveAvatar))
	mux.HandleFunc("GET /avatar/{name}", s.adminOnly(s.serveUserAvatar))
	mux.HandleFunc("GET /notifications", s.authed(s.notificationsPage))
	mux.HandleFunc("GET /events", s.authed(s.events))
	mux.HandleFunc("GET /api/push/key", s.authed(s.pushKey))
	mux.HandleFunc("POST /api/push/subscribe", s.authed(s.pushSubscribe))
	mux.HandleFunc("POST /api/push/test", s.authed(s.pushTest))
	return s.guard(mux)
}

// guard sets security headers and refuses cross-origin writes. The session
// cookie is SameSite=Strict already; checking Origin as well means a write
// only ever comes from our own pages.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		if s.secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !strings.HasPrefix(r.URL.Path, "/static/") && !strings.HasPrefix(r.URL.Path, "/icons/") {
			h.Set("Cache-Control", "no-store")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Origin")), []byte(s.cfg.Web.Origin)) != 1 {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveFile(name, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := assets.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Write(b)
	}
}

// ---- sign-in state

type ctxKey struct{}

func userOf(r *http.Request) *store.User { return r.Context().Value(ctxKey{}).(*store.User) }

// sessionPasskey names the passkey this browser signed in with, or "".
func (s *Server) sessionPasskey(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return s.store.WebSessionPasskey(c.Value)
}

func (s *Server) currentUser(r *http.Request) *store.User {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	u, err := s.store.WebSessionUser(c.Value)
	if err != nil {
		return nil
	}
	return u
}

func (s *Server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.currentUser(r)
		if u == nil {
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/events" {
				// Keep the page they wanted: a tapped notification should
				// land on its request after Face ID.
				http.Redirect(w, r, "/login?next="+template.URLQueryEscaper(r.URL.Path), http.StatusSeeOther)
				return
			}
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	}
}

func (s *Server) signIn(w http.ResponseWriter, u *store.User, credID []byte) error {
	t, err := s.store.NewWebSession(u.ID, credID, signInTTL)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: t, Path: "/", HttpOnly: true, Secure: s.secure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(signInTTL.Seconds())})
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.store.DropWebSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- WebAuthn plumbing

type waUser struct {
	u     *store.User
	creds []webauthn.Credential
}

func (w *waUser) WebAuthnID() []byte                         { return w.u.Handle }
func (w *waUser) WebAuthnName() string                       { return w.u.Name }
func (w *waUser) WebAuthnDisplayName() string                { return w.u.Name }
func (w *waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

func (s *Server) waUser(u *store.User) (*waUser, error) {
	pks, err := s.store.Passkeys(u.ID)
	if err != nil {
		return nil, err
	}
	wu := &waUser{u: u}
	for _, p := range pks {
		var c webauthn.Credential
		if err := json.Unmarshal(p.Data, &c); err != nil {
			return nil, err
		}
		wu.creds = append(wu.creds, c)
	}
	return wu, nil
}

func (s *Server) saveCredential(c *webauthn.Credential) {
	if b, err := json.Marshal(c); err == nil {
		s.store.UpdatePasskey(c.ID, b)
	}
}

func (s *Server) putCeremony(c ceremony) string {
	id := store.NewToken()
	c.expires = time.Now().Add(5 * time.Minute)
	s.mu.Lock()
	for k, v := range s.ceremony {
		if time.Now().After(v.expires) {
			delete(s.ceremony, k)
		}
	}
	s.ceremony[id] = c
	s.mu.Unlock()
	return id
}

// takeCeremony returns the state once; a second use of the same ID fails.
func (s *Server) takeCeremony(id string) (ceremony, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.ceremony[id]
	delete(s.ceremony, id)
	return c, ok && time.Now().Before(c.expires)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// ---- sign in

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	if s.currentUser(r) != nil {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.render(w, "login", map[string]any{"Next": next})
}

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	opts, sess, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"id": s.putCeremony(ceremony{data: *sess}), "options": opts})
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := s.takeCeremony(r.URL.Query().Get("id"))
	if !ok || c.userID != 0 || c.change != nil {
		fail(w, 400, "sign-in expired, try again")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		fail(w, 400, "bad passkey response")
		return
	}
	var found *store.User
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := s.store.UserByHandle(userHandle)
		if err != nil {
			return nil, errors.New("unknown passkey")
		}
		found = u
		return s.waUser(u)
	}
	cred, err := s.wa.ValidateDiscoverableLogin(handler, c.data, parsed)
	if err != nil || found == nil {
		s.audit.Append(audit.Entry{Event: "web", Decision: "deny", DecidedBy: "error", Detail: "passkey sign-in failed"})
		fail(w, 401, "passkey not accepted")
		return
	}
	s.saveCredential(cred)
	if err := s.signIn(w, found, cred.ID); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// ---- enrolment

func (s *Server) enrollPage(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.PeekEnrollToken(r.PathValue("token"))
	if err != nil {
		w.WriteHeader(http.StatusGone)
		s.render(w, "enroll", map[string]any{"Expired": true})
		return
	}
	s.render(w, "enroll", map[string]any{"Name": u.Name, "Token": r.PathValue("token")})
}

func (s *Server) enrollBegin(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.PeekEnrollToken(r.PathValue("token"))
	if err != nil {
		fail(w, 410, "this enrolment link has expired or was already used")
		return
	}
	var body struct{ Name string }
	json.NewDecoder(r.Body).Decode(&body)
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "passkey"
	}
	if len([]rune(name)) > 40 {
		name = string([]rune(name)[:40])
	}
	wu, err := s.waUser(u)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	var exclude []protocol.CredentialDescriptor
	for _, c := range wu.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, sess, err := s.wa.BeginRegistration(wu, webauthn.WithExclusions(exclude))
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"id": s.putCeremony(ceremony{data: *sess, userID: u.ID, name: name}), "options": opts})
}

func (s *Server) enrollFinish(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	u, err := s.store.PeekEnrollToken(token)
	c, ok := s.takeCeremony(r.URL.Query().Get("id"))
	if err != nil || !ok || c.change != nil || c.userID != u.ID {
		fail(w, 410, "this enrolment link has expired or was already used")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		fail(w, 400, "bad passkey response")
		return
	}
	wu, err := s.waUser(u)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	cred, err := s.wa.CreateCredential(wu, c.data, parsed)
	if err != nil {
		fail(w, 400, "passkey not accepted: "+err.Error())
		return
	}
	b, _ := json.Marshal(cred)
	if err := s.store.EnrollPasskey(token, u, c.name, cred.ID, b); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(w, 410, "this enrolment link has expired or was already used")
		} else {
			fail(w, 500, "Could not save passkey.")
		}
		return
	}
	s.broker.Changed()
	s.audit.Append(audit.Entry{Event: "web", User: u.Name, Decision: "allow", Detail: "passkey enrolled: " + c.name})
	if err := s.signIn(w, u, cred.ID); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}
