package web

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"go.olrik.dev/garm/internal/approval"
	"go.olrik.dev/garm/internal/config"
	"go.olrik.dev/garm/internal/daemon"
	"go.olrik.dev/garm/internal/store"
	"go.olrik.dev/garm/internal/testutil"
)

const origin = "https://garm.test"

type site struct {
	t   *testing.T
	d   *daemon.Daemon
	s   *Server
	srv *httptest.Server
	rp  virtualwebauthn.RelyingParty
}

// phone is one device: a passkey authenticator plus the browser's cookie.
type phone struct {
	site   *site
	auth   virtualwebauthn.Authenticator
	cred   virtualwebauthn.Credential
	cookie string
}

func newSite(t *testing.T) *site {
	t.Helper()
	dir := testutil.ShortTemp(t)
	cfg := &config.Config{StateDir: dir + "/state", RuntimeDir: dir + "/run", PolicyDir: dir + "/etc",
		KnownHosts: dir + "/etc/known_hosts"}
	cfg.Web.Origin = origin
	os.MkdirAll(dir+"/etc", 0o700)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d, err := daemon.New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Shutdown)
	s, err := New(cfg, d.Store, d.Broker, d.Audit, d, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return &site{t: t, d: d, s: s, srv: srv, rp: virtualwebauthn.RelyingParty{Name: "Garm", ID: "garm.test", Origin: origin}}
}

// do sends a request the way a page on our origin would. Cookies are set by
// hand because the test server is plain HTTP and the cookie is Secure.
func (st *site) do(method, path, cookie string, body any, hdr ...string) (int, []byte, http.Header) {
	st.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, st.srv.URL+path, rd)
	if method != "GET" {
		req.Header.Set("Origin", origin)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookieName+"="+cookie)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		st.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func sessionCookie(h http.Header) string {
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if c.Name == cookieName {
			return c.Value
		}
	}
	return ""
}

func options(t *testing.T, body []byte) (id, opts string) {
	t.Helper()
	var r struct {
		ID      string          `json:"id"`
		Options json.RawMessage `json:"options"`
		Error   string          `json:"error"`
	}
	if err := json.Unmarshal(body, &r); err != nil || len(r.Options) == 0 {
		t.Fatalf("no options in %s", body)
	}
	return r.ID, string(r.Options)
}

// enroll registers a passkey for user through a one-time link.
func (st *site) enroll(user *store.User) *phone {
	st.t.Helper()
	link, err := st.d.EnrollLink(user)
	if err != nil {
		st.t.Fatal(err)
	}
	return st.enrollWithLink(user, link)
}

func (st *site) enrollWithLink(user *store.User, link string) *phone {
	st.t.Helper()
	path := strings.TrimPrefix(link, origin)
	if code, _, _ := st.do("GET", path, "", nil); code != 200 {
		st.t.Fatalf("enrol page: %d", code)
	}
	api := "/api" + path
	code, body, _ := st.do("POST", api+"/begin", "", map[string]string{"name": "test phone"})
	if code != 200 {
		st.t.Fatalf("enrol begin: %d %s", code, body)
	}
	id, opts := options(st.t, body)
	ao, err := virtualwebauthn.ParseAttestationOptions(opts)
	if err != nil {
		st.t.Fatal(err)
	}
	p := &phone{site: st, cred: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
		auth: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: user.Handle})}
	att := virtualwebauthn.CreateAttestationResponse(st.rp, p.auth, p.cred, *ao)
	code, body, hdr := st.do("POST", api+"/finish?id="+id, "", att)
	if code != 200 {
		st.t.Fatalf("enrol finish: %d %s", code, body)
	}
	p.auth.AddCredential(p.cred)
	if p.cookie = sessionCookie(hdr); p.cookie == "" {
		st.t.Fatal("enrolment did not sign the device in")
	}
	// The link is spent.
	if code, _, _ := st.do("POST", api+"/begin", "", map[string]string{}); code != 410 {
		st.t.Errorf("used enrolment link answered %d, want 410", code)
	}
	return p
}

// assertion performs the passkey part of an Allow and returns the response
// the browser would post.
func (p *phone) assertion(reqID, decision string) (string, int) {
	code, body, _ := p.site.do("POST", "/api/requests/"+reqID+"/begin", p.cookie, map[string]string{"decision": decision})
	if code != 200 {
		return "", code
	}
	_, opts := options(p.site.t, body)
	ao, err := virtualwebauthn.ParseAssertionOptions(opts)
	if err != nil {
		p.site.t.Fatal(err)
	}
	return virtualwebauthn.CreateAssertionResponse(p.site.rp, p.auth, p.cred, *ao), 200
}

func (p *phone) finish(reqID, decision, assertion string) int {
	code, _, _ := p.site.do("POST", "/api/requests/"+reqID+"/finish?decision="+decision, p.cookie, assertion)
	return code
}

// ask files a pending request and returns its ID and a channel with the
// outcome the blocked agent sees.
func (st *site) ask(p approval.Pending, collapse string) (string, <-chan approval.Result) {
	st.t.Helper()
	before := map[string]bool{}
	for _, e := range st.d.Broker.List("") {
		before[e.ID] = true
	}
	out := make(chan approval.Result, 1)
	go func() { out <- st.d.Broker.Ask(context.Background(), p, collapse, 20*time.Second) }()
	for i := 0; i < 200; i++ {
		for _, e := range st.d.Broker.List("") {
			if !before[e.ID] {
				return e.ID, out
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	st.t.Fatal("request never became pending")
	return "", nil
}

func signReq(owner string) approval.Pending {
	return approval.Pending{Type: "sign", Owner: owner, Session: "claude", Kind: "ssh-auth", Host: "nas.olrik.it",
		RemoteUser: "root", Key: "agent-hosts", KeyFP: "SHA256:abc", Process: []string{"ssh", "git", "claude"},
		Rule: "homelab", Title: "SSH login as root to nas.olrik.it", GrantScope: "session+host", GrantTTL: 30 * time.Minute}
}

func result(t *testing.T, ch <-chan approval.Result) approval.Result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting request was never resolved")
		return approval.Result{}
	}
}

func stillPending(t *testing.T, st *site, id string) {
	t.Helper()
	if _, ok := st.d.Broker.Get(id); !ok {
		t.Fatal("request was resolved by an attempt that should have failed")
	}
}

func TestEnrolSignInAndPages(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	p := st.enroll(david)

	// Signed out: pages redirect to sign-in, the API refuses.
	if code, _, hdr := st.do("GET", "/", "", nil); code != 303 || !strings.HasPrefix(hdr.Get("Location"), "/login") {
		t.Errorf("signed-out / answered %d %s", code, hdr.Get("Location"))
	}
	if code, _, _ := st.do("POST", "/api/requests/x/deny", "", nil); code != 401 {
		t.Errorf("signed-out deny answered %d", code)
	}
	if code, _, _ := st.do("GET", "/events", "", nil); code != 401 {
		t.Errorf("signed-out event stream answered %d", code)
	}

	// Passkey sign-in on a device that has the passkey but no cookie.
	code, body, _ := st.do("POST", "/api/login/begin", "", nil)
	if code != 200 {
		t.Fatalf("login begin: %d", code)
	}
	id, opts := options(t, body)
	ao, _ := virtualwebauthn.ParseAssertionOptions(opts)
	as := virtualwebauthn.CreateAssertionResponse(st.rp, p.auth, p.cred, *ao)
	code, body, hdr := st.do("POST", "/api/login/finish?id="+id, "", as)
	if code != 200 || sessionCookie(hdr) == "" {
		t.Fatalf("login finish: %d %s", code, body)
	}
	c := hdr.Get("Set-Cookie")
	for _, attr := range []string{"HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(c, attr) {
			t.Errorf("session cookie lacks %s: %s", attr, c)
		}
	}
	// The same sign-in response cannot be used twice.
	if code, _, _ := st.do("POST", "/api/login/finish?id="+id, "", as); code == 200 {
		t.Error("sign-in response was accepted twice")
	}

	rid, ch := st.ask(signReq("david"), "")
	for path, want := range map[string]string{
		"/":                "SSH login as root to nas.olrik.it",
		"/requests/" + rid: "Allow 30 min",
		"/requests/nope":   "Not pending",
		"/sessions":        "No active agent sessions",
		"/log":             "passkey enrolled",
		"/settings":        "test phone",
	} {
		code, body, headers := st.do("GET", path, p.cookie, nil)
		if path == "/settings" && headers.Get("Referrer-Policy") != "same-origin" {
			t.Errorf("logout form needs a same-origin referrer policy, got %q", headers.Get("Referrer-Policy"))
		}
		if code != 200 || !strings.Contains(string(body), want) {
			t.Errorf("GET %s: %d, missing %q", path, code, want)
		}
	}
	_, body, _ = st.do("GET", "/requests/"+rid, p.cookie, nil)
	for _, want := range []string{"ssh ← git ← claude", "homelab", "agent-hosts", "Allow once", "Deny"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("request page lacks %q", want)
		}
	}
	// Live refresh returns only the changing part.
	_, frag, fh := st.do("GET", "/", p.cookie, nil, "X-Fragment", "1")
	if strings.Contains(string(frag), "<html") || fh.Get("X-Pending") != "1" {
		t.Errorf("fragment: html=%v pending=%s", strings.Contains(string(frag), "<html"), fh.Get("X-Pending"))
	}

	// Deny needs only the cookie.
	if code, _, _ := st.do("POST", "/api/requests/"+rid+"/deny", p.cookie, nil); code != 200 {
		t.Fatalf("deny: %d", code)
	}
	if r := result(t, ch); r.Allowed || r.By != "passkey" || r.Passkey == "" {
		t.Fatalf("deny gave %+v", r)
	}

	// Cross-origin writes are refused even with a valid cookie.
	rid, _ = st.ask(signReq("david"), "")
	if code, _, _ := st.do("POST", "/api/requests/"+rid+"/deny", p.cookie, nil, "Origin", "https://evil.test"); code != 403 {
		t.Errorf("cross-origin POST answered %d", code)
	}
	stillPending(t, st, rid)

	// Sign out ends the session server-side.
	for _, bad := range []string{"null", "https://evil.test"} {
		if code, _, _ := st.do("POST", "/logout", p.cookie, nil, "Origin", bad); code != 403 {
			t.Errorf("logout with origin %q returned %d", bad, code)
		}
	}
	code, _, headers := st.do("POST", "/logout", p.cookie, nil)
	if code != http.StatusSeeOther || headers.Get("Location") != "/login" {
		t.Fatalf("logout returned %d, location %q", code, headers.Get("Location"))
	}
	if code, _, _ := st.do("GET", "/", p.cookie, nil); code != 303 {
		t.Errorf("cookie still works after sign-out: %d", code)
	}
}

func TestAllowNeedsAPasskeyBoundToTheRequest(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	erik, _ := st.d.Store.AddUser("erik", store.RoleUser, -1)
	p := st.enroll(david)
	other := st.enroll(erik)

	// The honest path: Allow once.
	rid, ch := st.ask(signReq("david"), "")
	used, _ := p.assertion(rid, "once")
	if code := p.finish(rid, "once", used); code != 200 {
		t.Fatalf("allow once: %d", code)
	}
	if r := result(t, ch); !r.Allowed || r.Grant || r.Approver != "david" || r.By != "passkey" || r.Passkey == "" {
		t.Fatalf("allow once gave %+v", r)
	}
	// The nonce is spent: the same answer cannot be sent again.
	if code := p.finish(rid, "once", used); code != 410 {
		t.Errorf("answer to a resolved request: %d, want 410", code)
	}

	// Replay: the old assertion against a new, identical request.
	rid, ch = st.ask(signReq("david"), "")
	if code := p.finish(rid, "once", used); code != 401 {
		t.Fatalf("replayed assertion answered %d, want 401", code)
	}
	stillPending(t, st, rid)

	// An assertion made for "once" cannot be upgraded to a grant.
	once, _ := p.assertion(rid, "once")
	if code := p.finish(rid, "grant", once); code != 401 {
		t.Fatalf("once-assertion used as grant answered %d, want 401", code)
	}
	stillPending(t, st, rid)

	// An assertion for another pending request does not transfer.
	rid2, ch2 := st.ask(signReq("david"), "")
	if code := p.finish(rid2, "once", once); code != 401 {
		t.Fatalf("assertion for request A accepted for request B: %d", code)
	}
	stillPending(t, st, rid2)

	// A plain sign-in assertion (random challenge) is not an approval.
	_, body, _ := st.do("POST", "/api/login/begin", "", nil)
	_, opts := options(t, body)
	lo, _ := virtualwebauthn.ParseAssertionOptions(opts)
	if code := p.finish(rid, "once", virtualwebauthn.CreateAssertionResponse(st.rp, p.auth, p.cred, *lo)); code != 401 {
		t.Fatalf("sign-in assertion accepted as approval: %d", code)
	}

	// The cookie alone is not enough; neither is junk.
	for _, junk := range []string{"", "{}", `{"id":"x","rawId":"eA","type":"public-key","response":{}}`} {
		if code := p.finish(rid, "once", junk); code == 200 {
			t.Fatalf("allow accepted without a passkey assertion (%q)", junk)
		}
	}
	stillPending(t, st, rid)

	// Without user verification (no Face ID) the assertion is refused.
	noUV := *p
	noUV.auth.Options.UserNotVerified = true
	weak, _ := noUV.assertion(rid, "once")
	if code := p.finish(rid, "once", weak); code != 401 {
		t.Fatalf("assertion without user verification answered %d, want 401", code)
	}
	stillPending(t, st, rid)

	// Another user cannot see, approve or deny it, even with their own
	// valid passkey.
	if code, body, _ := st.do("GET", "/requests/"+rid, other.cookie, nil); !strings.Contains(string(body), "Not pending") {
		t.Errorf("another user can see the request (%d)", code)
	}
	if _, code := other.assertion(rid, "once"); code != 410 {
		t.Errorf("another user got approval options: %d", code)
	}
	if code, _, _ := st.do("POST", "/api/requests/"+rid+"/deny", other.cookie, nil); code == 200 {
		t.Error("another user denied the request")
	}
	if code, _, _ := st.do("GET", "/api/requests/"+rid, other.cookie, nil); code != 404 {
		t.Errorf("another user read the summary: %d", code)
	}
	// Their passkey under the owner's cookie does not work either.
	mixed := &phone{site: st, auth: other.auth, cred: other.cred, cookie: p.cookie}
	if as, code := mixed.assertion(rid, "once"); code == 200 {
		if code := p.finish(rid, "once", as); code == 200 {
			t.Fatal("another user's passkey approved the request")
		}
	}
	stillPending(t, st, rid)

	// The honest grant path still works after all of that.
	g, _ := p.assertion(rid, "grant")
	if code := p.finish(rid, "grant", g); code != 200 {
		t.Fatalf("allow with grant: %d", code)
	}
	if r := result(t, ch); !r.Allowed || !r.Grant {
		t.Fatalf("grant gave %+v", r)
	}
	st.do("POST", "/api/requests/"+rid2+"/deny", p.cookie, nil)
	result(t, ch2)

	// A rule without a grant offers none.
	plain := signReq("david")
	plain.GrantScope, plain.GrantTTL = "once", 0
	rid, _ = st.ask(plain, "")
	if _, code := p.assertion(rid, "grant"); code != 400 {
		t.Errorf("grant offered for a once-only rule: %d", code)
	}
}

func TestNamedApprovers(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	anna, _ := st.d.Store.AddUser("anna", store.RoleUser, -1)
	owner, lead := st.enroll(david), st.enroll(anna)
	req := signReq("david")
	req.Approvers = []string{"anna"}
	rid, ch := st.ask(req, "")
	// The rule names anna, so the owner (an admin, even) cannot approve.
	if _, code := owner.assertion(rid, "once"); code != 410 {
		t.Errorf("owner got approval options for a request that names other approvers: %d", code)
	}
	as, _ := lead.assertion(rid, "once")
	if code := lead.finish(rid, "once", as); code != 200 {
		t.Fatalf("named approver: %d", code)
	}
	if r := result(t, ch); !r.Allowed || r.Approver != "anna" {
		t.Fatalf("got %+v", r)
	}
}

type pushRecorder struct {
	mu   sync.Mutex
	reqs []*http.Request
	code int
}

func (p *pushRecorder) Do(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, r)
	return &http.Response{StatusCode: p.code, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func TestWebPush(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	p := st.enroll(david)
	rec := &pushRecorder{code: 201}
	st.s.pushClient = rec
	st.d.Broker.SetNotifier(st.s)

	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	authSecret := make([]byte, 16)
	rand.Read(authSecret)
	sub := map[string]any{"endpoint": "https://push.example/send/abc", "keys": map[string]string{
		"p256dh": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		"auth":   base64.RawURLEncoding.EncodeToString(authSecret)}}
	if code, body, _ := st.do("POST", "/api/push/subscribe", p.cookie, sub); code != 200 {
		t.Fatalf("subscribe: %d %s", code, body)
	}
	if code, _, _ := st.do("POST", "/api/push/subscribe", p.cookie, map[string]any{"endpoint": "http://127.0.0.1/x"}); code != 400 {
		t.Errorf("non-https push endpoint accepted: %d", code)
	}

	rid, _ := st.ask(signReq("david"), "k")
	st.ask2(t, "k") // an identical request joins the same entry
	deadline := time.Now().Add(3 * time.Second)
	for {
		rec.mu.Lock()
		n := len(rec.reqs)
		rec.mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.reqs) != 1 {
		t.Fatalf("%d pushes for one collapsed request, want 1", len(rec.reqs))
	}
	r := rec.reqs[0]
	if r.URL.String() != "https://push.example/send/abc" || !strings.HasPrefix(r.Header.Get("Authorization"), "vapid ") ||
		r.Header.Get("Content-Encoding") != "aes128gcm" || r.Header.Get("TTL") == "" {
		t.Errorf("push request: %s %v", r.URL, r.Header)
	}
	// The summary the notification fetches needs the sign-in cookie.
	if code, _, _ := st.do("GET", "/api/requests/"+rid, "", nil); code != 401 {
		t.Errorf("request summary without sign-in: %d", code)
	}
	if code, body, _ := st.do("GET", "/api/requests/"+rid, p.cookie, nil); code != 200 || !strings.Contains(string(body), "nas.olrik.it") {
		t.Errorf("request summary: %d %s", code, body)
	}
}

// ask2 files a second request with the same collapse key and waits until
// the entry's counter shows it.
func (st *site) ask2(t *testing.T, collapse string) {
	t.Helper()
	go st.d.Broker.Ask(context.Background(), signReq("david"), collapse, 20*time.Second)
	for i := 0; i < 200; i++ {
		if l := st.d.Broker.List("david"); len(l) == 1 && l[0].Count == 2 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("identical request did not collapse")
}

func TestGonePushSubscriptionIsDropped(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	st.s.pushClient = &pushRecorder{code: 410}
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	st.d.Store.SavePushSub(store.PushSub{UserID: david.ID, Endpoint: "https://push.example/gone",
		P256dh: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		Auth:   base64.RawURLEncoding.EncodeToString(make([]byte, 16))})
	if n := st.s.push(david, map[string]any{"id": "x"}, time.Minute); n != 0 {
		t.Fatalf("push reported %d deliveries", n)
	}
	if subs, _ := st.d.Store.PushSubs(david.ID); len(subs) != 0 {
		t.Error("a subscription the push service reported gone was kept")
	}
}

func TestTabBar(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	p := st.enroll(david)

	// Every tab pairs a decorative icon with its label.
	_, body, _ := st.do("GET", "/", p.cookie, nil)
	_, nav, ok := strings.Cut(string(body), `<nav class="tabs">`)
	if !ok {
		t.Fatal("signed-in page has no tab bar")
	}
	nav, _, _ = strings.Cut(nav, "</nav>")
	nav, _, _ = strings.Cut(nav, `<div class="sub">`)
	tabs := strings.Split(nav, "<a ")[1:]
	labels := []string{"Pending", "Sessions", "Log", "Settings"}
	if len(tabs) != len(labels) {
		t.Fatalf("tab bar has %d tabs, want %d", len(tabs), len(labels))
	}
	for i, label := range labels {
		if !strings.Contains(tabs[i], `<svg aria-hidden="true"`) || !strings.Contains(tabs[i], "<span>"+label+"</span>") {
			t.Errorf("tab %q lacks an icon or label: %s", label, tabs[i])
		}
	}

	// The bar keeps its touch targets out of rounded screen and window corners,
	// also where the platform reports no safe area.
	code, css, _ := st.do("GET", "/static/style.css", "", nil)
	if code != 200 {
		t.Fatalf("stylesheet answered %d", code)
	}
	for _, want := range []string{
		"--tabs-bottom: max(16px, env(safe-area-inset-bottom));",
		"--tabs-side: max(16px, env(safe-area-inset-left), env(safe-area-inset-right));",
		"padding: 0 var(--tabs-side) var(--tabs-bottom);",
	} {
		if !strings.Contains(string(css), want) {
			t.Errorf("stylesheet lacks %q", want)
		}
	}
}

func TestDesktopLayout(t *testing.T) {
	st := newSite(t)
	code, body, _ := st.do("GET", "/static/style.css", "", nil)
	if code != 200 {
		t.Fatalf("stylesheet answered %d", code)
	}

	// Wide screens get their own rules, below the phone rules they override.
	phone, desktop, ok := strings.Cut(string(body), "@media (min-width: 720px) {")
	if !ok {
		t.Fatal("stylesheet has no desktop layout")
	}
	if !strings.Contains(phone, ".tabs {") {
		t.Error("desktop layout comes before the tab bar rules it overrides")
	}

	// The tab bar becomes a sidebar that stays clear of the screen edge, and
	// only on pages that have one: signed-out pages keep their centered column.
	for _, want := range []string{
		"--sidebar: calc(220px + env(safe-area-inset-left));",
		"body:has(.tabs) { padding: 0 0 0 var(--sidebar); }",
		"body:has(.tabs) .top {",
		".tabs { top: calc(62px + env(safe-area-inset-top)); right: auto; width: var(--sidebar);",
		".tabs a { flex: none; flex-direction: row;",
		// On a short window the links scroll between the brand and the name.
		"bottom: calc(64px + env(safe-area-inset-bottom)); overflow-y: auto;",
		".tabs .sub { display: flex; flex: none;",
	} {
		if !strings.Contains(desktop, want) {
			t.Errorf("desktop layout lacks %q", want)
		}
	}
}

func TestHeroImage(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	p := st.enroll(david)
	const hero = `<img class="hero" src="/static/garm.webp"`

	// The sign-in page shows the image, so it loads without a session.
	code, _, hdr := st.do("GET", "/static/garm.webp", "", nil)
	if code != 200 || hdr.Get("Content-Type") != "image/webp" {
		t.Fatalf("hero image answered %d %q", code, hdr.Get("Content-Type"))
	}
	// There the image carries the name, so it stands in for a heading.
	_, login, _ := st.do("GET", "/login", "", nil)
	if !strings.Contains(string(login), hero+` alt="Garm"`) {
		t.Error("sign-in page lacks the named hero image")
	}
	if strings.Contains(string(login), "<h1>") {
		t.Error("sign-in page repeats the name in a heading")
	}

	// The pending page shows it only while nothing is waiting.
	if _, body, _ := st.do("GET", "/", p.cookie, nil); !strings.Contains(string(body), hero) {
		t.Error("empty pending page lacks the hero image")
	}
	st.ask(signReq("david"), "")
	if _, body, _ := st.do("GET", "/", p.cookie, nil); strings.Contains(string(body), hero) {
		t.Error("pending page shows the hero image above waiting requests")
	}
}

func TestSidebarSettingsLinks(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	erik, _ := st.d.Store.AddUser("erik", store.RoleUser, -1)
	admin, user := st.enroll(david), st.enroll(erik)

	// sub returns the links listed under the Settings tab.
	sub := func(path, cookie string) string {
		t.Helper()
		_, body, _ := st.do("GET", path, cookie, nil)
		_, links, ok := strings.Cut(string(body), `<div class="sub">`)
		if !ok {
			t.Fatalf("%s lists no settings pages in the navigation", path)
		}
		links, _, _ = strings.Cut(links, "</div>")
		return links
	}

	// Everyone gets their own pages, admins also the ones that manage Garm.
	own := []string{`<a href="/notifications">Notifications</a>`, `<a href="/keys">SSH keys</a>`, `<a href="/passkeys">Passkeys</a>`}
	manage := []string{
		`<a href="/users">Users</a>`, `<a href="/clients">Registered clients</a>`,
		`<a href="/rules">Rules</a>`, `<a href="/hosts">SSH host keys</a>`,
	}
	links := sub("/", admin.cookie)
	for _, want := range append(own, manage...) {
		if !strings.Contains(links, want) {
			t.Errorf("admin navigation lacks %s", want)
		}
	}
	links = sub("/", user.cookie)
	for _, want := range own {
		if !strings.Contains(links, want) {
			t.Errorf("user navigation lacks %s", want)
		}
	}
	for _, hidden := range manage {
		if strings.Contains(links, hidden) {
			t.Errorf("user navigation offers %s", hidden)
		}
	}

	// The open page is marked, and only that one.
	links = sub("/rules", admin.cookie)
	if !strings.Contains(links, `<a href="/rules" class="on">Rules</a>`) || strings.Count(links, `class="on"`) != 1 {
		t.Errorf("rules page marks the wrong link: %s", links)
	}

	// The links belong to the sidebar: the phone tab bar leaves them out.
	_, css, _ := st.do("GET", "/static/style.css", "", nil)
	phone, desktop, _ := strings.Cut(string(css), "@media (min-width: 720px) {")
	if !strings.Contains(phone, ".tabs .sub { display: none; }") {
		t.Error("phone tab bar shows the settings pages")
	}
	if !strings.Contains(desktop, ".tabs .sub { display: flex;") {
		t.Error("sidebar hides the settings pages")
	}

	// A short window scrolls the sidebar, so the script brings the open page's
	// link into view.
	_, js, _ := st.do("GET", "/static/app.js", "", nil)
	for _, want := range []string{"document.querySelector('.tabs .sub .on')", "scrollIntoView({ block: 'nearest' })"} {
		if !strings.Contains(string(js), want) {
			t.Errorf("script lacks %q", want)
		}
	}
}
