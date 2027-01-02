package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"go.olrik.dev/garm/internal/approval"
	"go.olrik.dev/garm/internal/audit"
)

func short(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d <= 0:
		return "now"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		if s := int(d.Seconds()) % 60; s != 0 && d < 10*time.Minute {
			return fmt.Sprintf("%dm %ds", int(d.Minutes()), s)
		}
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		if m := int(d.Minutes()) % 60; m != 0 {
			return fmt.Sprintf("%dh %dm", int(d.Hours()), m)
		}
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

var funcs = template.FuncMap{
	"passkeyVersion": passkeyVersion,
	"keyType":        func(line string) string { kind, _, _ := strings.Cut(line, " "); return kind },
	"jsonText":       func(v any) (string, error) { b, err := json.Marshal(v); return string(b), err },
	"chain":          func(p []string) string { return strings.Join(p, " ← ") },
	"join":           func(p []string) string { return strings.Join(p, ", ") },
	"until":          func(t time.Time) string { return short(time.Until(t)) },
	"ago":            func(t time.Time) string { return short(time.Since(t)) },
	"dur":            short,
	"ms":             func(t time.Time) int64 { return t.UnixMilli() },
	"clock":          func(t time.Time) string { return t.Local().Format("15:04:05") },
	"day":            func(t time.Time) string { return t.Local().Format("2 Jan") },
	"secs":           func(ms int64) string { return fmt.Sprintf("%.1fs", float64(ms)/1000) },
	"avatar":         avatarURL,
}

func (s *Server) loadTemplates() error {
	s.pages = map[string]*template.Template{}
	for _, name := range []string{"login", "enroll", "pending", "request", "sessions", "log", "settings", "notifications", "hosts", "rules", "keys", "users", "passkeys", "clients"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(assets,
			"assets/templates/layout.html", "assets/templates/"+name+".html")
		if err != nil {
			return err
		}
		s.pages[name] = t
	}
	return nil
}

// render writes a page. Live pages re-fetch themselves with X-Fragment set
// and get only the part that changes.
func (s *Server) render(w http.ResponseWriter, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Page"] = page
	var buf bytes.Buffer
	if err := s.pages[page].ExecuteTemplate(&buf, "layout.html", data); err != nil {
		s.log.Error("render", "page", page, "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	// With no-referrer, browsers send Origin: null on the logout form POST in
	// the user menu. Keep the origin for same-origin submissions without
	// leaking it off-site.
	w.Header().Set("Referrer-Policy", "same-origin")
	u := userOf(r)
	data["User"] = u
	data["PendingCount"] = len(s.broker.List(u.Name))
	if r.Header.Get("X-Fragment") != "" {
		var buf bytes.Buffer
		if err := s.pages[page].ExecuteTemplate(&buf, "live", data); err != nil {
			http.Error(w, "render error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Pending", strconv.Itoa(data["PendingCount"].(int)))
		w.Write(buf.Bytes())
		return
	}
	s.render(w, page, data)
}

func (s *Server) pendingPage(w http.ResponseWriter, r *http.Request) {
	s.page(w, r, "pending", map[string]any{"Pending": s.broker.List(userOf(r).Name)})
}

// visible returns the request if this user may answer it. A request they may
// not see looks exactly like one that does not exist.
func (s *Server) visible(r *http.Request) (approval.Pending, bool) {
	p, ok := s.broker.Get(r.PathValue("id"))
	if !ok || !p.MayApprove(userOf(r).Name) {
		return approval.Pending{}, false
	}
	return p, true
}

func (s *Server) requestPage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.visible(r)
	s.page(w, r, "request", map[string]any{"P": &p, "Found": ok})
}

// requestSummary feeds the notification text. The push itself carries only
// the request ID.
func (s *Server) requestSummary(w http.ResponseWriter, r *http.Request) {
	p, ok := s.visible(r)
	if !ok {
		fail(w, 404, "not pending")
		return
	}
	body := "Session " + p.Session
	if p.Client != "" {
		body += " · Client " + p.Client
	}
	if p.Type == "admin" {
		body = p.Detail
	} else if len(p.Process) > 0 {
		body += " · " + strings.Join(p.Process, " ← ")
	}
	writeJSON(w, map[string]any{"id": p.ID, "title": p.Title, "body": body, "expires": p.Expires.UnixMilli()})
}

func validDecision(d string) bool { return d == approval.DecisionOnce || d == approval.DecisionGrant }

// approveBegin hands out assertion options whose challenge is bound to this
// request's nonce and the chosen decision.
func (s *Server) approveBegin(w http.ResponseWriter, r *http.Request) {
	p, ok := s.visible(r)
	if !ok {
		fail(w, 410, "this request is no longer pending")
		return
	}
	var body struct{ Decision string }
	json.NewDecoder(r.Body).Decode(&body)
	if !validDecision(body.Decision) || (body.Decision == approval.DecisionGrant && !p.CanGrant()) {
		fail(w, 400, "that answer is not available for this request")
		return
	}
	wu, err := s.waUser(userOf(r))
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	opts, _, err := s.wa.BeginLogin(wu, webauthn.WithChallenge(p.Challenge(body.Decision)),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"options": opts})
}

// approveFinish is the only path to an Allow. Nothing is trusted from the
// begin step: the expected challenge is recomputed from the nonce the daemon
// holds, so an assertion made for another request, another decision or an
// earlier (now resolved) request cannot verify here.
func (s *Server) approveFinish(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	decision := r.URL.Query().Get("decision")
	p, ok := s.visible(r)
	if !ok {
		fail(w, 410, "this request is no longer pending")
		return
	}
	if !validDecision(decision) || (decision == approval.DecisionGrant && !p.CanGrant()) {
		fail(w, 400, "that answer is not available for this request")
		return
	}
	wu, err := s.waUser(u)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	_, sess, err := s.wa.BeginLogin(wu, webauthn.WithChallenge(p.Challenge(decision)),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		fail(w, 400, "bad passkey response")
		return
	}
	cred, err := s.wa.ValidateLogin(wu, *sess, parsed)
	if err != nil {
		s.audit.Append(audit.Entry{Event: "web", User: u.Name, Session: p.Session, Decision: "deny", DecidedBy: "error",
			Detail: "approval rejected: passkey assertion did not verify for request " + p.ID})
		fail(w, 401, "passkey not accepted for this request")
		return
	}
	s.saveCredential(cred)
	// Resolving removes the request, which is what spends the nonce.
	if _, err := s.broker.Resolve(p.ID, u.Name, s.store.PasskeyName(cred.ID), decision); err != nil {
		code := 400
		if errors.Is(err, approval.ErrGone) {
			code = 410
		}
		fail(w, code, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// deny needs only the sign-in cookie: denying is always safe.
func (s *Server) deny(w http.ResponseWriter, r *http.Request) {
	if _, err := s.broker.Resolve(r.PathValue("id"), userOf(r).Name, s.sessionPasskey(r), approval.DecisionDeny); err != nil {
		fail(w, 410, "this request is no longer pending")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) sessionsPage(w http.ResponseWriter, r *http.Request) {
	s.page(w, r, "sessions", map[string]any{"Sessions": s.backend.SessionInfos(userOf(r).ID)})
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	u := userOf(r)
	via := s.sessionPasskey(r)
	if via == "" {
		via = "web"
	}
	if !s.backend.RevokeSession(u.ID, id, u.Name+" ("+via+")") {
		fail(w, 404, "no such session")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) logPage(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	session := r.URL.Query().Get("session")
	everyone := u.Admin() && r.URL.Query().Get("all") == "1"
	seen := map[string]bool{}
	var names []string
	entries := s.audit.Tail(0, func(e audit.Entry) bool {
		if !everyone && e.User != u.Name {
			return false
		}
		if e.Session != "" && !seen[e.Session] {
			seen[e.Session] = true
			names = append(names, e.Session)
		}
		return session == "" || e.Session == session
	})
	if len(entries) > 200 {
		entries = entries[len(entries)-200:]
	}
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}
	// A host key that has a name by now needs no offer to trust it.
	trusted := map[string]bool{}
	for _, h := range s.backend.HostInfos() {
		trusted[h.Fingerprint] = true
	}
	s.page(w, r, "log", map[string]any{"Entries": entries, "Session": session, "Names": names, "Everyone": everyone, "Trusted": trusted})
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	pks, _ := s.store.Passkeys(userOf(r).ID)
	s.page(w, r, "settings", map[string]any{"Passkeys": pks})
}

func (s *Server) notificationsPage(w http.ResponseWriter, r *http.Request) {
	subs, _ := s.store.PushSubs(userOf(r).ID)
	s.page(w, r, "notifications", map[string]any{"Subs": len(subs)})
}

// events is the live channel: one "change" event whenever anything a page
// shows may have changed. Pages then re-fetch their own fragment.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, stop := s.broker.Subscribe()
	defer stop()
	fmt.Fprint(w, "retry: 2000\n\nevent: change\ndata: hello\n\n")
	fl.Flush()
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ch:
			fmt.Fprint(w, "event: change\ndata: x\n\n")
		case <-keepalive.C:
			fmt.Fprint(w, ": keepalive\n\n")
		}
		fl.Flush()
	}
}

// icon draws the app icon: a gate (two posts and an arch) on a dark tile.
