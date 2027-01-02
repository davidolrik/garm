package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.olrik.dev/garm/internal/store"
)

const (
	maxAvatarSize = 256 << 10
	// A picture is kept for a day. That Gravatar has none is remembered for
	// an hour, and a failed lookup for five minutes, so pages stay quick.
	avatarHitTTL  = 24 * time.Hour
	avatarMissTTL = time.Hour
	avatarFailTTL = 5 * time.Minute
	maxAvatars    = 256
)

// avatar is a cached Gravatar answer. Without a body, Gravatar has no picture.
type avatar struct {
	ctype   string
	body    []byte
	expires time.Time
}

// avatarURL changes whenever the profile does, so browsers can cache the
// picture without showing a stale one.
func avatarURL(u *store.User) string {
	return "/avatar?v=" + avatarVersion(u)
}

// userAvatarURL is the avatar of any account, for admins.
func userAvatarURL(u *store.User) string {
	return "/avatar/" + url.PathEscape(u.Name) + "?v=" + avatarVersion(u)
}

func avatarVersion(u *store.User) string {
	sum := sha256.Sum256([]byte(u.FullName + "\n" + u.Email))
	return hex.EncodeToString(sum[:6])
}

// saveProfile stores the signed-in user's own name and address. They are for
// display only, so the session is enough and no passkey is asked for.
func (s *Server) saveProfile(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	p, err := store.ValidProfile(r.PostFormValue("fullName"), r.PostFormValue("email"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.SetProfile(userOf(r).ID, p.FullName, p.Email); err != nil {
		http.Error(w, "Could not save the profile.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// serveAvatar answers with the signed-in user's Gravatar picture, or with
// their initials. Garm fetches the picture itself, so the browser never talks
// to Gravatar and the content security policy stays same-origin.
func (s *Server) serveAvatar(w http.ResponseWriter, r *http.Request) {
	s.writeAvatar(w, r, userOf(r))
}

// serveUserAvatar answers with the avatar of the named account.
func (s *Server) serveUserAvatar(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.UserByName(r.PathValue("name"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.writeAvatar(w, r, u)
}

func (s *Server) writeAvatar(w http.ResponseWriter, r *http.Request, u *store.User) {
	w.Header().Set("Cache-Control", "private, max-age=3600")
	if a := s.gravatar(r.Context(), u.Email); a.body != nil {
		w.Header().Set("Content-Type", a.ctype)
		w.Write(a.body)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	io.WriteString(w, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" fill="#2a3038"/>`+
		`<text x="32" y="32" dy=".35em" text-anchor="middle" font-family="system-ui,sans-serif" font-size="26" font-weight="600" fill="#e9e6e1">`+
		html.EscapeString(initials(u.DisplayName()))+`</text></svg>`)
}

// initials are the first letters of the first and last word of a name.
func initials(name string) string {
	words := strings.Fields(name)
	if len(words) == 0 {
		return ""
	}
	first, _ := utf8.DecodeRuneInString(words[0])
	out := string(unicode.ToUpper(first))
	if len(words) > 1 {
		last, _ := utf8.DecodeRuneInString(words[len(words)-1])
		out += string(unicode.ToUpper(last))
	}
	return out
}

func (s *Server) gravatar(ctx context.Context, email string) avatar {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return avatar{}
	}
	sum := sha256.Sum256([]byte(email))
	hash := hex.EncodeToString(sum[:])
	s.mu.Lock()
	a, ok := s.avatars[hash]
	s.mu.Unlock()
	if ok && time.Now().Before(a.expires) {
		return a
	}
	a = s.fetchGravatar(ctx, hash)
	s.mu.Lock()
	if len(s.avatars) >= maxAvatars {
		clear(s.avatars)
	}
	s.avatars[hash] = a
	s.mu.Unlock()
	return a
}

func (s *Server) fetchGravatar(ctx context.Context, hash string) avatar {
	fail := avatar{expires: time.Now().Add(avatarFailTTL)}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// d=404 makes Gravatar say so when it has no picture, instead of sending its own placeholder.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.gravatar.com/avatar/"+hash+"?s=160&d=404", nil)
	if err != nil {
		return fail
	}
	resp, err := s.avatarClient.Do(req)
	if err != nil {
		s.log.Warn("gravatar lookup failed", "err", err)
		return fail
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return avatar{expires: time.Now().Add(avatarMissTTL)}
	}
	// Only pass on what is certainly a picture: the answer is served from our origin.
	ctype, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch ctype {
	case "image/jpeg", "image/png", "image/gif", "image/webp":
	default:
		return fail
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAvatarSize+1))
	if resp.StatusCode != http.StatusOK || err != nil || len(body) == 0 || len(body) > maxAvatarSize {
		return fail
	}
	return avatar{ctype: ctype, body: body, expires: time.Now().Add(avatarHitTTL)}
}
