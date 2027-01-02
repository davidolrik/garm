package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"

	"go.olrik.dev/garm/internal/store"
)

// gravatar stands in for gravatar.com: it knows one picture and records what
// it was asked for.
type gravatar struct {
	picture map[string][]byte // by URL
	ctype   string
	asked   []string
}

func (g *gravatar) Do(req *http.Request) (*http.Response, error) {
	g.asked = append(g.asked, req.URL.String())
	body, ok := g.picture[req.URL.String()]
	resp := &http.Response{StatusCode: 404, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(nil))}
	if ok {
		resp.StatusCode = 200
		resp.Header.Set("Content-Type", g.ctype)
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	return resp, nil
}

func gravatarURL(email string) string {
	sum := sha256.Sum256([]byte(email))
	return "https://www.gravatar.com/avatar/" + hex.EncodeToString(sum[:]) + "?s=160&d=404"
}

func profileForm(fullName, email string) string {
	return url.Values{"fullName": {fullName}, "email": {email}}.Encode()
}

const formType = "application/x-www-form-urlencoded"

func TestProfile(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	p := st.enroll(david)

	// Settings is the profile: who you are, with the role as a label.
	_, body, _ := st.do("GET", "/settings", p.cookie, nil)
	for _, want := range []string{
		`<form id="profile-form" method="post" action="/profile">`,
		`name="fullName" value=""`, `name="email" type="email" value=""`,
		`<span class="tag">admin</span>`,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("settings page lacks %s", want)
		}
	}

	// Saving trims the fields and returns to the profile, which then shows them.
	code, _, hdr := st.do("POST", "/profile", p.cookie, profileForm(" David Olrik ", " David@Example.org "), "Content-Type", formType)
	if code != 303 || hdr.Get("Location") != "/settings" {
		t.Fatalf("saving the profile answered %d %q", code, hdr.Get("Location"))
	}
	if u, _ := st.d.Store.UserByName("david"); u.FullName != "David Olrik" || u.Email != "David@Example.org" {
		t.Fatalf("profile stored as %q %q", u.FullName, u.Email)
	}
	_, body, _ = st.do("GET", "/settings", p.cookie, nil)
	for _, want := range []string{`name="fullName" value="David Olrik"`, `name="email" type="email" value="David@Example.org"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("settings page lacks %s", want)
		}
	}

	// What does not look like a name or an address is refused and changes nothing.
	for _, bad := range []string{
		profileForm("David Olrik", "not an address"),
		profileForm("David Olrik", "David <david@example.org>"),
		profileForm(strings.Repeat("x", 81), ""),
		profileForm("David\nOlrik", ""),
	} {
		if code, _, _ := st.do("POST", "/profile", p.cookie, bad, "Content-Type", formType); code != 400 {
			t.Errorf("profile %q answered %d", bad, code)
		}
	}
	if u, _ := st.d.Store.UserByName("david"); u.FullName != "David Olrik" || u.Email != "David@Example.org" {
		t.Errorf("refused profile was stored as %q %q", u.FullName, u.Email)
	}
	if code, _, _ := st.do("POST", "/profile", "", profileForm("Mallory", ""), "Content-Type", formType); code != 401 {
		t.Errorf("signed-out profile change answered %d", code)
	}
}

func TestAvatar(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	p := st.enroll(david)
	picture := []byte("\x89PNG\r\n\x1a\n picture")
	g := &gravatar{ctype: "image/png", picture: map[string][]byte{gravatarURL("david@example.org"): picture}}
	st.s.avatarClient = g

	if code, _, _ := st.do("GET", "/avatar", "", nil); code != 303 {
		t.Errorf("signed-out avatar answered %d", code)
	}

	// Without an address nothing leaves Garm: the avatar is drawn from the name.
	code, body, hdr := st.do("GET", "/avatar", p.cookie, nil)
	if code != 200 || hdr.Get("Content-Type") != "image/svg+xml" || !strings.Contains(string(body), ">D</text>") {
		t.Errorf("avatar without address: %d %q %s", code, hdr.Get("Content-Type"), body)
	}
	if len(g.asked) != 0 {
		t.Errorf("Gravatar was asked without an address: %v", g.asked)
	}

	// Gravatar is asked by the hash of the trimmed, lowercased address, and
	// only once while the picture is cached.
	st.d.Store.SetProfile(david.ID, "David Olrik", "David@Example.org")
	for range 2 {
		code, body, hdr = st.do("GET", "/avatar", p.cookie, nil)
		if code != 200 || hdr.Get("Content-Type") != "image/png" || !bytes.Equal(body, picture) {
			t.Fatalf("avatar with a Gravatar: %d %q %q", code, hdr.Get("Content-Type"), body)
		}
	}
	if len(g.asked) != 1 || g.asked[0] != gravatarURL("david@example.org") {
		t.Errorf("Gravatar was asked %v", g.asked)
	}

	// An address Gravatar does not know gets initials, as does an answer that
	// is not a picture.
	st.d.Store.SetProfile(david.ID, "David Olrik", "unknown@example.org")
	code, body, hdr = st.do("GET", "/avatar", p.cookie, nil)
	if code != 200 || hdr.Get("Content-Type") != "image/svg+xml" || !strings.Contains(string(body), ">DO</text>") {
		t.Errorf("avatar unknown to Gravatar: %d %q %s", code, hdr.Get("Content-Type"), body)
	}
	g.ctype = "text/html"
	g.picture[gravatarURL("page@example.org")] = []byte("<script>")
	st.d.Store.SetProfile(david.ID, "<David>", "page@example.org")
	code, body, hdr = st.do("GET", "/avatar", p.cookie, nil)
	if code != 200 || hdr.Get("Content-Type") != "image/svg+xml" || !strings.Contains(string(body), ">&lt;</text>") {
		t.Errorf("avatar for a non-picture answer: %d %q %s", code, hdr.Get("Content-Type"), body)
	}
}

func TestUserMenu(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	p := st.enroll(david)
	st.d.Store.SetProfile(david.ID, "David Olrik", "")

	// Every signed-in page carries the menu: avatar and name open it. It says
	// who is signed in, then offers the profile and signing out. The form needs
	// its origin sent along.
	for _, path := range []string{"/", "/settings", "/log"} {
		_, body, hdr := st.do("GET", path, p.cookie, nil)
		_, menu, ok := strings.Cut(string(body), `<details class="who">`)
		if !ok {
			t.Fatalf("%s has no user menu", path)
		}
		menu, rest, _ := strings.Cut(menu, "</details>")
		for _, want := range []string{
			`<summary><img class="avatar" src="/avatar?v=`, `<span>David Olrik</span></summary>`,
			`<div class="menu" role="menu">`, `<strong>David Olrik</strong><span>admin</span>`,
			`<a role="menuitem" href="/settings"><svg aria-hidden="true"`, `</svg>Profile</a>`,
			`<form method="post" action="/logout"><button role="menuitem"><svg aria-hidden="true"`, `</svg>Sign out</button></form>`,
		} {
			if !strings.Contains(menu, want) {
				t.Errorf("%s user menu lacks %s", path, want)
			}
		}
		if strings.Contains(rest, `action="/logout"`) {
			t.Errorf("%s offers signing out outside the menu", path)
		}
		if hdr.Get("Referrer-Policy") != "same-origin" {
			t.Errorf("%s: logout form needs a same-origin referrer policy, got %q", path, hdr.Get("Referrer-Policy"))
		}
	}

	// The avatar address changes with the profile, so a cached one is not reused.
	src := func() string {
		_, body, _ := st.do("GET", "/", p.cookie, nil)
		_, s, _ := strings.Cut(string(body), `<img class="avatar" src="`)
		s, _, _ = strings.Cut(s, `"`)
		return s
	}
	before := src()
	st.d.Store.SetProfile(david.ID, "David Olrik", "david@example.org")
	if after := src(); after == before {
		t.Errorf("avatar address stayed %q after the profile changed", after)
	}

	// With an address on file the menu shows it under the name.
	if _, body, _ := st.do("GET", "/", p.cookie, nil); !strings.Contains(string(body), `<strong>David Olrik</strong><span>david@example.org</span>`) {
		t.Error("user menu lacks the address")
	}
}

func TestNotificationsPage(t *testing.T) {
	st := newSite(t)
	david, _ := st.d.Store.AddUser("david", store.RoleAdmin, -1)
	p := st.enroll(david)

	code, body, _ := st.do("GET", "/notifications", p.cookie, nil)
	if code != 200 || !strings.Contains(string(body), `id="push-state" data-subs="0"`) || !strings.Contains(string(body), `data-action="push-enable"`) {
		t.Fatalf("notifications page: %d %s", code, body)
	}

	// Settings links to the other pages for the phone, which has no sidebar.
	// The sidebar lists them itself, so there the links are hidden.
	_, body, _ = st.do("GET", "/settings", p.cookie, nil)
	_, sections, ok := strings.Cut(string(body), `<div class="sections">`)
	if !ok {
		t.Fatal("settings page has no section links")
	}
	for _, href := range []string{"/notifications", "/keys", "/passkeys", "/users", "/clients", "/rules", "/hosts"} {
		if !strings.Contains(sections, `href="`+href+`"`) {
			t.Errorf("settings page lacks a link to %s", href)
		}
	}
	if strings.Contains(string(body), `id="push-state"`) {
		t.Error("settings page still holds the notification controls")
	}
	_, css, _ := st.do("GET", "/static/style.css", "", nil)
	if _, desktop, _ := strings.Cut(string(css), "@media (min-width: 720px) {"); !strings.Contains(desktop, ".sections { display: none; }") {
		t.Error("desktop layout shows the section links")
	}
}

func TestAdminEditsProfiles(t *testing.T) {
	st := newSite(t)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	erik, _ := st.d.Store.AddUser("erik", store.RoleUser, -1)
	a, e := st.enroll(admin), st.enroll(erik)
	// change runs a user change through the admin's passkey.
	change := func(body map[string]any) {
		t.Helper()
		code, b, _ := st.do("POST", "/api/users/begin", a.cookie, body)
		if code != 200 {
			t.Fatalf("begin: %d %s", code, b)
		}
		id, opts := options(t, b)
		ao, err := virtualwebauthn.ParseAssertionOptions(opts)
		if err != nil {
			t.Fatal(err)
		}
		if code, b, _ := st.do("POST", "/api/users/finish?id="+id, a.cookie, virtualwebauthn.CreateAssertionResponse(st.rp, a.auth, a.cred, *ao)); code != 200 {
			t.Fatalf("finish: %d %s", code, b)
		}
	}

	// A new account can be given its profile right away.
	change(map[string]any{"action": "add", "name": "freja", "role": "user", "fullName": " Freja Holm ", "email": "freja@example.org"})
	if u, err := st.d.Store.UserByName("freja"); err != nil || u.FullName != "Freja Holm" || u.Email != "freja@example.org" {
		t.Fatalf("added user reads %+v, %v", u, err)
	}

	// Editing someone's profile alone leaves their role and sign-in as they were.
	change(map[string]any{"action": "edit", "name": "erik", "version": userVersion(erik), "role": "user", "fullName": "Erik Vang", "email": "erik@example.org"})
	erik, _ = st.d.Store.UserByName("erik")
	if erik.FullName != "Erik Vang" || erik.Email != "erik@example.org" || erik.Admin() {
		t.Fatalf("edited user reads %+v", erik)
	}
	if code, _, _ := st.do("GET", "/settings", e.cookie, nil); code != 200 {
		t.Errorf("profile edit signed the user out: %d", code)
	}
	_, body, _ := st.do("GET", "/users", a.cookie, nil)
	for _, want := range []string{`data-full-name="Erik Vang"`, `data-email="erik@example.org"`, "Erik Vang · erik@example.org"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("users page lacks %s", want)
		}
	}

	// The profile is part of what the admin saw: when the user changes it
	// meanwhile, the admin's edit is stale.
	stale := userVersion(erik)
	st.do("POST", "/profile", e.cookie, profileForm("Erik V.", "erik@example.org"), "Content-Type", formType)
	if code, _, _ := st.do("POST", "/api/users/begin", a.cookie, map[string]any{"action": "edit", "name": "erik", "version": stale, "role": "user", "fullName": "Overwritten"}); code != 409 {
		t.Errorf("stale profile edit answered %d", code)
	}
	erik, _ = st.d.Store.UserByName("erik")
	if code, _, _ := st.do("POST", "/api/users/begin", a.cookie, map[string]any{"action": "edit", "name": "erik", "version": userVersion(erik), "role": "user", "email": "not an address"}); code != 400 {
		t.Errorf("invalid address answered %d", code)
	}
	if _, err := st.d.ChangeUser("edit", erik, "user", -1, store.Profile{Email: "not an address"}, "admin"); err == nil {
		t.Error("daemon accepted an invalid address")
	}
	if erik, _ = st.d.Store.UserByName("erik"); erik.FullName != "Erik V." {
		t.Errorf("refused edits changed the name to %q", erik.FullName)
	}
}

func TestUsersPageAvatars(t *testing.T) {
	st := newSite(t)
	admin, _ := st.d.Store.AddUser("admin", store.RoleAdmin, -1)
	erik, _ := st.d.Store.AddUser("erik", store.RoleUser, -1)
	a, e := st.enroll(admin), st.enroll(erik)
	st.d.Store.SetProfile(erik.ID, "Erik Vang", "")
	st.s.avatarClient = &gravatar{}

	// Each account on the Users page shows its avatar.
	_, body, _ := st.do("GET", "/users", a.cookie, nil)
	for _, name := range []string{"admin", "erik"} {
		if !strings.Contains(string(body), `<img class="avatar" src="/avatar/`+name+`?v=`) {
			t.Errorf("users page lacks the avatar of %s", name)
		}
	}

	// Admins may fetch anyone's avatar, as they may see anyone's profile.
	code, body, hdr := st.do("GET", "/avatar/erik", a.cookie, nil)
	if code != 200 || hdr.Get("Content-Type") != "image/svg+xml" || !strings.Contains(string(body), ">EV</text>") {
		t.Errorf("avatar of another user: %d %q %s", code, hdr.Get("Content-Type"), body)
	}
	if code, _, _ := st.do("GET", "/avatar/nobody", a.cookie, nil); code != 404 {
		t.Errorf("avatar of a missing user answered %d", code)
	}
	// Other users get only their own, through /avatar.
	if code, _, _ := st.do("GET", "/avatar/admin", e.cookie, nil); code != 403 {
		t.Errorf("non-admin fetching another avatar answered %d", code)
	}
}
