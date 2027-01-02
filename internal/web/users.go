package web

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"

	"go.olrik.dev/garm/internal/store"
)

type userRow struct {
	Name, Role, Version           string
	FullName, Email, Avatar       string
	UID, Passkeys, Sessions, Keys int
	Self                          bool
}

func userVersion(u *store.User) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%x/%s/%d/%q/%q", u.Handle, u.Role, u.UID, u.FullName, u.Email))))
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.Users()
	if err != nil {
		fail(w, 500, "Could not load users.")
		return
	}
	rows := make([]userRow, 0, len(users))
	for _, u := range users {
		passkeys, e1 := s.store.Passkeys(u.ID)
		sessions, e2 := s.store.LiveSessions(u.ID)
		keys, e3 := s.store.Keys(u.ID)
		if e1 != nil || e2 != nil || e3 != nil {
			fail(w, 500, "Could not load user details.")
			return
		}
		rows = append(rows, userRow{Name: u.Name, FullName: u.FullName, Email: u.Email, Avatar: userAvatarURL(u), Role: u.Role, UID: u.UID, Version: userVersion(u), Passkeys: len(passkeys), Sessions: len(sessions), Keys: len(keys), Self: u.ID == userOf(r).ID})
	}
	s.page(w, r, "users", map[string]any{"Users": rows})
}

func (s *Server) userBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action, Name, Role, Version string
		FullName, Email             string
		UID                         *int
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil {
		fail(w, 400, "Invalid user change.")
		return
	}
	if err := store.ValidName("user", body.Name); err != nil {
		fail(w, 400, err.Error())
		return
	}
	uid := -1
	if body.UID != nil {
		uid = *body.UID
		if uid < 0 || int64(uid) > 4294967294 {
			fail(w, 400, "Invalid Unix UID.")
			return
		}
	}
	target := &store.User{Name: body.Name}
	if body.Action != "add" {
		u, err := s.store.UserByName(body.Name)
		if err != nil || body.Version != userVersion(u) {
			fail(w, 409, "Account changed. Reload the page.")
			return
		}
		target = u
		if u.ID == userOf(r).ID && (body.Action == "remove" || body.Action == "edit" && body.Role != u.Role) {
			fail(w, 403, "Ask another admin to remove your account or change your role.")
			return
		}
	}
	var profile store.Profile
	switch body.Action {
	case "add", "edit":
		if body.Role != store.RoleUser && body.Role != store.RoleAdmin {
			fail(w, 400, "Choose a role.")
			return
		}
		var err error
		if profile, err = store.ValidProfile(body.FullName, body.Email); err != nil {
			fail(w, 400, err.Error())
			return
		}
		if body.Action == "add" {
			if _, err := s.store.UserByName(body.Name); err == nil {
				fail(w, 409, "Username already in use.")
				return
			}
		}
		if uid >= 0 {
			if other, err := s.store.UserByUID(uid); err == nil && other.ID != target.ID {
				fail(w, 409, "Unix UID already assigned.")
				return
			}
		}
	case "invite":
		if passkeys, err := s.store.Passkeys(target.ID); err != nil || len(passkeys) > 0 {
			fail(w, 409, "Cannot issue a first enrolment link for this account.")
			return
		}
	case "remove":
	default:
		fail(w, 400, "Unknown user action.")
		return
	}
	s.adminBegin(w, r, adminChange{"users", func(by string, _ []byte, result map[string]any) error {
		link, err := s.backend.ChangeUser(body.Action, target, body.Role, uid, profile, by)
		if link != "" {
			result["link"] = link
		}
		return err
	}}, map[string]any{})
}
