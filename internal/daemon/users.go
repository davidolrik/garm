package daemon

import (
	"bytes"
	"errors"
	"fmt"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/store"
)

// ChangeUser serializes account changes with session creation. For existing
// accounts the caller supplies the snapshot that was shown before approval.
func (d *Daemon) ChangeUser(action string, target *store.User, role string, uid int, profile store.Profile, by string) (string, error) {
	d.usersMu.Lock()
	defer d.usersMu.Unlock()
	if action == "add" || action == "edit" {
		if role != store.RoleAdmin && role != store.RoleUser {
			return "", errors.New("invalid role")
		}
		if uid < -1 || int64(uid) > 4294967294 {
			return "", errors.New("invalid Unix UID")
		}
		var err error
		if profile, err = store.ValidProfile(profile.FullName, profile.Email); err != nil {
			return "", err
		}
	}
	if action != "add" {
		current, err := d.Store.UserByName(target.Name)
		if err != nil || !bytes.Equal(current.Handle, target.Handle) || current.Role != target.Role || current.UID != target.UID ||
			current.FullName != target.FullName || current.Email != target.Email {
			return "", errors.New("account changed. Reload and try again")
		}
		if target.Admin() && (action == "remove" || action == "edit" && role != store.RoleAdmin) {
			n, err := d.Store.CountAdmins()
			if err != nil {
				return "", err
			}
			if n <= 1 {
				return "", errors.New("cannot remove or demote the last admin")
			}
		}
	}
	var detail, link string
	switch action {
	case "add":
		u, err := d.Store.AddUser(target.Name, role, uid)
		if err != nil {
			return "", err
		}
		if profile != (store.Profile{}) {
			if err := d.Store.SetProfile(u.ID, profile.FullName, profile.Email); err != nil {
				d.Store.RemoveUser(u.ID)
				return "", err
			}
		}
		detail = fmt.Sprintf("add user as %s, uid %d", role, uid)
		if d.Cfg.Web.Origin != "" {
			link, err = d.EnrollLink(u)
			if err != nil {
				d.Store.RemoveUser(u.ID)
				return "", err
			}
		}
	case "invite":
		token, err := d.Store.ReplaceFirstInvite(target.ID)
		if err != nil {
			return "", err
		}
		link = d.Cfg.Web.Origin + "/enroll/" + token
		detail = "first enrolment link replaced"
	case "edit", "remove":
		revoke := action == "remove" || uid != target.UID
		var sessions []*store.Session
		if revoke {
			var err error
			sessions, err = d.Store.LiveSessions(target.ID)
			if err != nil {
				return "", err
			}
		}
		if action == "edit" {
			if err := d.Store.UpdateUser(target.ID, role, uid); err != nil {
				return "", err
			}
			detail = fmt.Sprintf("change user from %s (uid %d) to %s (uid %d)", target.Role, target.UID, role, uid)
			if profile != (store.Profile{FullName: target.FullName, Email: target.Email}) {
				if err := d.Store.SetProfile(target.ID, profile.FullName, profile.Email); err != nil {
					return "", err
				}
				detail += ", profile changed"
			}
		}
		reason := "Unix UID changed"
		if action == "remove" {
			reason = "user removed"
		}
		for _, s := range sessions {
			d.EndSession(s.ID, reason, by)
		}
		if action == "remove" {
			d.keysMu.Lock()
			defer d.keysMu.Unlock()
			if err := d.Keys.RemoveOwner(target.Name); err != nil {
				return "", err
			}
			if err := d.Store.RemoveUser(target.ID); err != nil {
				return "", err
			}
			detail = "remove user"
		}
	default:
		return "", errors.New("invalid user action")
	}
	d.Audit.Append(audit.Entry{Event: "admin", User: target.Name, Decision: "allow", Approver: by, Detail: detail})
	d.Broker.Changed()
	return link, nil
}
