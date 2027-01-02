package store

import (
	"errors"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Profile is how an account shows. Both fields are optional.
type Profile struct {
	FullName, Email string
}

// ValidProfile trims a profile and checks that it holds a short single-line
// name and a bare email address.
func ValidProfile(fullName, email string) (Profile, error) {
	p := Profile{strings.TrimSpace(fullName), strings.TrimSpace(email)}
	if utf8.RuneCountInString(p.FullName) > 80 || strings.ContainsFunc(p.FullName, unicode.IsControl) {
		return Profile{}, errors.New("Enter a name of at most 80 characters.")
	}
	if p.Email != "" {
		// "Name <address>" parses too, but is not a bare address.
		if a, err := mail.ParseAddress(p.Email); err != nil || a.Address != p.Email || len(p.Email) > 254 {
			return Profile{}, errors.New("Enter a valid email address.")
		}
	}
	return p, nil
}

// A role change invalidates outstanding enrolment links and web sign-ins.
// An old invitation must never confer a newly elevated role.
func (s *Store) UpdateUser(id int64, role string, uid int) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var prev string
	if err := tx.QueryRow("SELECT role FROM users WHERE id=?", id).Scan(&prev); err != nil {
		return err
	}
	var value any
	if uid >= 0 {
		value = uid
	}
	if _, err := tx.Exec("UPDATE users SET role=?,uid=? WHERE id=?", role, value, id); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return errors.New("Unix UID already assigned")
		}
		return err
	}
	if prev != role {
		for _, q := range []string{"DELETE FROM enroll_tokens WHERE user_id=?", "DELETE FROM web_sessions WHERE user_id=?"} {
			if _, err := tx.Exec(q, id); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) ReplaceFirstInvite(id int64) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM enroll_tokens WHERE user_id=?", id); err != nil {
		return "", err
	}
	token := NewToken()
	res, err := tx.Exec(`INSERT INTO enroll_tokens(hash,user_id,expires)
 SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM passkeys WHERE user_id=?)`, hashToken(token), id, unix(time.Now().Add(10*time.Minute)), id)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", errors.New("this account already has a passkey")
	}
	return token, tx.Commit()
}

// SetProfile stores what the account shows as. It grants nothing, so unlike a
// role change it leaves enrolment links and sign-ins alone.
func (s *Store) SetProfile(id int64, fullName, email string) error {
	res, err := s.db.Exec("UPDATE users SET full_name=?,email=? WHERE id=?", fullName, email, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}
