package store

import (
	"errors"
	"strings"
	"time"
)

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
