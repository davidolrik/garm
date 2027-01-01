package store

import "errors"

// RenamePasskey matches the credential as well as the row ID because SQLite
// can reuse IDs. A stale browser must not change a replacement credential.
func (s *Store) RenamePasskey(p Passkey, name string) error {
	res, err := s.db.Exec("UPDATE passkeys SET name=? WHERE user_id=? AND id=? AND cred_id=? AND name=?", name, p.UserID, p.ID, p.CredID, p.Name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

// RemoveWebPasskey preserves at least one credential even for concurrent
// removals and invalidates outstanding web access in the same transaction.
func (s *Store) RemoveWebPasskey(p Passkey) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM passkeys WHERE user_id=? AND id=? AND cred_id=? AND name=?
 AND EXISTS (SELECT 1 FROM passkeys WHERE user_id=? AND id<>?)`, p.UserID, p.ID, p.CredID, p.Name, p.UserID, p.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("passkey changed or is the last one on the account")
	}
	for _, q := range []string{"DELETE FROM web_sessions WHERE user_id=?", "DELETE FROM enroll_tokens WHERE user_id=?"} {
		if _, err := tx.Exec(q, p.UserID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
