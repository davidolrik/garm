package store

import (
	"errors"
	"strings"
)

type Client struct {
	Name        string `json:"name"`
	Owner       string `json:"owner"`
	Fingerprint string `json:"fingerprint"`
}

func (s *Store) Clients(ownerID int64) ([]Client, error) {
	rows, err := s.db.Query(`SELECT c.name,u.name,c.fingerprint FROM clients c JOIN users u ON u.id=c.owner_id WHERE ?=0 OR c.owner_id=? ORDER BY u.name,c.name`, ownerID, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var clients []Client
	for rows.Next() {
		var c Client
		if err := rows.Scan(&c.Name, &c.Owner, &c.Fingerprint); err != nil {
			return nil, err
		}
		clients = append(clients, c)
	}
	return clients, rows.Err()
}

func (s *Store) RegisterClient(owner int64, name, fp string) error {
	_, err := s.db.Exec("INSERT INTO clients(owner_id,name,fingerprint) VALUES(?,?,?)", owner, name, fp)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return errors.New("client name or key already registered")
	}
	return err
}

func (s *Store) RemoveClient(owner int64, name, fp string) error {
	res, err := s.db.Exec("DELETE FROM clients WHERE owner_id=? AND name=? AND fingerprint=?", owner, name, fp)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ClientOwner(fp string) (*User, error) {
	var id int64
	if err := s.db.QueryRow("SELECT owner_id FROM clients WHERE fingerprint=?", fp).Scan(&id); err != nil {
		return nil, err
	}
	return s.UserByID(id)
}
