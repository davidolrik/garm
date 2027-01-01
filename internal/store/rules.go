package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"go.olrik.dev/garm/internal/policy"
)

func (s *Store) WebRules() (policy.WebRules, error) {
	var set policy.WebRules
	var data []byte
	err := s.db.QueryRow("SELECT data FROM web_rules WHERE id=1").Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return set, nil
	}
	if err != nil {
		return set, err
	}
	err = json.Unmarshal(data, &set)
	return set, err
}

func (s *Store) SaveWebRules(set policy.WebRules) error {
	data, err := json.Marshal(set)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT OR REPLACE INTO web_rules(id,data) VALUES(1,?)", data)
	return err
}
