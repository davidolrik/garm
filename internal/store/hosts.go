package store

func (s *Store) HostKeys() (map[string][]byte, error) {
	rows, err := s.db.Query("SELECT host, public_key FROM host_keys")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make(map[string][]byte)
	for rows.Next() {
		var host string
		var key []byte
		if err := rows.Scan(&host, &key); err != nil {
			return nil, err
		}
		keys[host] = key
	}
	return keys, rows.Err()
}

// SetHostKey never overwrites an existing pin. A nil key removes the pin.
func (s *Store) SetHostKey(host string, key []byte) error {
	if key == nil {
		_, err := s.db.Exec("DELETE FROM host_keys WHERE host = ?", host)
		return err
	}
	_, err := s.db.Exec("INSERT INTO host_keys(host, public_key) VALUES (?, ?)", host, key)
	return err
}
