package web

import (
	"encoding/json"
	"net"
	"net/http"

	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/store"
)

func (s *Server) clientsPage(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.Users()
	if err != nil {
		fail(w, 500, "Could not load owners.")
		return
	}
	clients, err := s.store.Clients(0)
	if err != nil {
		fail(w, 500, "Could not load clients.")
		return
	}
	owner := r.URL.Query().Get("owner")
	if owner == "" {
		owner = userOf(r).Name
	}
	addr, pin := s.backend.SSHInfo()
	_, port, _ := net.SplitHostPort(addr)
	s.page(w, r, "clients", map[string]any{"SSHAddress": addr, "SSHPort": port, "SSHKey": pin, "Clients": clients, "Users": users, "Owner": owner})
}

func (s *Server) clientBegin(w http.ResponseWriter, r *http.Request) {
	var body struct{ Action, Owner, Name, PublicKey, Fingerprint string }
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil {
		fail(w, 400, "Invalid client request.")
		return
	}
	if err := store.ValidName("client", body.Name); err != nil {
		fail(w, 400, err.Error())
		return
	}
	owner, err := s.store.UserByName(body.Owner)
	if err != nil {
		fail(w, 400, "Unknown owner.")
		return
	}
	fp := body.Fingerprint
	remove := body.Action == "remove"

	if !remove {
		fp, err = control.ClientFingerprint(body.PublicKey)
		if body.Action != "add" || err != nil {
			fail(w, 400, "Paste one plain OpenSSH public key.")
			return
		}
	}
	clients, err := s.store.Clients(0)
	if err != nil {
		fail(w, 500, "Could not load clients.")
		return
	}
	found := false
	for _, c := range clients {
		same := c.Owner == owner.Name && c.Name == body.Name
		if !remove && (c.Fingerprint == fp || same) {
			fail(w, 409, "Client name or public key already registered.")
			return
		}
		if same && c.Fingerprint == fp {
			found = true
		}
	}
	if remove && !found {
		fail(w, 409, "Client missing or changed. Reload the page.")
		return
	}
	name := body.Name
	s.adminBegin(w, r, adminChange{"clients", func(by string, _ []byte, _ map[string]any) error {
		return s.backend.ChangeClient(owner, name, fp, remove, by)
	}}, map[string]any{"fingerprint": fp})
}
