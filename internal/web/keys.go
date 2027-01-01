package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"

	"go.olrik.dev/garm/internal/store"
)

const maxKeySize = 64 << 10

func (s *Server) keyOwner(w http.ResponseWriter, r *http.Request, name string) *store.User {
	u := userOf(r)
	if name == "" || name == u.Name {
		return u
	}
	if !u.Admin() {
		fail(w, 403, "You can only manage your own keys.")
		return nil
	}
	owner, err := s.store.UserByName(name)
	if err != nil {
		fail(w, 404, "Unknown key owner.")
		return nil
	}
	return owner
}

func (s *Server) keysPage(w http.ResponseWriter, r *http.Request) {
	owner := s.keyOwner(w, r, r.URL.Query().Get("owner"))
	if owner == nil {
		return
	}
	keys, err := s.store.Keys(owner.ID)
	if err != nil {
		fail(w, 500, "Could not load keys.")
		return
	}
	var users []*store.User
	if userOf(r).Admin() {
		users, err = s.store.Users()
		if err != nil {
			fail(w, 500, "Could not load owners.")
			return
		}
	}
	s.page(w, r, "keys", map[string]any{"Owner": owner.Name, "Users": users, "Keys": keys})
}

func (s *Server) keyBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action, Owner, Name, Fingerprint string
		Digest                           []byte
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
		fail(w, 400, "Invalid key request.")
		return
	}
	owner := s.keyOwner(w, r, body.Owner)
	if owner == nil {
		return
	}
	if err := store.ValidName("key", body.Name); err != nil {
		fail(w, 400, err.Error())
		return
	}
	key, err := s.store.KeyByName(owner.ID, body.Name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		fail(w, 500, "Could not check key.")
		return
	}
	switch body.Action {
	case "remove":
		if key == nil || body.Fingerprint != key.Fingerprint {
			fail(w, 409, "Key missing or changed. Reload the page.")
			return
		}
	case "new", "import":
		if key != nil {
			fail(w, 409, "A key with that name already exists.")
			return
		}
		if body.Action == "import" && len(body.Digest) != sha256.Size {
			fail(w, 400, "Choose a private key file.")
			return
		}
	default:
		fail(w, 400, "Unknown key action.")
		return
	}
	// Bind imports to the selected bytes without keeping private keys in the
	// ceremony cache. Only the digest is sent before the passkey prompt.
	s.adminBegin(w, r, adminChange{"keys", func(by string, data []byte, _ map[string]any) error {
		if body.Action == "remove" {
			return s.backend.DeleteKey(owner, body.Name, body.Fingerprint, by)
		}
		importing := body.Action == "import"
		if importing {
			sum := sha256.Sum256(data)
			if len(data) == 0 || !bytes.Equal(body.Digest, sum[:]) {
				return errors.New("key file changed since confirmation")
			}
		}
		_, err := s.backend.CreateKey(owner, body.Name, importing, data, by)
		if err != nil && importing {
			return errors.New("cannot import key. Choose an unencrypted SSH private key and an unused name")
		}
		return err
	}}, map[string]any{})
}
