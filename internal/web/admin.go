package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

func (s *Server) adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request) {
		if !userOf(r).Admin() {
			fail(w, 403, "admins only")
			return
		}
		next(w, r)
	})
}

type adminChange struct {
	kind  string
	apply func(string, []byte, map[string]any) error
}

// Only the server retains the validated change, bound to a single challenge.
func (s *Server) adminBegin(w http.ResponseWriter, r *http.Request, change adminChange, result map[string]any, options ...webauthn.LoginOption) {
	u := userOf(r)
	wu, err := s.waUser(u)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	options = append(options, webauthn.WithUserVerification(protocol.VerificationRequired))
	opts, sess, err := s.wa.BeginLogin(wu, options...)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	id := s.putCeremony(ceremony{userID: u.ID, change: &change, data: *sess})
	result["id"], result["options"] = id, opts
	writeJSON(w, result)
}

func (s *Server) adminFinish(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := userOf(r)
		c, ok := s.takeCeremony(r.URL.Query().Get("id"))
		if !ok || c.change == nil || c.change.kind != kind || c.userID != u.ID {
			fail(w, 410, "Confirmation expired. Try again.")
			return
		}
		wu, err := s.waUser(u)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		var assertion io.Reader = r.Body
		var upload struct {
			Assertion json.RawMessage
			Key       []byte
		}
		if kind == "keys" {
			if json.NewDecoder(r.Body).Decode(&upload) != nil || len(upload.Key) > maxKeySize {
				fail(w, 400, "Invalid key request.")
				return
			}
			defer clear(upload.Key)
			assertion = bytes.NewReader(upload.Assertion)
		}
		parsed, err := protocol.ParseCredentialRequestResponseBody(assertion)
		if err != nil {
			fail(w, 400, "Invalid passkey response.")
			return
		}
		cred, err := s.wa.ValidateLogin(wu, c.data, parsed)
		if err != nil {
			fail(w, 401, "Passkey verification failed.")
			return
		}
		s.saveCredential(cred)
		result := map[string]any{"ok": true}
		if err := c.change.apply(u.Name, upload.Key, result); err != nil {
			fail(w, 409, err.Error())
			return
		}
		writeJSON(w, result)
	}
}
