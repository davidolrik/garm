package web

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/store"
)

func passkeyVersion(p store.Passkey) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%x/%s", p.CredID, p.Name))))
}

func (s *Server) passkeysPage(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.Passkeys(userOf(r).ID)
	if err != nil {
		fail(w, 500, "Could not load passkeys.")
		return
	}
	s.page(w, r, "passkeys", map[string]any{"Passkeys": keys})
}

func (s *Server) passkeyBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action, Name, Version string
		ID                    int64
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil {
		fail(w, 400, "Invalid passkey request.")
		return
	}
	u := userOf(r)
	var target store.Passkey
	var options []webauthn.LoginOption
	switch body.Action {
	case "enroll":
	case "remove", "rename":
		keys, err := s.store.Passkeys(u.ID)
		if err != nil {
			fail(w, 500, "Could not load passkeys.")
			return
		}
		var others []protocol.CredentialDescriptor
		for _, p := range keys {
			if p.ID == body.ID {
				target = p
				continue
			}
			others = append(others, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: p.CredID})
		}
		if target.ID == 0 || passkeyVersion(target) != body.Version {
			fail(w, 409, "Passkey missing or changed. Reload the page.")
			return
		}
		if body.Action == "remove" {
			if len(others) == 0 {
				fail(w, 409, "Add another passkey before removing this one.")
				return
			}
			// Require proof of access to a credential that will remain on the account.
			options = append(options, webauthn.WithAllowedCredentials(others))
		} else {
			body.Name = strings.TrimSpace(body.Name)
			if body.Name == "" || len([]rune(body.Name)) > 40 {
				fail(w, 400, "Enter a name of 1 to 40 characters.")
				return
			}
		}
	default:
		fail(w, 400, "Unknown passkey action.")
		return
	}
	s.adminBegin(w, r, adminChange{"passkeys", func(by string, _ []byte, result map[string]any) error {
		detail := fmt.Sprintf("%s passkey #%d", body.Action, target.ID)
		switch body.Action {
		case "enroll":
			link, err := s.backend.EnrollLink(u)
			if err != nil {
				return err
			}
			result["link"] = link
			detail = "enrolment link issued"
		case "rename":
			if err := s.store.RenamePasskey(target, body.Name); err != nil {
				return err
			}
		case "remove":
			if err := s.store.RemoveWebPasskey(target); err != nil {
				return err
			}
		}
		s.audit.Append(audit.Entry{Event: "admin", User: by, Approver: by, Decision: "allow", DecidedBy: "passkey", Detail: detail})
		s.broker.Changed()
		return nil
	}}, map[string]any{}, options...)
}
