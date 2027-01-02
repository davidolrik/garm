package web

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/hostkey"
)

// loggedHostKey returns the key the log recorded for an unnamed host with
// this fingerprint, or nil.
func (s *Server) loggedHostKey(fingerprint string) ssh.PublicKey {
	entries := s.audit.Tail(0, func(e audit.Entry) bool { return e.HostPublicKey != "" && e.HostKey == fingerprint })
	if len(entries) == 0 {
		return nil
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(entries[len(entries)-1].HostPublicKey))
	if err != nil || ssh.FingerprintSHA256(key) != fingerprint {
		return nil
	}
	return key
}

func (s *Server) hostsPage(w http.ResponseWriter, r *http.Request) {
	s.page(w, r, "hosts", map[string]any{"Hosts": s.backend.HostInfos()})
}

// Store the exact key alongside a one-use challenge. The finish request
// supplies only the assertion and cannot substitute another destination.
func (s *Server) hostBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action, Host, Fingerprint string
		Port                      int
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || !hostkey.ValidHost(body.Host) {
		fail(w, 400, "Enter a hostname or IP address.")
		return
	}
	req := control.Request{Host: body.Host}
	var fp, algorithm string
	switch body.Action {
	case "add", "trust":
		var key ssh.PublicKey
		if body.Action == "trust" {
			// The key comes from the log: a host proved it holds it during a
			// connection from a session, which also covers hosts the daemon
			// cannot reach itself.
			if key = s.loggedHostKey(body.Fingerprint); key == nil {
				fail(w, 409, "This key is no longer in the log.")
				return
			}
		} else {
			if body.Port < 1 || body.Port > 65535 {
				fail(w, 400, "Enter a port from 1 to 65535.")
				return
			}
			var err error
			if key, err = hostkey.Fetch(net.JoinHostPort(body.Host, strconv.Itoa(body.Port))); err != nil {
				fail(w, 502, "Garm could not fetch an SSH host key. Check the address and port.")
				return
			}
		}
		fp, algorithm = ssh.FingerprintSHA256(key), key.Type()
		for _, h := range s.backend.HostInfos() {
			if h.Host != body.Host {
				continue
			}
			if h.Fingerprint == fp {
				fail(w, 409, "This key is already trusted.")
				return
			}
			if !h.Managed {
				fail(w, 409, "This host is managed in known_hosts.")
				return
			}
			fail(w, 409, "Host key changed. Received "+fp+". Verify the change before removing the stored key.")
			return
		}
		req.Cmd = "hosts.add"
		req.Data = key.Marshal()
	case "remove":
		for _, h := range s.backend.HostInfos() {
			if h.Managed && h.Host == body.Host && h.Fingerprint == body.Fingerprint {
				fp, algorithm = h.Fingerprint, h.Type
				break
			}
		}
		if fp == "" {
			fail(w, 409, "Key missing or changed. Reload the page.")
			return
		}
		req.Cmd = "hosts.remove"
		req.Data = []byte(fp)
	default:
		fail(w, 400, "Unknown host action.")
		return
	}
	s.adminBegin(w, r, adminChange{"hosts", func(by string, _ []byte, _ map[string]any) error { return s.backend.ChangeHost(req, by, nil) }}, map[string]any{"fingerprint": fp, "algorithm": algorithm})
}
