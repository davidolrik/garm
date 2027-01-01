package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"go.olrik.dev/garm/internal/policy"
)

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request) {
	p := s.backend.Policy()
	before, after := p.FileRules()
	clients, err := s.store.Clients(0)
	if err != nil {
		fail(w, 500, "Could not load clients.")
		return
	}
	s.page(w, r, "rules", map[string]any{"Clients": clients, "Before": before, "After": after, "Set": p.Web, "Default": p.Defaults.Action, "Hosts": s.backend.HostInfos()})
}

func (s *Server) rulesBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Revision, Action string
		Index            *int
		Rule             policy.WebRule
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil {
		fail(w, 400, "Invalid rule change.")
		return
	}
	p := s.backend.Policy()
	set := p.Web
	if set.Revision != body.Revision {
		fail(w, 409, "Rules changed. Reload the page before editing.")
		return
	}
	rules := slices.Clone(set.Rules)
	i := -1
	if body.Index != nil {
		i = *body.Index
	}
	if body.Action != "add" && (i < 0 || i >= len(rules)) {
		fail(w, 400, "No such rule.")
		return
	}
	var detail string
	switch body.Action {
	case "add":
		rules = append(rules, body.Rule)
		detail = fmt.Sprintf("Added rule %q (%s)", body.Rule.Name, body.Rule.Action)
	case "edit":
		detail = fmt.Sprintf("Edited rule %q to %q (%s)", rules[i].Name, body.Rule.Name, body.Rule.Action)
		rules[i] = body.Rule
	case "remove":
		detail = fmt.Sprintf("Removed rule %q", rules[i].Name)
		rules = slices.Delete(rules, i, i+1)
	case "up", "down":
		j := i - 1
		if body.Action == "down" {
			j = i + 1
		}
		if j < 0 || j >= len(rules) {
			fail(w, 400, "Cannot move rule further.")
			return
		}
		detail = fmt.Sprintf("Moved rule %q to position %d", rules[i].Name, j+1)
		rules[i], rules[j] = rules[j], rules[i]
	default:
		fail(w, 400, "Unknown rule action.")
		return
	}
	set.Rules = rules
	if _, err := p.WithWeb(set); err != nil {
		fail(w, 400, err.Error())
		return
	}
	s.adminBegin(w, r, adminChange{"rules", func(by string, _ []byte, _ map[string]any) error { return s.backend.SaveRules(set, by, detail) }}, map[string]any{})
}
