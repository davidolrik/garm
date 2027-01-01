package daemon

import (
	"errors"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/policy"
	"go.olrik.dev/garm/internal/store"
)

func (d *Daemon) SaveRules(set policy.WebRules, by, detail string) error {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	current := d.Policy()
	if current.Web.Revision != set.Revision {
		return errors.New("rules changed since you opened the editor. Reload the page and try again")
	}
	set.Revision = store.NewToken()
	next, err := current.WithWeb(set)
	if err != nil {
		return err
	}
	if err = d.Store.SaveWebRules(set); err != nil {
		return err
	}
	d.pol.Store(next)
	d.Audit.Append(audit.Entry{Event: "admin", User: by, Detail: detail, Decision: "allow", DecidedBy: "passkey"})
	d.Broker.Changed()
	return nil
}
