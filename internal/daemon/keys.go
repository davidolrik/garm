package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/store"
)

// Recheck the account after authorization. SQLite can reuse IDs after deletion.
func (d *Daemon) checkKeyOwner(u *store.User) error {
	current, err := d.Store.UserByID(u.ID)
	if err != nil || !bytes.Equal(u.Handle, current.Handle) {
		return errors.New("key owner changed")
	}
	return nil
}

// CreateKey serializes file and database changes across CLI and web requests.
func (d *Daemon) CreateKey(u *store.User, name string, importKey bool, data []byte, by string) (control.KeyInfo, error) {
	var info control.KeyInfo
	if err := store.ValidName("key", name); err != nil {
		return info, err
	}
	d.keysMu.Lock()
	defer d.keysMu.Unlock()
	if err := d.checkKeyOwner(u); err != nil {
		return info, err
	}
	if _, err := d.Store.KeyByName(u.ID, name); err == nil {
		return info, fmt.Errorf("key %q already exists", name)
	} else if !errors.Is(err, store.ErrNotFound) {
		return info, err
	}
	comment := "garm:" + u.Name + "/" + name
	var pub ssh.PublicKey
	var err error
	detail := "new key"
	if importKey {
		detail = "import key"
		pub, err = d.Keys.Import(u.Name, name, data)
	} else {
		pub, err = d.Keys.Generate(u.Name, name, comment)
	}
	if err != nil {
		return info, err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment
	fp := ssh.FingerprintSHA256(pub)
	if err := d.Store.AddKey(u.ID, name, fp, line); err != nil {
		d.Keys.Remove(u.Name, name)
		return info, err
	}
	d.Audit.Append(audit.Entry{Event: "admin", User: u.Name, Key: name, KeyFP: fp, Decision: "allow", Approver: by, Detail: detail})
	d.Broker.Changed()
	return control.KeyInfo{Name: name, Owner: u.Name, Fingerprint: fp, PublicKey: line}, nil
}

func (d *Daemon) DeleteKey(u *store.User, name, fp, by string) error {
	d.keysMu.Lock()
	defer d.keysMu.Unlock()
	if err := d.checkKeyOwner(u); err != nil {
		return err
	}
	k, err := d.Store.KeyByName(u.ID, name)
	if err != nil || k.Fingerprint != fp {
		return errors.New("key missing or changed since confirmation")
	}
	if err := d.Keys.Remove(u.Name, k.Name); err != nil {
		return err
	}
	if err := d.Store.RemoveKey(k.ID); err != nil {
		return err
	}
	d.Audit.Append(audit.Entry{Event: "admin", User: u.Name, Key: name, KeyFP: fp, Decision: "allow", Approver: by, Detail: "remove key"})
	d.Broker.Changed()
	return nil
}
