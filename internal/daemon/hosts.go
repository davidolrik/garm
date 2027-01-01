package daemon

import (
	"errors"
	"fmt"
	"sort"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/hostkey"
)

// File entries take precedence. Keep shadowed pins visible for removal.
func (k *knownHosts) merge(managed map[string][]byte) error {
	static := make(map[string]bool)
	for _, h := range k.entries {
		static[h.Host] = true
	}
	var hosts []string
	for h := range managed {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		raw := managed[h]
		key, err := ssh.ParsePublicKey(raw)
		if err != nil {
			return fmt.Errorf("stored host key for %s: %w", h, err)
		}
		k.entries = append(k.entries, control.HostInfo{Host: h, Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), Managed: true})
		if !static[h] {
			k.names[string(raw)] = append(k.names[string(raw)], h)
		}
	}
	return nil
}

func (d *Daemon) HostInfos() []control.HostInfo { return d.hosts.Load().entries }

func (cc *ctlConn) hostCommand(req control.Request) (*control.Response, error) {
	if err := cc.admin(); err != nil {
		return nil, err
	}
	d := cc.d
	if req.Cmd == "hosts.list" {
		return &control.Response{Hosts: d.hosts.Load().entries}, nil
	}
	if err := d.ChangeHost(req, cc.who(), cc.confirm); err != nil {
		return nil, err
	}
	return &control.Response{}, nil
}

// ChangeHost applies an authorized change. Web callers have already verified
// a passkey for this exact request. CLI callers confirm before taking the lock.
func (d *Daemon) ChangeHost(req control.Request, by string, confirm func(string, string) error) error {
	if !hostkey.ValidHost(req.Host) {
		return errors.New("invalid host name")
	}
	var key []byte
	var fp, title string
	if req.Cmd == "hosts.add" {
		pub, err := ssh.ParsePublicKey(req.Data)
		if err != nil {
			return err
		}
		if _, ok := pub.(*ssh.Certificate); ok {
			return errors.New("expected a plain SSH host key")
		}
		key = pub.Marshal()
		fp = ssh.FingerprintSHA256(pub)
		title = "Trust SSH host " + req.Host
	} else if req.Cmd == "hosts.remove" {
		for _, h := range d.hosts.Load().entries {
			if h.Managed && h.Host == req.Host && h.Fingerprint == string(req.Data) {
				fp = h.Fingerprint
				break
			}
		}
		if fp == "" {
			return errors.New("host key missing or changed since confirmation")
		}
		title = "Remove SSH host " + req.Host
	} else {
		return errors.New("invalid host action")
	}
	// Do not hold the reload lock while waiting for a passkey.
	if confirm != nil {
		if err := confirm(title, fp); err != nil {
			return err
		}
	}
	d.configMu.Lock()
	defer d.configMu.Unlock()
	kh, err := loadKnownHosts(d.Cfg.KnownHosts)
	if err != nil {
		return err
	}
	managed, err := d.Store.HostKeys()
	if err != nil {
		return err
	}
	if key != nil {
		for _, h := range kh.entries {
			if h.Host == req.Host {
				return errors.New("host is managed in known_hosts")
			}
		}
		if managed[req.Host] != nil {
			return errors.New("host already pinned, remove the old key first")
		}
		managed[req.Host] = key
	} else {
		old, err := ssh.ParsePublicKey(managed[req.Host])
		if err != nil || ssh.FingerprintSHA256(old) != fp {
			return errors.New("host key missing or changed since confirmation")
		}
		delete(managed, req.Host)
	}
	if err := kh.merge(managed); err != nil {
		return err
	}
	if err := d.Store.SetHostKey(req.Host, key); err != nil {
		return err
	}
	d.hosts.Store(kh)
	d.Audit.Append(audit.Entry{Event: "admin", User: by, Host: req.Host, HostKey: fp, Decision: "allow", Detail: title})
	d.Broker.Changed()
	return nil
}
