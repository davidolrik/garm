// Package sshwire understands the few SSH wire blobs Garm has to judge: the
// data an agent is asked to sign, and the session-bind@openssh.com extension.
package sshwire

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/policy"
)

const (
	SessionBindExt = "session-bind@openssh.com"
	sshsigMagic    = "SSHSIG"
	msgUserauthReq = 50
	methodPubkey   = "publickey"
	methodHostBnd  = "publickey-hostbound-v00@openssh.com"
)

// SignInfo is what the data in a SIGN_REQUEST turns out to be.
type SignInfo struct {
	Kind string // policy.KindSSHAuth, KindSSHSig or KindUnknown

	// ssh-auth
	SessionID  []byte
	RemoteUser string
	PubKey     []byte // key blob named inside the request
	HostKey    []byte // server host key, only with the hostbound method

	// sshsig
	Namespace string
	HashAlg   string
}

// Classify never fails: anything it cannot fully parse is "unknown".
func Classify(data []byte) SignInfo {
	if bytes.HasPrefix(data, []byte(sshsigMagic)) {
		var m struct {
			Namespace string
			Reserved  string
			HashAlg   string
			Hash      []byte
		}
		if err := ssh.Unmarshal(data[len(sshsigMagic):], &m); err == nil && m.Namespace != "" &&
			(m.HashAlg == "sha256" || m.HashAlg == "sha512") && len(m.Hash) > 0 {
			return SignInfo{Kind: policy.KindSSHSig, Namespace: m.Namespace, HashAlg: m.HashAlg}
		}
		return SignInfo{Kind: policy.KindUnknown}
	}
	var m struct {
		SessionID []byte
		Type      byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
		Rest      []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(data, &m); err != nil {
		return SignInfo{Kind: policy.KindUnknown}
	}
	if m.Type != msgUserauthReq || m.Service != "ssh-connection" || !m.HasSig ||
		len(m.SessionID) == 0 || len(m.PubKey) == 0 {
		return SignInfo{Kind: policy.KindUnknown}
	}
	info := SignInfo{Kind: policy.KindSSHAuth, SessionID: m.SessionID, RemoteUser: m.User, PubKey: m.PubKey}
	switch m.Method {
	case methodPubkey:
		if len(m.Rest) != 0 {
			return SignInfo{Kind: policy.KindUnknown}
		}
	case methodHostBnd:
		var hb struct{ HostKey []byte }
		if err := ssh.Unmarshal(m.Rest, &hb); err != nil || len(hb.HostKey) == 0 {
			return SignInfo{Kind: policy.KindUnknown}
		}
		info.HostKey = hb.HostKey
	default:
		return SignInfo{Kind: policy.KindUnknown}
	}
	return info
}

// Binding is one verified session-bind: the host key provably took part in the
// key exchange that produced SessionID.
type Binding struct {
	HostKey    ssh.PublicKey
	SessionID  []byte
	Forwarding bool
}

// ParseSessionBind parses the extension payload and checks the host key's
// signature over the session ID. Without that check a client could claim any
// destination it likes.
func ParseSessionBind(contents []byte) (Binding, error) {
	var m struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &m); err != nil {
		return Binding{}, fmt.Errorf("session-bind: %w", err)
	}
	if len(m.SessionID) == 0 || len(m.SessionID) > 128 {
		return Binding{}, errors.New("session-bind: bad session id")
	}
	hk, err := ssh.ParsePublicKey(m.HostKey)
	if err != nil {
		return Binding{}, fmt.Errorf("session-bind: host key: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(m.Signature, &sig); err != nil {
		return Binding{}, fmt.Errorf("session-bind: signature: %w", err)
	}
	if err := hk.Verify(m.SessionID, &sig); err != nil {
		return Binding{}, fmt.Errorf("session-bind: host key signature does not verify: %w", err)
	}
	return Binding{HostKey: hk, SessionID: m.SessionID, Forwarding: m.Forwarding}, nil
}

// Destination is the outcome of matching a sign request against the bindings
// seen on its connection.
type Destination struct {
	HostKey   ssh.PublicKey // nil = not proven
	Forwarded bool
}

// Resolve applies OpenSSH's own rules: a userauth request must carry the
// session ID of the most recent binding, and with the hostbound method the
// host key inside the request must be that binding's key.
func Resolve(info SignInfo, bindings []Binding) (Destination, error) {
	var d Destination
	for _, b := range bindings {
		if b.Forwarding {
			d.Forwarded = true
		}
	}
	if len(bindings) > 1 {
		d.Forwarded = true
	}
	if info.Kind != policy.KindSSHAuth || len(bindings) == 0 {
		return d, nil
	}
	last := bindings[len(bindings)-1]
	if !bytes.Equal(last.SessionID, info.SessionID) {
		return d, errors.New("sign request is for a different SSH session than the one bound to this connection")
	}
	if info.HostKey != nil && !bytes.Equal(info.HostKey, last.HostKey.Marshal()) {
		return d, errors.New("host key in sign request differs from the bound host key")
	}
	d.HostKey = last.HostKey
	return d, nil
}
