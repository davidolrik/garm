// Package hostkey discovers a single SSH destination key without logging in.
package hostkey

import (
	"errors"
	"net"
	"regexp"
	"time"

	"golang.org/x/crypto/ssh"
)

var hostName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,252}$`)

func ValidHost(host string) bool { return hostName.MatchString(host) || net.ParseIP(host) != nil }

// Stop after SSH verifies the server's key exchange signature, before user
// authentication. No credentials or agent socket are needed for discovery.
func Fetch(addr string) (ssh.PublicKey, error) {
	deadline := time.Now().Add(10 * time.Second)
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	var key ssh.PublicKey
	stop := errors.New("host key received")
	cfg := &ssh.ClientConfig{
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
		HostKeyCallback: func(_ string, _ net.Addr, pub ssh.PublicKey) error {
			key = pub
			return stop
		},
	}
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if key == nil {
		return nil, err
	}
	return key, nil
}
