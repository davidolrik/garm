package control

import (
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

func ClientFingerprint(line string) (string, error) {
	line = strings.TrimSpace(line)
	pub, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	_, cert := pub.(*ssh.Certificate)
	if err != nil || cert || len(opts) > 0 || len(rest) > 0 || strings.ContainsAny(line, "\r\n") {
		return "", errors.New("expected one plain OpenSSH public key")
	}
	return ssh.FingerprintSHA256(pub), nil
}
