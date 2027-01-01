package daemon_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"

	"golang.org/x/crypto/ssh"
)

func newKey() (ssh.PublicKey, ed25519.PrivateKey, ssh.Signer) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		panic(err)
	}
	return s.PublicKey(), priv, s
}

func writeFile(path, body string) error { return os.WriteFile(path, []byte(body), 0o600) }
