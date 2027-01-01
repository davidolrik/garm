// Package keystore holds the private keys: plain files, mode 0600, in a
// directory only the daemon user can enter.
package keystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"
)

type Store struct {
	dir string
	mu  sync.Mutex
	c   map[string]ssh.Signer
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, c: map[string]ssh.Signer{}}, nil
}

func (s *Store) path(owner, name string) string { return filepath.Join(s.dir, owner, name) }

func (s *Store) write(owner, name string, pemBytes []byte) error {
	if err := os.MkdirAll(filepath.Join(s.dir, owner), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path(owner, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(pemBytes); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	return f.Close()
}

// Generate makes a new ed25519 key and returns its public half.
func (s *Store) Generate(owner, name, comment string) (ssh.PublicKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	if err := s.write(owner, name, pem.EncodeToMemory(block)); err != nil {
		return nil, err
	}
	return signer.PublicKey(), nil
}

// Import stores an existing private key. Passphrase-protected keys are
// refused: the daemon has nobody to ask for the passphrase.
func (s *Store) Import(owner, name string, pemBytes []byte) (ssh.PublicKey, error) {
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		var pp *ssh.PassphraseMissingError
		if errors.As(err, &pp) {
			return nil, errors.New("key has a passphrase; remove it first (ssh-keygen -p -N '' -f <copy>)")
		}
		return nil, fmt.Errorf("not a usable private key: %w", err)
	}
	if err := s.write(owner, name, pemBytes); err != nil {
		return nil, err
	}
	return signer.PublicKey(), nil
}

func (s *Store) Signer(owner, name string) (ssh.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := owner + "/" + name
	if sg, ok := s.c[id]; ok {
		return sg, nil
	}
	b, err := os.ReadFile(s.path(owner, name))
	if err != nil {
		return nil, err
	}
	sg, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, err
	}
	s.c[id] = sg
	return sg, nil
}

func (s *Store) Remove(owner, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.c, owner+"/"+name)
	err := os.Remove(s.path(owner, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) RemoveOwner(owner string) error {
	s.mu.Lock()
	s.c = map[string]ssh.Signer{}
	s.mu.Unlock()
	return os.RemoveAll(filepath.Join(s.dir, owner))
}
