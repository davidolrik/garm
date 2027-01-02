package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/store"
)

// loginCmd is selected by sshd's per-key forced command. The label and
// environment are informational, never evidence of identity for policy.
func loginCmd(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	client := fs.String("client-key", "", "registered SSH private key")
	agent := fs.String("agent", "", "agent label")
	host := fs.String("host", "", "remote Garm SSH host")
	acceptNew := fs.Bool("accept-new-host-key", false, "trust SSH host keys seen for the first time without asking")
	ttl := fs.String("ttl", "", "session lifetime")
	keys := fs.String("keys", "", "comma-separated key names")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *agent == "" {
		return errors.New("usage: garm login --agent NAME [--client-key FILE] [--host HOST[:PORT]] [--accept-new-host-key] [--ttl 4h] [--keys a,b]")
	}
	if strings.HasPrefix(*host, "-") {
		return errors.New("invalid Garm host")
	}
	if *keys != "" && len(splitKeys(*keys)) == 0 {
		return errors.New("empty key list")
	}
	var id [8]byte
	rand.Read(id[:])
	name := fmt.Sprintf("%s-%x", *agent, id)
	if err := store.ValidName("session", name); err != nil {
		return err
	}
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	if !filepath.IsAbs(shell) {
		return errors.New("SHELL must be an absolute path")
	}
	cmd := []string{shell, "-l"}
	if original, ok := os.LookupEnv("SSH_ORIGINAL_COMMAND"); ok {
		cmd = []string{shell, "-c", original}
	}
	logLogin(name)
	opts := []string{"--client-key=" + *client, "--name", name, "--ttl=" + *ttl, "--keys=" + *keys, "--"}
	opts = append(opts, cmd...)
	if *host != "" {
		return connectCmd(append([]string{*host, fmt.Sprintf("--accept-new-host-key=%t", *acceptNew)}, opts...))
	}
	return runCmd(opts)
}

// Keep login diagnostics off the SSH data streams, including for Git.
func logLogin(name string) {
	fields := strings.Fields(os.Getenv("SSH_CONNECTION"))
	if len(fields) != 4 || net.ParseIP(fields[0]) == nil {
		return
	}
	w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, "garm-login")
	if err != nil {
		return
	}
	defer w.Close()
	fingerprint, err := loginFingerprint()
	if err != nil {
		fingerprint = "unavailable"
	}
	w.Info(fmt.Sprintf("session request %s source=%s key=%s", name, fields[0], fingerprint))
}

func loginFingerprint() (string, error) {
	path := os.Getenv("SSH_USER_AUTH")
	if path == "" {
		return "", errors.New("SSH login information unavailable")
	}
	info, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var fp string
	for line := range strings.SplitSeq(string(info), "\n") {
		if pub, ok := strings.CutPrefix(line, "publickey "); ok {
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
			if err != nil || fp != "" {
				return "", errors.New("expected a single SSH login key")
			}
			fp = ssh.FingerprintSHA256(key)
		}
	}
	if fp == "" {
		return "", errors.New("Garm requires SSH public key authentication")
	}
	return fp, nil
}
