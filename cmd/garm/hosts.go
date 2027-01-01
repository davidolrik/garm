package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/hostkey"
)

func hostsCmd(args []string, input io.Reader) error {
	action, args := sub(args)
	fs := flag.NewFlagSet("hosts", flag.ContinueOnError)
	port := 22
	if action == "add" {
		fs.IntVar(&port, "p", 22, "SSH port")
		fs.IntVar(&port, "port", 22, "SSH port")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if !(action == "list" && len(pos) == 0 || (action == "add" || action == "remove") && len(pos) == 1) || port < 1 || port > 65535 {
		return errors.New("usage: garm hosts list | add HOST [-p PORT] | remove HOST")
	}
	r, err := call(control.Request{Cmd: "hosts.list"})
	if err != nil {
		return err
	}
	if action == "list" {
		for _, h := range r.Hosts {
			source := "known_hosts"
			if h.Managed {
				source = "garm"
			}
			fmt.Printf("%s\t%s\t%s\t%s\n", h.Host, h.Type, h.Fingerprint, source)
		}
		return nil
	}
	host := pos[0]
	var pin string
	var fixed bool
	for _, h := range r.Hosts {
		if h.Host != host {
			continue
		}
		if h.Managed {
			pin = h.Fingerprint
		} else {
			fixed = true
		}
	}
	req := control.Request{Cmd: "hosts." + action, Host: host}
	if action == "remove" && pin != "" {
		fmt.Fprintf(os.Stderr, "Remove %s for %s?", pin, host)
		req.Data = []byte(pin)
	} else if fixed {
		return fmt.Errorf("%q is configured in known_hosts; edit that file and run garm reload", host)
	} else if action == "remove" {
		return fmt.Errorf("no stored key for %q", host)
	} else {
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		key, err := hostkey.Fetch(addr)
		if err != nil {
			return err
		}
		fp := ssh.FingerprintSHA256(key)
		if pin == fp {
			fmt.Printf("%s already trusted (%s)\n", host, fp)
			return nil
		}
		if pin != "" {
			return fmt.Errorf("HOST KEY CHANGED for %q: stored %s, received %s. Verify independently before removing the old key", host, pin, fp)
		}
		fmt.Fprintf(os.Stderr, "%s presents %s\n%s\nVerify this fingerprint independently. Trust this key for %s?", addr, key.Type(), fp, host)
		req.Data = key.Marshal()
	}
	fmt.Fprint(os.Stderr, " (yes/no) ")
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil || strings.TrimSpace(answer) != "yes" {
		return errors.New("cancelled; no changes made")
	}
	if _, err = call(req); err != nil {
		return err
	}
	fmt.Printf("Updated host keys for %s.\n", host)
	return nil
}
