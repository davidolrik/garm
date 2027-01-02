// Command garm is an approval-gated SSH agent proxy: agents get a socket,
// and every use of a key passes a policy or a tap on a phone.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"go.olrik.dev/garm/internal/audit"
	"go.olrik.dev/garm/internal/config"
	"go.olrik.dev/garm/internal/control"
	"go.olrik.dev/garm/internal/daemon"
	"go.olrik.dev/garm/internal/store"
	"go.olrik.dev/garm/internal/web"
)

var version = "dev"

const usage = `garm — approval-gated SSH agent proxy

  garm serve [--config FILE]                      run the daemon
  garm session new --name N [--ttl 4h] [--keys a,b] [--replace]
  garm session list [--all]
  garm session revoke NAME | --all
  garm login --agent NAME [--client-key FILE] [--host HOST[:PORT]] [--accept-new-host-key] [--ttl 4h] [--keys a,b]   SSH forced command
  garm run [--client-key FILE] [--name N] [--ttl 4h] [--keys a,b] -- CMD…   session for one command
  garm connect HOST [--port 2222] [--accept-new-host-key] --name N [--client-key FILE] [--ttl 4h] [-- CMD…]       use a remote garm over SSH
  garm clients list | add NAME FILE.pub | remove NAME [--user USER]
  garm hosts list | add HOST [-p PORT] | remove HOST
  garm keys list | new NAME | import NAME FILE | remove NAME
  garm log [-f] [-n 50] [--session N] [--json]
  garm test [--client NAME] --session N --kind ssh-auth [--host H] [--remote-user U] [--key K] [--namespace NS]
  garm reload
  garm user add NAME [--admin] [--uid N] | list | remove NAME
  garm web enroll | passkeys list | passkeys remove ID
  garm version

Most commands take --user NAME to act for another user (root and admins).
The control socket is $GARM_CONTROL, else <runtime_dir>/control.sock.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "garm:", err)
		os.Exit(1)
	}
}

func socket() string {
	if s := os.Getenv("GARM_CONTROL"); s != "" {
		return s
	}
	if cfg, err := config.Load(""); err == nil {
		return cfg.ControlSocket()
	}
	return "/run/garm/control.sock"
}

func call(req control.Request) (*control.Response, error) {
	return control.Call(socket(), req, nil)
}

// sub pops a subcommand word.
func sub(args []string) (string, []string) {
	if len(args) == 0 {
		return "", nil
	}
	return args[0], args[1:]
}

// parse lets flags come before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(os.Stderr)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func splitKeys(s string) []string {
	var out []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	return out
}

func run(cmd string, args []string) error {
	switch cmd {
	case "serve":
		return serve(args)
	case "session":
		return sessionCmd(args)
	case "login":
		return loginCmd(args)
	case "run":
		return runCmd(args)
	case "connect":
		return connectCmd(args)
	case "clients":
		return clientsCmd(args)
	case "hosts":
		return hostsCmd(args, os.Stdin)
	case "keys":
		return keysCmd(args)
	case "log":
		return logCmd(args)
	case "test":
		return testCmd(args)
	case "reload":
		r, err := call(control.Request{Cmd: "reload"})
		if err != nil {
			return err
		}
		fmt.Println(r.Message)
		return nil
	case "user":
		return userCmd(args)
	case "web":
		return webCmd(args)
	case "version", "--version", "-v":
		fmt.Println("garm", version)
		return nil
	case "help", "--help", "-h":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q (try `garm help`)", cmd)
}

// ---- serve

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "config file (default /etc/garm/garm.toml)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	// Nothing the daemon creates should be readable by other accounts unless
	// it says so explicitly.
	syscall.Umask(0o077)
	// The agent library reports every refused request through the standard
	// logger. Refusals are already in the audit log, with context.
	stdlog.SetOutput(io.Discard)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	d, err := daemon.New(cfg, log)
	if err != nil {
		return err
	}
	var ws *web.Server
	if cfg.Web.Origin != "" {
		if ws, err = web.New(cfg, d.Store, d.Broker, d.Audit, d, log); err != nil {
			return err
		}
		d.Broker.SetNotifier(ws)
	} else {
		log.Warn("web app is off (no web.origin): rules with action \"ask\" will time out and deny")
	}
	if err := d.Start(); err != nil {
		return err
	}
	if ws != nil {
		if err := ws.Start(); err != nil {
			d.Shutdown()
			return err
		}
	}
	link, err := d.Bootstrap()
	switch {
	case err != nil:
		log.Error("bootstrap", "err", err)
	case link != "":
		fmt.Fprintf(os.Stderr, "\nFirst start: created admin %q.\nOpen this link on your phone within 10 minutes to register a passkey:\n\n  %s\n\n", cfg.Bootstrap.User, link)
		printQR(link)
	}
	log.Info("garm is running", "version", version, "control", cfg.ControlSocket(), "state", cfg.StateDir)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for s := range sig {
		if s != syscall.SIGHUP {
			break
		}
		if err := d.Reload(); err != nil {
			log.Error("reload failed, keeping the old policy", "err", err)
			continue
		}
		if ws != nil {
			if err := ws.ReloadCert(); err != nil {
				log.Error("certificate reload failed", "err", err)
			}
		}
		log.Info("policy reloaded")
	}
	log.Info("shutting down")
	if ws != nil {
		ws.Shutdown()
	}
	d.Shutdown()
	return nil
}

func printQR(link string) {
	if q, err := qrcode.New(link, qrcode.Medium); err == nil {
		fmt.Fprintln(os.Stderr, q.ToSmallString(false))
	}
}

// ---- sessions

func sessionCmd(args []string) error {
	what, args := sub(args)
	fs := flag.NewFlagSet("session "+what, flag.ContinueOnError)
	user := fs.String("user", "", "act for this user")
	switch what {
	case "new":
		name := fs.String("name", "", "session name")
		ttl := fs.String("ttl", "", "lifetime, e.g. 4h")
		keys := fs.String("keys", "", "comma-separated key names (default: all your keys)")
		replace := fs.Bool("replace", false, "replace a live session of the same name")
		fp := fs.String("client-fingerprint", "", "require client proof and print session JSON")
		quiet := fs.Bool("socket-only", false, "print only the socket path")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("--name is required")
		}
		r, err := call(control.Request{Cmd: "session.new", User: *user, Name: *name, TTL: *ttl, Keys: splitKeys(*keys), Replace: *replace, ClientFP: *fp})
		if err != nil {
			return err
		}
		if *fp != "" {
			if len(r.Sessions) != 1 {
				return errors.New("daemon does not support registered clients")
			}
			return json.NewEncoder(os.Stdout).Encode(r.Sessions[0])
		}
		if *quiet {
			fmt.Println(r.Socket)
		} else {
			fmt.Printf("export SSH_AUTH_SOCK=%s\n", shellQuote(r.Socket))
		}
		return nil
	case "list", "ls":
		all := fs.Bool("all", false, "every user's sessions (admins)")
		asJSON := fs.Bool("json", false, "JSON output")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		r, err := call(control.Request{Cmd: "session.list", User: *user, All: *all})
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(r.Sessions)
		}
		if len(r.Sessions) == 0 {
			fmt.Println("no live sessions")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tOWNER\tCLIENT\tAGE\tEXPIRES IN\tKEYS\tGRANTS")
		for _, s := range r.Sessions {
			keys := "all"
			if !s.AllKeys {
				keys = strings.Join(s.Keys, ",")
			}
			var grants []string
			for _, g := range s.Grants {
				t := g.Scope
				if g.Host != "" {
					t += " " + g.Host
				}
				grants = append(grants, fmt.Sprintf("%s (%s, %s left)", g.Rule, t, short(time.Until(g.Expires))))
			}
			gs := "-"
			if len(grants) > 0 {
				gs = strings.Join(grants, "; ")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.Name, s.Owner, s.Client, short(time.Since(s.Created)), short(time.Until(s.Expires)), keys, gs)
		}
		return w.Flush()
	case "revoke":
		all := fs.Bool("all", false, "revoke all your sessions")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		req := control.Request{Cmd: "session.revoke", User: *user, All: *all}
		if !*all {
			if len(pos) != 1 {
				return errors.New("name a session, or use --all")
			}
			req.Name = pos[0]
		}
		r, err := call(req)
		if err != nil {
			return err
		}
		fmt.Println(r.Message)
		return nil
	}
	return errors.New("usage: garm session new|list|revoke")
}

func short(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
}

func shellQuote(s string) string {
	if !strings.ContainsAny(s, " \t'\"$`\\!*?&;|<>(){}[]~#") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runCmd creates a session, runs a command with it, and revokes it when the
// command exits, however it exits.
func runCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	client := fs.String("client-key", "", "registered SSH private key")
	user := fs.String("user", "", "act for this user")
	name := fs.String("name", "", "session name (default: command name and PID)")
	ttl := fs.String("ttl", "", "lifetime, e.g. 4h")
	keys := fs.String("keys", "", "comma-separated key names")
	before, cmdline := splitDash(args)
	pos, err := parse(fs, before)
	if err != nil {
		return err
	}
	cmdline = append(pos, cmdline...)
	if len(cmdline) == 0 {
		return errors.New("usage: garm run [--client-key FILE] [--name N] [--ttl 4h] -- CMD…")
	}
	if *name == "" {
		*name = fmt.Sprintf("%s-%d", sanitize(filepath.Base(cmdline[0])), os.Getpid())
	}
	signer, fp, err := clientKey(*client)
	if err != nil {
		return err
	}
	r, err := call(control.Request{Cmd: "session.new", User: *user, Name: *name, TTL: *ttl, Keys: splitKeys(*keys), ClientFP: fp})
	if err != nil {
		return err
	}
	revoke := func() { call(control.Request{Cmd: "session.revoke", User: *user, Name: *name}) }
	defer revoke()
	return runClient(cmdline, r, signer, revoke)
}

func sanitize(s string) string {
	b := []byte(s)
	for i, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			b[i] = '-'
		}
	}
	if len(b) == 0 || b[0] == '-' {
		return "run"
	}
	if len(b) > 40 {
		b = b[:40]
	}
	return string(b)
}

// runWith runs cmdline with SSH_AUTH_SOCK set, passing signals through.
// cleanup runs even when we are killed by a signal ourselves.
func runWith(cmdline []string, sock string, cleanup func()) error {
	c := exec.Command(cmdline[0], cmdline[1:]...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if err := c.Start(); err != nil {
		return err
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	for {
		select {
		case s := <-sig:
			c.Process.Signal(s)
		case err := <-done:
			signal.Stop(sig)
			return err
		}
	}
}

// connectCmd exposes a remote Garm session through a local agent socket.
func connectCmd(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	name := fs.String("name", "", "session name")
	ttl := fs.String("ttl", "", "lifetime, e.g. 4h")
	keys := fs.String("keys", "", "comma-separated key names")
	client := fs.String("client-key", "", "registered SSH private key")
	existing := fs.Bool("existing", false, "attach to a session that already exists on the server")
	local := fs.String("socket", "", "local socket path (default: private temporary directory)")
	port := fs.Int("port", 0, "Garm SSH port (default 2222)")
	fs.IntVar(port, "p", 0, "Garm SSH port")
	known := fs.String("known-hosts", "", "SSH known_hosts file")
	acceptNew := fs.Bool("accept-new-host-key", false, "trust SSH host keys seen for the first time without asking")
	before, cmdline := splitDash(args)
	pos, err := parse(fs, before)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *name == "" {
		return errors.New("usage: garm connect HOST [--port 2222] [--accept-new-host-key] --name N [--client-key FILE] [--ttl 4h] [-- CMD…]")
	}
	host := pos[0]
	if strings.HasPrefix(host, "-") {
		return errors.New("invalid host")
	}
	if err := store.ValidName("session", *name); err != nil {
		return err
	}
	return connectSSH(remoteOptions{host: host, identity: *client, port: *port, knownHosts: *known, acceptNew: *acceptNew}, *local, control.SSHSession{Name: *name, TTL: *ttl, Keys: splitKeys(*keys), Existing: *existing}, cmdline)
}

// splitDash separates garm's own arguments from the command after "--".
func splitDash(args []string) (before, after []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

// ---- keys

func keysCmd(args []string) error {
	what, args := sub(args)
	fs := flag.NewFlagSet("keys "+what, flag.ContinueOnError)
	user := fs.String("user", "", "act for this user")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch what {
	case "list", "ls":
		r, err := call(control.Request{Cmd: "keys.list", User: *user})
		if err != nil {
			return err
		}
		if len(r.Keys) == 0 {
			fmt.Println("no keys; create one with `garm keys new NAME`")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tFINGERPRINT\tPUBLIC KEY")
		for _, k := range r.Keys {
			fmt.Fprintf(w, "%s\t%s\t%s\n", k.Name, k.Fingerprint, k.PublicKey)
		}
		return w.Flush()
	case "new":
		if len(pos) != 1 {
			return errors.New("usage: garm keys new NAME")
		}
		r, err := call(control.Request{Cmd: "keys.new", User: *user, Name: pos[0]})
		if err != nil {
			return err
		}
		fmt.Println(r.Keys[0].PublicKey)
		return nil
	case "import":
		if len(pos) != 2 {
			return errors.New("usage: garm keys import NAME PRIVATE_KEY_FILE")
		}
		b, err := os.ReadFile(pos[1])
		if err != nil {
			return err
		}
		r, err := call(control.Request{Cmd: "keys.import", User: *user, Name: pos[0], Data: b})
		if err != nil {
			return err
		}
		fmt.Println(r.Keys[0].PublicKey)
		fmt.Fprintf(os.Stderr, "garm: imported; %s still holds its own copy of the key\n", pos[1])
		return nil
	case "remove", "rm":
		if len(pos) != 1 {
			return errors.New("usage: garm keys remove NAME")
		}
		r, err := call(control.Request{Cmd: "keys.remove", User: *user, Name: pos[0]})
		if err != nil {
			return err
		}
		fmt.Println(r.Message)
		return nil
	}
	return errors.New("usage: garm keys list|new|import|remove")
}

// ---- log

func formatEntry(e audit.Entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %-5s", e.Time.Local().Format("2006-01-02 15:04:05"), e.Decision)
	if e.DecidedBy != "" {
		fmt.Fprintf(&b, " by %-7s", e.DecidedBy)
	}
	add := func(label, v string) {
		if v != "" {
			fmt.Fprintf(&b, "  %s=%s", label, v)
		}
	}
	add("user", e.User)
	add("session", e.Session)
	add("client", e.Client)
	if e.Kind != "" {
		add("kind", e.Kind)
	} else {
		add("event", e.Event)
	}
	add("ns", e.Namespace)
	add("to", strings.TrimPrefix(e.RemoteUser+"@"+e.Host, "@"))
	add("key", e.Key)
	add("rule", e.Rule)
	add("approver", e.Approver)
	add("passkey", e.Passkey)
	if e.PhoneMS > 0 {
		add("answered", fmt.Sprintf("%.1fs", float64(e.PhoneMS)/1000))
	}
	if len(e.Process) > 0 {
		add("proc", strings.Join(e.Process, "<"))
	}
	if e.Detail != "" {
		fmt.Fprintf(&b, "  (%s)", e.Detail)
	}
	return strings.TrimSuffix(b.String(), "  to=")
}

func logCmd(args []string) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	user := fs.String("user", "", "only this user's entries (admins)")
	follow := fs.Bool("f", false, "follow")
	n := fs.Int("n", 50, "how many recent entries")
	session := fs.String("session", "", "only this session")
	asJSON := fs.Bool("json", false, "raw JSON lines")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	_, err := control.Call(socket(), control.Request{Cmd: "log", User: *user, Follow: *follow, N: *n, Session: *session},
		func(e audit.Entry) {
			if *asJSON {
				enc.Encode(e)
			} else {
				fmt.Println(formatEntry(e))
			}
		})
	return err
}

func testCmd(args []string) error {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	req := control.Request{Cmd: "test"}
	fs.StringVar(&req.User, "user", "", "act for this user")
	fs.StringVar(&req.Client, "client", "", "simulate a verified client")
	fs.StringVar(&req.Session, "session", "", "session name")
	fs.StringVar(&req.Host, "host", "", "destination host name")
	fs.StringVar(&req.Kind, "kind", "ssh-auth", "ssh-auth, sshsig or unknown")
	fs.StringVar(&req.RemoteUser, "remote-user", "", "remote user")
	fs.StringVar(&req.Key, "key", "", "key name")
	fs.StringVar(&req.Namespace, "namespace", "", "sshsig namespace")
	fs.StringVar(&req.Process, "process", "", "client process name")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	r, err := call(req)
	if err != nil {
		return err
	}
	t := r.Test
	fmt.Printf("%s  (%s)\n", strings.ToUpper(t.Action), t.Reason)
	if t.Action == "ask" {
		fmt.Printf("  timeout %s, grant scope %s", t.AskTimeout, t.GrantScope)
		if t.GrantTTL != "" {
			fmt.Printf(" for %s", t.GrantTTL)
		}
		fmt.Println()
		if len(t.Approvers) > 0 {
			fmt.Printf("  approvers: %s\n", strings.Join(t.Approvers, ", "))
		}
		if t.Grant != "" {
			fmt.Printf("  a live grant would answer it now: %s\n", t.Grant)
		}
	}
	return nil
}

// ---- users and web

func userCmd(args []string) error {
	what, args := sub(args)
	fs := flag.NewFlagSet("user "+what, flag.ContinueOnError)
	admin := fs.Bool("admin", false, "make the user an admin")
	uid := fs.Int("uid", -1, "Unix uid the user's agents run as")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch what {
	case "add":
		if len(pos) != 1 {
			return errors.New("usage: garm user add NAME [--admin] [--uid N]")
		}
		req := control.Request{Cmd: "user.add", Name: pos[0], Admin: *admin}
		if *uid >= 0 {
			req.UID = uid
		}
		r, err := call(req)
		if err != nil {
			return err
		}
		fmt.Println(r.Message)
		if r.URL != "" {
			showLink(r.URL)
		}
		return nil
	case "list", "ls":
		r, err := call(control.Request{Cmd: "user.list"})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tROLE\tUID\tPASSKEYS\tSESSIONS")
		for _, u := range r.Users {
			id := "-"
			if u.UID >= 0 {
				id = strconv.Itoa(u.UID)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\n", u.Name, u.Role, id, u.Passkeys, u.Sessions)
		}
		return w.Flush()
	case "remove", "rm":
		if len(pos) != 1 {
			return errors.New("usage: garm user remove NAME")
		}
		r, err := call(control.Request{Cmd: "user.remove", Name: pos[0]})
		if err != nil {
			return err
		}
		fmt.Println(r.Message)
		return nil
	}
	return errors.New("usage: garm user add|list|remove")
}

func showLink(link string) {
	fmt.Printf("\nOpen this on the phone within 10 minutes (it works once):\n\n  %s\n\n", link)
	if q, err := qrcode.New(link, qrcode.Medium); err == nil {
		fmt.Println(q.ToSmallString(false))
	}
}

func webCmd(args []string) error {
	what, args := sub(args)
	if what == "passkeys" {
		var w2 string
		w2, args = sub(args)
		what = "passkeys " + w2
	}
	fs := flag.NewFlagSet("web "+what, flag.ContinueOnError)
	user := fs.String("user", "", "act for this user")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch what {
	case "enroll":
		r, err := call(control.Request{Cmd: "web.enroll", User: *user})
		if err != nil {
			return err
		}
		fmt.Printf("Passkey enrolment for %s", r.Message)
		showLink(r.URL)
		return nil
	case "passkeys list", "passkeys ls":
		r, err := call(control.Request{Cmd: "passkeys.list", User: *user})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tADDED")
		for _, p := range r.Passkeys {
			fmt.Fprintf(w, "%d\t%s\t%s\n", p.ID, p.Name, p.Created.Local().Format("2006-01-02"))
		}
		return w.Flush()
	case "passkeys remove", "passkeys rm":
		if len(pos) != 1 {
			return errors.New("usage: garm web passkeys remove ID")
		}
		id, err := strconv.ParseInt(pos[0], 10, 64)
		if err != nil {
			return errors.New("ID must be a number (see `garm web passkeys list`)")
		}
		r, err := call(control.Request{Cmd: "passkeys.remove", User: *user, ID: id})
		if err != nil {
			return err
		}
		fmt.Println(r.Message)
		return nil
	}
	return errors.New("usage: garm web enroll | passkeys list | passkeys remove ID")
}
