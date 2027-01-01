#!/bin/sh
# Install Garm as a systemd service under its own system user.
# Run as root from the repository root, after `go build -o garm ./cmd/garm`.
set -eu

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ -x ./garm ] || { echo "build first: CGO_ENABLED=0 go build -o garm ./cmd/garm" >&2; exit 1; }

id garm >/dev/null 2>&1 || useradd --system --home-dir /var/lib/garm --shell /usr/sbin/nologin garm
install -m 0755 ./garm /usr/local/bin/garm

# Policy is readable by the daemon and writable only by root: neither the
# daemon nor an agent can rewrite the rules.
install -d -m 0750 -o root -g garm /etc/garm /etc/garm/users
[ -e /etc/garm/garm.toml ]   || install -m 0640 -o root -g garm examples/garm.toml /etc/garm/garm.toml
[ -e /etc/garm/policy.toml ] || install -m 0640 -o root -g garm examples/policy.toml /etc/garm/policy.toml
[ -e /etc/garm/known_hosts ] || install -m 0640 -o root -g garm /dev/null /etc/garm/known_hosts

install -m 0644 deploy/garm.service /etc/systemd/system/garm.service
systemctl daemon-reload

cat <<'MSG'
Installed. Next:
  1. Edit /etc/garm/garm.toml: web.origin, web.listen, the TLS certificate,
     and [bootstrap] (your name and Unix uid).
  2. systemctl enable --now garm
  3. journalctl -u garm   # shows the one-time passkey enrolment link
  4. Write your rules in /etc/garm/users/<name>.toml, then: garm reload
MSG
