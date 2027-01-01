# Garm

An approval-gated SSH agent proxy. AI coding agents get an `SSH_AUTH_SOCK`;
every use of a key then passes a policy (allow, deny, or ask) and, for "ask",
a tap on your phone confirmed with a passkey. Named after the hound that
guards the gate of Hel.

Garm holds its own keys, as plain files owned by a dedicated system user.
Agents never see a private key and never reach an ungated agent.

```
agent ──SSH_AUTH_SOCK──▶ session socket ──▶ policy ──allow──▶ sign
                         (one per agent,      │ ask ──▶ phone (passkey) ──▶ sign or refuse
                          TTL, kill switch)   └ deny ─▶ refuse
```

## Build and test

With mise, install the project's Go version and run the development tasks.

```sh
mise trust          # once, after reviewing mise.toml
mise install
mise run build      # writes ./garm
mise run test       # runs all tests
mise run check      # checks formatting and runs go vet and all tests
```

Use `mise run fmt` to format Go files, `mise run tidy` to update module
dependencies, and `mise run clean` to remove the binary.

If you already have Go installed, you can build and test directly.

```sh
CGO_ENABLED=0 go build -o garm ./cmd/garm
go test ./...
```

The tests drive the real `ssh`, `ssh-keygen` and `git` through a session
socket against an in-process SSH server, and the approval flow with a virtual
passkey authenticator.

## Run locally

Run `mise run dev` to build and start Garm at http://localhost:8080
without sudo. On first start, open the printed enrolment link within
10 minutes in a browser on the same machine. The listener is loopback-only,
so the QR code won't work from another device.

In another terminal at the repository root, point the CLI at the test daemon.

```sh
export GARM_CONTROL="$PWD/.garm-dev/run/control.sock"
./garm session list
./garm run -- sh -c 'echo "$SSH_AUTH_SOCK"'
./garm web enroll   # get a fresh link if needed
```

Press Ctrl-C to stop. The database, keys and policy persist in
`.garm-dev/`, excluded from Git and Docker builds. Edit
`.garm-dev/etc/policy.toml` and run `./garm reload` in the CLI terminal
to try policy changes. Use test keys only. Your Unix account runs both
the daemon and the client, so it has operator privileges.

## Install for your account

On each agent runner, install the CLI with
`mise run install-user`. To install a prebuilt binary instead, run:

```sh
mkdir -p ~/.local/bin
install -m 0755 ./garm ~/.local/bin/garm
```

Include `~/.local/bin` in your shell's `PATH`. The SSH forced commands use
the full home-relative path directly. Ordinary SSH destinations only need
the destination public key in the target account's `~/.ssh/authorized_keys`.
They require no Garm installation or system configuration changes.

## Optional system-wide daemon (Linux, systemd)

```sh
CGO_ENABLED=0 go build -o garm ./cmd/garm
sudo deploy/install.sh
sudoedit /etc/garm/garm.toml        # web.origin, listen address, TLS, [bootstrap]
sudo systemctl enable --now garm
journalctl -u garm                  # one-time passkey enrolment link + QR code
```

Open the link on your phone, create the passkey, add the site to the Home
Screen, and enable notifications under Settings.

Then create keys and rules:

```sh
garm keys new agent-forgejo         # prints the public key; register it as a deploy key
sudoedit /etc/garm/users/david.toml # see examples/users-david.toml
garm reload
garm test --session x --host git.olrik.dk --remote-user git --key agent-forgejo
```

Docker: see `Dockerfile` and `compose.yaml`. macOS: `deploy/dev.olrik.garm.plist`.

Releases: pushing a `vX.Y.Z` tag runs GoReleaser in GitHub Actions. It publishes Linux and
macOS binaries (amd64 and arm64) on the GitHub release and a multi-arch image at
`ghcr.io/davidolrik/garm`. `mise run snapshot` builds the same binaries locally.

## Daily use

```sh
eval "$(garm session new --name claude --ttl 4h)"     # sets SSH_AUTH_SOCK
garm run --ttl 4h -- claude                           # session for one command, revoked on exit
garm session list
garm session revoke claude                            # kill switch (also on the phone)
garm log -f
```

## Registered clients over SSH

Garm can accept SSH connections directly. The registered public key
identifies the client and the Garm user who owns it. A remote user can
leave **Local UID on Garm server** blank. This works independently of the
SSH login name used on each destination.

### Server setup

The listener is off by default. In `garm.toml`, bind it to a LAN or VPN
address reachable by your runners, then restart Garm. For local testing,
`mise run dev` enables the listener on `127.0.0.1:2222`.

```toml
[ssh]
listen = "192.168.1.20:2222"
# host_key = "/var/lib/garm/ssh_host_ed25519_key"
```

The environment overrides are `GARM_SSH_LISTEN` and `GARM_SSH_HOST_KEY`.
On first start Garm generates an Ed25519 host key under `state_dir` unless
the configured file already exists. Keep this file across deployments.
The daemon logs its fingerprint and shows it in **Settings → Registered
clients**. The listener supports only Garm sessions and agent channels.
It provides no shell, file transfer, command execution or port forwarding.

**Migrating from the old transport:** update the daemon and runners together.
Existing client registrations still work. Remove the old `garm tunnel`
forced-command lines from the Garm host's `authorized_keys` and drop
`--remote-garm` from invocations. The embedded server has its own host key
and port. No changes to the host's sshd are needed. Keep `garm login`
entries on agent runners if you use automatic sessions.

### Workstation setup

Use an existing dedicated key on each runner, or create one for unattended
use. Keep the private file on the runner, separate from Garm's signing keys.

```sh
ssh-keygen -t ed25519 -N '' -f ~/.ssh/garm-client
ssh-keygen -lf ~/.ssh/garm-client.pub
```

In **Settings → Registered clients**, select the owner, enter a name such
as `marklar`, paste the contents of `garm-client.pub`, verify the fingerprint
and confirm with a passkey. Alternatively run
`garm clients add marklar /path/to/marklar.pub --user david` on the server.
Names are unique per owner. Each public key belongs to one client.

### Daily use

```sh
garm connect garm.example.org --name claude --ttl 4h -- claude
```

On first use, compare the SSH host fingerprint with the one in Registered
clients before accepting it. Garm saves the key to `~/.ssh/known_hosts`
and rejects changes. Use `--known-hosts FILE` for another file. For an
unattended first connection, supply the verified `--host-key SHA256:…`
fingerprint as an explicit pin instead of looking up the key in that file.

The default port is 2222. Use `--port` or `HOST:PORT` to change it.
Garm reads an unencrypted private key directly, defaulting to
`~/.ssh/garm-client`, and never asks 1Password to authenticate the runner.
Use `--client-key FILE` to select a different file. For SSH aliases Garm
uses `ssh -G` to read HostName, nonstandard Port, IdentityFile and
UserKnownHostsFile. The connection is direct, without OpenSSH jumps or
forwarding.

Each connection carries concurrent agent requests. Session creation
and signing follow the same approval policy as local non-operator requests.
Use a unique session name or `--existing` for a live session bound to the
same key. Closing the creating connection revokes its session. Attaching
to an existing session leaves its lifetime unchanged. Reconnect after
a daemon restart. Local `garm run` still supports unregistered sessions
and the optional `--client-key` flag.

A client identifies whoever controls the key. Processes with access to
the local proxy socket can also use its session. Protect both files.
The destination login name is a separate rule field, `remote_user`.

For example, place these rules before broader SSH rules in the owner's
policy to ask for marklar and deny other clients for this destination.

```toml
[[rule]]
name = "marklar-shelly"
client = "marklar"
kind = "ssh-auth"
host = "shelly.home.olrik.cloud"
action = "ask"

[[rule]]
name = "deny-other-clients-shelly"
kind = "ssh-auth"
host = "shelly.home.olrik.cloud"
action = "deny"
```

In the web rule editor, set **Client** to the registered name or `*` for
any registered client. An empty field also matches unregistered sessions.
A session name alone never satisfies a client condition. Removing a client
in Settings or with `garm clients remove marklar --user david` revokes its
sessions. Rules remain in place and apply again if you reuse the name.

## Automatic sessions for SSH logins

On the development host, add a forced command only to the agent's public
key in `~/.ssh/authorized_keys`. Leave personal key entries unchanged.
Replace the placeholder with the agent's public key data.

```text
restrict,pty,command="~/.local/bin/garm login --host garm-host --agent claude --ttl 4h --keys agent-hosts,agent-forgejo" ssh-ed25519 AAAA... claude
```

OpenSSH selects the entry at authentication. Use a separate SSH connection
for each identity, since multiplexing reuses the already authenticated key.
Test with a fresh connection from the client.

```sh
ssh -S none -o IdentitiesOnly=yes -i ~/.ssh/id_claude david@dev01 'echo "$SSH_AUTH_SOCK"; ssh-add -l'
```

Each shell or command gets a unique session such as `claude-<random>`.
Replace `garm-host` with the daemon hostname. Verify its host key as the
runner account before automatic use, or add `--host-key SHA256:…`. Omit `--host garm-host` only if the
account uses a local daemon and has access to its control socket.
Keep the development host’s Garm login key separate
from the incoming agent key and avoid recursive forced commands.

Garm starts the account shell with `-l` or runs `SSH_ORIGINAL_COMMAND`
with `-c`. Shell startup files should preserve `SSH_AUTH_SOCK`. This is
intended for shell access, with no special handling for internal-sftp.
Session creation follows the daemon's policy, including `session_create = "ask"`.
On exit Garm attempts revocation. Expiration stops signing even if the
shell remains open.

Login requests go to local auth syslog when available. If sshd already
exposes login details, Garm includes the public key fingerprint alongside
the source IP. These diagnostics and the agent
label are informational. The forced command permits arbitrary shell
commands. Use separate Unix accounts to isolate credentials and protect
the authorized key configuration from edits by agents.

## Manage your passkeys

Open **Settings → Passkeys → Manage** to add, rename or remove your own
passkeys. Each change requires fresh verification with an existing passkey.
Choose **Add passkey**, then **Continue here** or copy the private link to
your other device. The link works once and expires in 10 minutes. Both
devices must be able to reach the configured web origin.

Renaming changes the label in Garm. To remove a passkey, confirm with a
different one that will remain on the account. Removal signs you out of
Garm on every device and cancels outstanding enrolment links. It leaves
the credential in your password manager and your SSH agent sessions intact.

## Manage users in the web app

Admins can open **Settings → Users** to create Garm accounts, change
roles and Unix UIDs, view active session and passkey counts, and manage
each user's SSH keys. Every account change requires a fresh passkey
confirmation. Usernames are fixed because rules refer to them by name.

After creating an account, copy its one-time enrolment link and share it
privately. It expires in 10 minutes. Until the first passkey is registered,
**New enrolment link** replaces outstanding links. The recipient needs to
be able to reach the configured web origin.

Enter the UID of an existing Unix account on the daemon host to enable
local sessions. Leave it blank for web and remote access only. Changing the UID
revokes active Garm agent sessions. Changing the role signs the user out
of the web app and invalidates outstanding enrolment links.

Removing a user revokes their Garm sessions and deletes their passkeys
and stored SSH keys. Existing SSH connections and public keys installed
on remote hosts remain. The web app prevents self-removal and changes
to your own role. Garm also protects the last administrator.

## Manage SSH keys in the web app

Open **Settings → SSH keys** to manage your signing keys. Admins can
select another owner. Each web change requires a fresh passkey confirmation.

- **Generate** creates an Ed25519 key on the daemon.
- **Import** accepts an unencrypted SSH private key file up to 64 KiB.
  The browser sends the file digest before the passkey prompt and uploads
  the file with the signed confirmation. Garm stores it in the same private
  directory as CLI imports.
- **Copy public key** or **Download .pub** gives you the public key for a
  destination's `authorized_keys` or a Git service. Private keys cannot be
  downloaded.
- **Remove** deletes Garm's copy of the private key. Existing connections
  stay open and you still need to remove the public key from destinations.

Sessions with access to all keys see new keys immediately. Named key
restrictions and signing rules still apply. Use **SSH host keys** to
manage the identity of destination servers.

## Trust a destination host

In the web app, admins can open **Settings → SSH host keys**, enter a
hostname and port, and choose **Fetch host key**. The daemon must be able
to reach that address directly. Verify the fingerprint independently and
choose **Trust key**. Adding or removing a key requires a fresh passkey
confirmation. Entries from the configured `known_hosts` file are read-only.

If the audit log shows `unknown host SHA256:…`, Garm received a verified
host key but has no name for it. Use the exact hostname from your rule.

```sh
garm hosts add nas.example.org -p 2222
garm hosts list
```

The CLI connects directly to the host (default port 22) and fetches one
SSH host key, preferring Ed25519. It stops before login and ignores SSH
client configuration. Compare the fingerprint with a trusted source, such
as `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server console.
Type `yes` to save it. Retry SSH using the same host key algorithm.
The port selects the discovery endpoint. Policy maps keys to names across
ports, so use distinct host keys for distinct trust boundaries.

If the key changes, `add` refuses to overwrite it. Verify the rotation
independently, then remove the old mapping and fetch the new key.

```sh
garm hosts remove nas.example.org
garm hosts add nas.example.org -p 2222
```

These daemon-wide mappings take effect immediately and persist in Garm's
database. Changes require admin access and passkey approval unless you
run as root or the daemon account. The configured unhashed `known_hosts`
file takes precedence for names it defines. Edit file entries there and
run `garm reload`. OpenSSH maintains its own trust records separately.

## Policy

Admins can open **Settings → Rules** to add, edit, reorder and remove web
rules. Each change requires a fresh passkey confirmation. Garm saves the
rules in SQLite and applies changes immediately to new signing requests.
File rules are visible in the editor and remain read-only.

The first matching rule wins. Garm checks these in order.

1. Global file rules marked `final`
2. The session owner's file rules
3. Web rules, in the order shown
4. Remaining global file rules

If nothing matches, Garm uses the configured default (normally deny).
Use `final` for global restrictions that must always take precedence.
The web editor defaults the owner to your username. Use `*` for all owners.
A blank host field also matches unverified destinations. To require a
verified host, select a trusted name or enter a host pattern.

A rule matches on `client`, `session`, `key`, `kind` (`ssh-auth`, `sshsig`, `unknown`),
`host`, `remote_user`, `namespace` and `process`; the action is `allow`,
`deny` or `ask`. `ask` may carry a grant: `once`, `session+host` or `session`,
with a TTL. Grants never outlive their session, and editing a rule drops the
grants given under its old wording.

Things worth knowing:

- **`host` is proven, not claimed.** It comes from OpenSSH's
  `session-bind@openssh.com` (8.9+): Garm verifies the host key's signature
  over the SSH session ID and checks the sign request is for that session.
  A request without a valid binding has no host and matches no `host` rule.
  Garm maps verified keys to names using `garm hosts` and its own unhashed
  `known_hosts` file.
- **Forwarded agent use is refused** unless a rule sets `forwarded = true`.
- **Unknown sign data** only matches a rule that says `kind = "unknown"`.
- **`process` and session names are the client's own claims.** An agent can
  name its process, and create a session, as it likes. Use them for
  convenience; build security on `key`, `kind`, `host` and `remote_user`.
- **Policy files are root-owned.** The daemon can read but not write them,
  and agents can do neither. Misspelled settings are an error, not ignored.

## The control socket and what agents can do with it

Agents run as your Unix account, so on the control socket an agent looks
exactly like you. Commands that could widen an agent's own access therefore
need a tap on the phone, just like a sign request: enrolling or removing a
passkey, removing a key, adding or removing users. Root (and the daemon's own
account) are exempt. Creating sessions is allowed by default; set
`session_create = "ask"` in the global policy to gate that too.

## Approval integrity

Every pending request has a random 128-bit nonce that never leaves the
daemon. An Allow needs a fresh passkey assertion with user verification
whose challenge is `SHA-256(nonce ‖ decision ‖ grant scope)`. An assertion
made for another request, for another decision, or replayed after the request
was resolved does not verify. Deny needs only the sign-in cookie.

## Not built yet

- Built-in ACME (DNS-01). Point `tls_cert`/`tls_key` at files kept fresh by
  lego or certbot, or put a reverse proxy in front.
- The mTLS TCP listener for remote agents; `garm connect` (embedded SSH) is the supported way.
- A second notifier (ntfy), OIDC sign-in.
