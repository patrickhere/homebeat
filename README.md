# homebeat

a small self-hosted agent that looks after a family's computers. the machines
run the agent, you run the server, and you hear about a full disk or a dead
backup before anyone calls you.

very early days. what exists today:

- one cargo workspace: the `homebeat` binary, the `homebeat-core` crate it
  shares, and `homebeat-server`, a standalone backend so homebeat works
  without any other software
- the agent: `homebeat daemon` - the resident loop. cheap facts (os, uptime,
  account) are collected every check-in; anything expensive (disks,
  battery, security, updates, backup) keeps its last answer for its own
  window, so `softwareupdate -l` talks to apple once a day, not every
  15 minutes. the server tunes the interval. `homebeat install` puts a
  launchd daemon (mac), systemd service (linux) or scheduled task
  (windows) behind sudo/admin, and `uninstall` takes it back out
- all three platforms collect for real: system_profiler on mac, /sys and
  `who` on linux, powershell on windows (the same reads the one-shot
  checkup scripts proved out). identity and config as root-only 0600
  files in the state dir
- the server: token-gated enroll, device-auth check-ins, traffic-light
  flags computed server-side, an admin page for devices and enroll tokens
  where each computer can be sorted into a named group (family, friends,
  servers) and ungrouped machines list first, enroll tokens whose
  machine budget the admin sets at mint time, a daily new-device limit
  the admin sets and lifts on the tokens page, sqlite storage. run it
  with `HOMEBEAT_LISTEN`, `HOMEBEAT_DB`, `HOMEBEAT_ADMIN_PASSWORD`,
  optional `HOMEBEAT_NTFY` for state-change pings. notification channels
  (ntfy, gotify, pushover, telegram, discord, plain webhook) are set on the
  dashboard's notifications page, with a test button per channel. for
  single sign-on set `HOMEBEAT_OIDC_ISSUER`, `HOMEBEAT_OIDC_CLIENT_ID`,
  `HOMEBEAT_OIDC_CLIENT_SECRET` and `HOMEBEAT_BASE_URL` together: the
  panel then takes an oidc login (any provider) while the basic password
  keeps working, so scripts and lockouts are both covered.
  set `HOMEBEAT_OIDC_ALLOWED` to the verified email addresses that may
  sign in, separated by commas. an empty list disables single sign-on.
- `schema/agent-v1.json`: the check-in contract both the agent and any
  server implementation speak
- a per-platform state dir (mac: `/Library/Application Support/homebeat`,
  linux: `/var/lib/homebeat`, windows: `C:\ProgramData\homebeat`) with a
  `HOMEBEAT_STATE_DIR` override for dev and tests
- ci that builds and tests every target: musl for any-distro linux, both mac
  arches, windows

planned next: the server's deploy story (docker-compose, docs), the
stranger-ready readme polish, then the public flip.

## try it

on the server (any box that can hold a port):

    cargo build
    HOMEBEAT_ADMIN_PASSWORD=pw ./target/debug/homebeat-server &
    curl -u :pw -X POST localhost:8787/tokens         # mint an enroll token

on a family machine, one line:

    curl -fsSL <this repo>/install.sh | sudo HOMEBEAT_SERVER=http://your-server HOMEBEAT_TOKEN=<token> sh
    sudo homebeat check                              # or just wait for the daemon

that downloads the binary, enrolls the machine, then installs the os
service. without the two variables it stops after the binary and prints the
enroll and install commands. run it again later and it upgrades the machine
in place, keeping its identity.

on nixos, the flake's module declares the service instead: see the nixos
section of docs/DEPLOY.md.

`./target/debug/homebeat status` prints the version, where the agent keeps
its state, and whether its service is installed. updates arrive signed: the
agent checks the release manifest daily and swaps itself in place.

## the design

one static binary per machine, no runtime or dependencies to install. the
agent dials out to the server on a timer - nothing listens on the family
machines. state (device id, sqlite store) lives root-owned in the platform's
state dir. updates are ed25519-signed; the os's own timer applies them
(launchd on mac, systemd on linux, task scheduler on windows).

## why this exists

i'm the unofficial it department for my family. work tools assume a company,
existing self-host rmm tools assume a fleet. this one assumes a handful of
machines owned by people who should be able to see what it does and remove it
without calling me.
