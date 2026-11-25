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
  flags computed server-side, an admin page for devices and enroll tokens,
  sqlite storage. run it with `HOMEBEAT_LISTEN`, `HOMEBEAT_DB`,
  `HOMEBEAT_ADMIN_PASSWORD`, optional `HOMEBEAT_NTFY` for state-change pings
- `schema/agent-v1.json`: the check-in contract both the agent and any
  server implementation speak
- a per-platform state dir (mac: `/Library/Application Support/homebeat`,
  linux: `/var/lib/homebeat`, windows: `C:\ProgramData\homebeat`) with a
  `HOMEBEAT_STATE_DIR` override for dev and tests
- ci that builds and tests every target: musl for any-distro linux, both mac
  arches, windows

planned next: windows collectors and its install (task scheduler), signed
self-updates, the one-line installer, the server's deploy story.

## try it

    cargo build
    ./target/debug/homebeat-server &                 # the backend
    curl -u :pw -X POST localhost:8787/tokens         # mint an enroll token
    ./target/debug/homebeat enroll http://localhost:8787 <token>
    ./target/debug/homebeat check                     # a real check-in
    open localhost:8787                               # every computer, one page

`./target/debug/homebeat status` prints the version and where the agent
keeps its state on this platform.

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
