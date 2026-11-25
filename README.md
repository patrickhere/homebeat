# homebeat

a small self-hosted agent that looks after a family's computers. the machines
run the agent, you run the server, and you hear about a full disk or a dead
backup before anyone calls you.

very early days. what exists today:

- one cargo workspace: the `homebeat` binary and the `homebeat-core` crate it
  shares
- the subcommand skeleton: daemon, enroll, check, update, status, install,
  uninstall
- a per-platform state dir (mac: `/Library/Application Support/homebeat`,
  linux: `/var/lib/homebeat`, windows: `C:\ProgramData\homebeat`) with a
  `HOMEBEAT_STATE_DIR` override for dev and tests
- ci that builds and tests every target: musl for any-distro linux, both mac
  arches, windows

planned next: collectors, the check-in client, signed self-updates,
installers.

## try it

    cargo build
    ./target/debug/homebeat status

prints the version and where the agent keeps its state on this platform.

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
