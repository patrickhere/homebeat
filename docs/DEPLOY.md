# deploying the homebeat server

two ways to run the backend that the agents check in to. either way it
holds one port and one sqlite file, and that file is the whole state.

## docker (recommended)

    git clone https://github.com/patrickhere/homebeat && cd homebeat
    echo HOMEBEAT_ADMIN_PASSWORD=pick-something-long > .env
    docker compose up -d

needs git and docker with the compose plugin, as root or a user in the
`docker` group. the server listens on 8787, keeps its db and its update
feed in the `homebeat-data` volume, and restarts with the machine. back
that volume up and you have backed up homebeat.

## one binary

release artifacts include `homebeat-server-<target>`; put it anywhere and:

    HOMEBEAT_ADMIN_PASSWORD=... ./homebeat-server

env vars: `HOMEBEAT_LISTEN` (default 127.0.0.1:8787 - set 0.0.0.0:8787 to
expose), `HOMEBEAT_DB` (default ./homebeat.db), `HOMEBEAT_ADMIN_PASSWORD`
(auto-generated and printed once if unset), optional `HOMEBEAT_NTFY` for
state-change pings to a ntfy server.

## https in front

agents send their secret on every check-in, so past your own network put
your usual reverse proxy with https in front, and
declare it so the rate limits see real client ips (an undeclared server
ignores x-forwarded-for on purpose - a directly exposed port must not
trust a header any caller can forge). caddy:

    beat.example.com {
        reverse_proxy 127.0.0.1:8787
    }

and in the environment: `HOMEBEAT_TRUST_PROXY=1`.

## agent updates

set `HOMEBEAT_RELEASE_DIR` (compose sets `/data/releases`) and the server
mirrors each signed release from github into it, at start and every six
hours, and serves it under `/api/releases/`. machines update from there,
up to their channel's gate on the tokens page. see
[releasing homebeat](RELEASE.md) for the checks and for a feed kept by
hand (`HOMEBEAT_RELEASE_MIRROR=off`).

## day one

1. open http://your-server:8787 (or your domain), log in with any
   username and the admin password, mint an enroll token
2. on each family machine:
   `curl -fsSL https://get.homebeat.dev | sudo HOMEBEAT_SERVER=https://beat.example.com HOMEBEAT_TOKEN=<token> sh`
   (it enrolls and installs in one go)
3. the machines appear on the front page within their first check-in

## windows tasks

the scheduled task starts and keeps running on battery and has no runtime
limit. the daemon sets both on its task each time it starts, so a task made
by an older install gets them too. a task that already stopped on battery
needs power and one manual start. the task's log is `daemon.log` in
`C:\ProgramData\homebeat`.

## nixos

`homebeat install` refuses on nixos: the nix store owns /etc/systemd/system,
and a unit file written by hand would not survive a rebuild anyway. the
flake in this repo has a module that declares the service instead:

```nix
# flake.nix
inputs.homebeat.url = "github:patrickhere/homebeat";

# configuration.nix, with homebeat.nixosModules.default in your modules
services.homebeat.enable = true;
```

rebuild, then enroll by hand once:

```sh
sudo homebeat enroll https://your-server <token>
```

before enroll the service is skipped, so the rebuild stays green. once enroll
saves the identity, the service starts and checks in right away. the identity
lives in /var/lib/homebeat, outside the store, so rebuilds keep it. the
flake's build has no release key, so it never
self-updates: a new version comes with `nix flake update` and a rebuild.
