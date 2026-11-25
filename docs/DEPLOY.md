# deploying the homebeat server

two ways to run the backend that the agents check in to. either way it
holds one port and one sqlite file, and that file is the whole state.

## docker (recommended)

    git clone <this repo> && cd homebeat
    echo HOMEBEAT_ADMIN_PASSWORD=pick-something-long > .env
    docker compose up -d

the server listens on 8787, keeps its db in the `homebeat-data` volume,
and restarts with the machine. back that volume up and you have backed up
homebeat.

## one binary

release artifacts include `homebeat-server-<target>`; put it anywhere and:

    HOMEBEAT_ADMIN_PASSWORD=... ./homebeat-server

env vars: `HOMEBEAT_LISTEN` (default 127.0.0.1:8787 - set 0.0.0.0:8787 to
expose), `HOMEBEAT_DB` (default ./homebeat.db), `HOMEBEAT_ADMIN_PASSWORD`
(auto-generated and printed once if unset), optional `HOMEBEAT_NTFY` for
state-change pings to a ntfy server.

## https in front

agents speak plain https posts; put your usual reverse proxy in front and
declare it so the rate limits see real client ips (an undeclared server
ignores x-forwarded-for on purpose - a directly exposed port must not
trust a header any caller can forge). caddy:

    beat.example.com {
        reverse_proxy 127.0.0.1:8787
    }

and in the environment: `HOMEBEAT_TRUST_PROXY=1`.

## day one

1. open http://your-server:8787 (or your domain), log in with the admin
   password, mint an enroll token
2. on each family machine: the install one-liner, then
   `sudo homebeat enroll https://beat.example.com <token>`
3. the machines appear on the front page within their first check-in
