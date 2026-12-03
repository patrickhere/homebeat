# homebeat

[![installs](https://get.homebeat.dev/badge)](https://get.homebeat.dev/stats)

a small self-hosted agent that looks after a family's computers. the machines
run the agent, you run the server, and you hear about a full disk or a dead
backup before anyone calls you.

## what it does

- each machine checks in every 15 minutes: os, disks, battery, backups,
  pending updates, security (firewall, disk encryption), hardware, apps,
  startup items, network, printers
- the server turns that into a traffic light per machine -> a dashboard of
  who needs a look, a device page with the full report and its history
- a machine that goes quiet for a day pings you once (ntfy, gotify,
  pushover, telegram, discord or a plain webhook)
- agents update themselves from signed releases, and only up to the version
  you allow per channel, so one canary machine can go first
- mac, linux (any distro, one static binary) and windows

## run it

the server needs git and docker with the compose plugin, run as root or as
a user in the `docker` group:

```sh
git clone https://github.com/patrickhere/homebeat && cd homebeat
echo HOMEBEAT_ADMIN_PASSWORD=pick-one > .env
docker compose up -d
```

the password lives in `.env`, so later `docker compose logs` and `ps` find
it too. open `http://your-server:8787` (port 8787 open to your machines),
sign in with any username and that password, and mint an enroll token on
the tokens page. each machine sends its secret on every check-in, so
anything past your own network wants https in front: docs/DEPLOY.md has a
caddy example. then on each mac or linux machine:

```sh
curl -fsSL https://get.homebeat.dev \
  | sudo HOMEBEAT_SERVER=http://your-server:8787 HOMEBEAT_TOKEN=<token> sh
```

that downloads the agent for the machine, enrolls it and starts the service.
run the same line again later and it upgrades in place, same identity. on a
mac, `brew install patrickhere/homebeat/homebeat` gives you the same
installer as `homebeat-setup`. on
windows, download `homebeat-x86_64-pc-windows-msvc.exe` from the releases
page and run, from powershell opened as administrator:

```
.\homebeat-x86_64-pc-windows-msvc.exe enroll http://your-server:8787 <token>
.\homebeat-x86_64-pc-windows-msvc.exe install
```

`homebeat status` says what the agent knows about itself, and
`homebeat uninstall` takes the service back out. nixos gets a flake module
instead of `install`, see docs/DEPLOY.md.

## how it works

```
family machine                          your server
homebeat daemon ----- check-in ------> homebeat-server -> sqlite
  (dials out, nothing listens)    <---- interval, release gate
  daily: signed manifest <------------- /api/releases/ (mirrored from github)
```

- one binary per machine, no runtime. identity and state are root-only
  files in `/Library/Application Support/homebeat`, `/var/lib/homebeat` or
  `C:\ProgramData\homebeat`
- slow reads keep their last answer for their own window: apps once a day,
  disks every 6 hours. the os fields go every check-in
- releases carry an ed25519-signed manifest. the server mirrors each one
  into its own feed after checking the signature and every file's sha256,
  and an agent only installs what the release key signed
- the admin panel takes the password, or single sign-on with any oidc
  provider: set `HOMEBEAT_OIDC_ISSUER`, `HOMEBEAT_OIDC_CLIENT_ID`,
  `HOMEBEAT_OIDC_CLIENT_SECRET`, `HOMEBEAT_BASE_URL`, and
  `HOMEBEAT_OIDC_ALLOWED` to the email addresses that may sign in
- the check-in contract is `schema/agent-v1.json`

docs/DEPLOY.md covers each platform's service and the reverse proxy,
docs/RELEASE.md how a release is built and signed.

## why this exists

i'm the unofficial it department for my family. work tools assume a company,
existing self-host rmm tools assume a fleet. this one assumes a handful of
machines owned by people who should be able to see what it does and remove it
without calling me.
