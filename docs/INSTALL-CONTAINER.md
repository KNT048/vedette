# Install Vedette on your own Docker or Podman (container-only, not supported)

> **This way of installing is no longer supported.** The maintainers no longer test it: a release can break it without notice, and no fix is promised for a problem that shows only here. The only supported install is `install.sh` on Ubuntu 24.04, Ubuntu 26.04 or Debian 13 ([README](../README.md#quick-start)).
>
> - **New install:** use `install.sh`, not this page.
> - **You already run it:** nothing is switched off and your data stays where it is. Move to a machine installed with `install.sh` when you can. Before any update, copy the data volume (section 6), because nobody has tried that update on this kind of install.
>
> The rest of this page is kept as it was for those who already run it. "Tested here" below describes past tests.

For the person who already runs Docker or Podman and wants Vedette on it, without giving a machine to the Vedette installer. You get the same program as the appliance, run as containers from Docker Compose. You do not get the helper that manages the machine itself (`vedette-host`), so a few things stay with you. They are listed below; each of those screens in Vedette also says so.

The appliance install is `install.sh` (`docs/DEPLOYMENT.md` section 8).

## What you get, and what stays with you

| | Container-only | Appliance (`install.sh`) |
|---|---|---|
| Web page, users, feeds, inventory (by hand or import), findings, notifications, AI (your key), osquery, response | yes | yes |
| Syslog receiver | yes, add `compose.syslog.yaml` | yes |
| Passive sensor and scan worker | yes, add `compose.sensors.yaml`: Linux, run as root (the sensor is uid 0, group 65532, with only `NET_RAW`), it listens on this machine's card with an address or the one you choose under Sensors, and joins the discovery multicast group (SSDP, WS-Discovery) on that card, asking who is there with fixed SSDP, WS-Discovery, mDNS and Hikvision SADP questions to multicast groups about every 30 minutes, when its address is a private one | yes, set up in the page |
| Honeypot (traps) | **no** | yes |
| Nmap in the scan worker | **no** (nuclei only) | yes |
| Operating system updates, reboot | **you**, on your machine | in the page |
| Box network (card, extra IP, NTP) | **you**, on your machine | in the page |
| Updating Vedette | **you** run `pull` and `up` (below) | in the page, in batches, with rollback |
| Backup | **you** back up the Docker volume (below) | snapshots and rotation by the helper |
| "This box" in the device list | present, without a package list | with the package list |
| MCP server (outside AI tools and SIEMs reading the box) | yes, on `127.0.0.1:8765` of the machine that runs Docker or Podman (`compose.yaml` publishes it there only); from another machine through an SSH tunnel to this one | yes, on the machine's localhost |

## What you need

- Docker Engine with Compose v2 (`docker compose`), or Podman with `podman compose` and a compose v2 provider (`podman compose version` names it). Tested here: Docker Engine 29.1.3 with Compose 2.40.3, Podman 5.7.0 with that provider. Older versions are not claimed to work until the lab matrix says so; Docker before 28 also let neighbours on your LAN reach ports published on `127.0.0.1` (here 8444, which is mutual TLS, and 8765, the MCP server, which needs a token).
- Podman only: `podman compose` hands the work to the compose provider (docker-compose), which talks to Podman's API socket. Rootless: run `systemctl --user enable --now podman.socket` once; rootful: `sudo systemctl enable --now podman.socket`. Without it every `podman compose` command fails with "Cannot connect to the Docker daemon at unix:///run/user/<uid>/podman/podman.sock".
- Linux, macOS or Windows (WSL2). Docker Desktop on macOS and Windows has no host network, so there you get the web page and the modules that need no real network card, not the sensors.
- Rootless Docker or Podman: the web page and everything that is not a sensor. A rootless setup cannot publish port 514, cannot read a real network card from a container, and may show every syslog sender as one address.
- About 4 CPU cores and 8 GB of memory for a network of up to 1,000 devices (`docs/DEPLOYMENT.md` section 4). On an appliance install core is limited to 2 GB (4 GB on a host with 6.5 GiB of RAM or more; the compose file here keeps 2 GB), the sensor to 512 MB, the scan worker to 1 GB.
- For the sensors: a wired card on the network you want to discover. The sensor listens on the card that has this machine's address, or on the one you choose under Devices › Sensor and agents › Sensor, Configure. A switch mirror port (SPAN) is not offered in this version.

## 1. Get the files and check them

Every release that offers this install publishes four files on its GitHub release page, `https://github.com/KNT048/vedette/releases/download/v<version>/`, each with a minisign signature `<file>.minisig`: `vedette.env`, `compose.yaml`, `compose.sensors.yaml` and `compose.syslog.yaml`. The container images are at `ghcr.io/knt048/vedette-core`, `-sensor` and `-scan`, signed with cosign. The release builder copies the compose files of `deploy/compose/container-only/` unchanged and fills only the three image lines of `vedette.env`, each exactly `ghcr.io/knt048/vedette-<service>@sha256:<64 hex>` (never a tag); `VEDETTE_BIND_IP` and `VEDETTE_HOSTS` stay empty for you to fill. Each signature's trusted comment names the file and the release (`file:vedette.env version:<version>`), so a signed file of another release shows for what it is.

Releases are on the [Releases page](https://github.com/KNT048/vedette/releases); 1.2.4 (2026-12-23) is the newest, 1.0.0 was the first stable release, and the 0.1.x releases before it were beta test releases. To run a build of your own source tree instead, take the files from `deploy/compose/container-only/` of the repository and use images you built yourself (`make core-image sensor-image scan-base-image`, tagged `localhost/vedette-core:dev`, `localhost/vedette-sensor:dev` and `localhost/vedette-scan-base:dev`).

Make an empty folder for Vedette and work in it from here on: it holds the public keys, the four release files, and later the folders an update keeps. First save the public keys there, from this repository rather than from the release page (two places an attacker would have to change). They are the keys compiled into Vedette (`internal/release/keys.go`); keep the files in this folder for every later update. `vedette-backup.pub` is the offline backup key: it signs only a rescue release, published if the everyday key is ever leaked (section 5):

```sh
mkdir vedette && cd vedette
printf 'untrusted comment: minisign public key 7B78764E550D48D0\nRWTQSA1VTnZ4e4eM2iBmUKE1/t5l9pmrScK2+wR/EohjSfFEZQ8VwT/m\n' > vedette.pub
printf 'untrusted comment: minisign public key 8DD38917AD864FAE\nRWSuT4atF4nTjejJTNkQcFCkxroGAm0jmVNBd0gvgVoNNpP3n1mSe//r\n' > vedette-backup.pub
cat > cosign.pub <<'EOF'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEm91vgScv6zgXXBX6iJP5qaqydWIx
KTprVWOY3EIHh6AAysr2ncwvWLztYFqP1hoFK19WWSnT+svtyjSBL+2HZA==
-----END PUBLIC KEY-----
EOF
```

Then download the release into the same folder and check it. Put the version you install in place of `1.2.0` on both lines. `minisign -VQm` prints only the signed comment, which must be exactly `file:<that file> version:<version>`: a signed file of another release, or a signature of another file, prints FAILED. Every line must say `ok`; at the first FAILED or `download failed`, stop.

```sh
u=https://github.com/KNT048/vedette/releases/download/v1.2.0
for f in vedette.env compose.yaml compose.sensors.yaml compose.syslog.yaml; do curl -fsSLO "$u/$f" && curl -fsSLO "$u/$f.minisig" || { echo "download failed: $f"; break; }; done
for f in vedette.env compose.yaml compose.sensors.yaml compose.syslog.yaml; do [ "$(minisign -VQm "$f" -p vedette.pub)" = "file:$f version:1.2.0" ] && echo "$f ok" || { echo "$f FAILED: stop"; break; }; done
for s in core sensor scan; do cosign verify --key cosign.pub --insecure-ignore-tlog=true "$(sed -n "s/^VEDETTE_$(echo $s | tr a-z A-Z)_IMAGE=//p" vedette.env)" >/dev/null && echo "$s ok" || { echo "$s FAILED: stop"; break; }; done
```

The last line reads each image line of the checked `vedette.env` (`ghcr.io/knt048/vedette-<service>@sha256:<digest>`) and verifies it; for one image by hand: `cosign verify --key cosign.pub --insecure-ignore-tlog=true ghcr.io/knt048/vedette-core@sha256:<the digest in vedette.env>`.

`cosign verify` must print `The signatures were verified against the specified public key` for each image (use cosign 2.x or later). Vedette signs its images with the key above and does not record the signatures in the public Sigstore transparency log (Rekor), so the command needs `--insecure-ignore-tlog=true` and cosign prints a warning about skipping the log; the key check is still made (the signature on ghcr must verify with `cosign.pub` for that exact digest); what you give up is a public record of everything the key has signed, which would reveal signatures made with a stolen key. Without the flag cosign reports `signature not found in transparency log`.

The verifier of the appliance does the same checks for you (`docs/DEPLOYMENT.md` section 5).

## 2. Say where it lives

Open `vedette.env` and fill two lines. In the repository copy the three image lines are empty on purpose; a release fills them. These two lines are the only settings that are yours: do not edit the compose files, because every update replaces all four files (section 5) and you copy just these two lines across. (A port that another program already holds is the one exception, and it goes in a file of your own: section 4, "Other host ports".)

```sh
VEDETTE_BIND_IP=192.168.10.5        # the address of THIS machine the web page is served on (127.0.0.1 to try it from this machine only)
VEDETTE_HOSTS=192.168.10.5          # the name or address you type in the browser; comma separated for several
```

Why two: Docker's `-p` opens the port itself, around UFW and similar tools: UFW rules do not apply to 8443, 514 or 6514 even on the address you name. So the compose file never publishes on all addresses (do not set `0.0.0.0` or `::`), and to limit *who* may connect, put the rule in Docker's `DOCKER-USER` chain or on your network firewall. And Vedette answers only to the names it was told (`VEDETTE_HOSTS`), which also go in its certificate (change the line and run `up -d` again: at that start core gives its certificate the new names, from the same box CA, so an agent you installed keeps trusting it, and says so in its log; names you removed stay in the certificate but get `421`); any other name gets `421`, a protection against DNS rebinding. Without `VEDETTE_BIND_IP` or `VEDETTE_HOSTS`, or with an empty image line, compose refuses to start and says which one.

osquery agents on your servers download their installer from this box and report to it at the address in `VEDETTE_HOSTS`, so they need an address other machines can reach: with `VEDETTE_BIND_IP=127.0.0.1` (this machine only) the agent page shows no install command and says so. The box serves osquery for x86_64 and arm64 (aarch64) Linux servers and x64 Windows Server.

Compose does not read `vedette.env` by itself (it reads only a file called `.env`), so every command carries `--env-file vedette.env`. A `VEDETTE_*` variable exported in your shell wins over the file: unset it if the page answers on an address you did not write there.

## 3. Start, and sign in the first time

```sh
docker compose --env-file vedette.env up -d          # or: podman compose --env-file vedette.env up -d
docker compose --env-file vedette.env ps             # core is "healthy" within about a minute
docker logs vedette-core 2>&1 | grep setup_code      # podman logs vedette-core ...
```

The log line holds the one-time setup code (`"setup_code":"..."`). It is printed again at every start while setup is open and stops when the first administrator exists. Open `https://<VEDETTE_HOSTS>:8443`, enter the code, and follow the setup. The certificate is self-signed and made by the box on first start, so your browser warns once; it is kept in the data volume. Opening the page by a name or address that is not in `VEDETTE_HOSTS` shows a short page "This address is not one Vedette answers to" (HTTP 421) that names the address you typed and links here: use the one you set, or add it to the line and run `up -d` again. The page does not list the names the box answers to. A script or API client (an `/api/` path, or no `text/html` in `Accept`) gets the same 421 as the JSON error `misdirected_request`.

Check from another machine that only what you meant is open (`nmap` is yours to run on your own network): port 8443 on `VEDETTE_BIND_IP` and nothing else; ports 8444 and 8765 are on `127.0.0.1` only. On this machine (Linux) `ss -Hltnup | awk '$5 ~ /:(8443|8444|8765|514|6514)$/'` lists what listens on Vedette's ports (with Docker, `docker-proxy` holds a published port unless you turned the userland proxy off); with the ports file below, look for your ports instead.

## 4. Add the sensors, or the syslog receiver (optional)

```sh
# Passive sensor and scan worker (Linux, Docker or Podman as root; not rootless, not Docker Desktop)
docker compose --env-file vedette.env -f compose.yaml -f compose.sensors.yaml up -d
# Syslog from your devices (UDP and TCP 514, TLS 6514/tcp, on VEDETTE_BIND_IP)
docker compose --env-file vedette.env -f compose.yaml -f compose.syslog.yaml up -d
```

Keep the same `-f` list on every later command (`ps`, `down`, `pull`, `up`), or compose treats the other containers as strays. Then switch the modules on in Settings → Modules. The sensor runs as uid 0, group 65532 (to read its credentials), with only `NET_RAW` (Docker gives an added capability only to root; Podman gives it to any user), read-only, on the host network; the scan worker runs as uid 65532 with no capability at all (there is no nmap here). The sensor reads the card you prepared; choose it under Sensors once the sensor has reported (the list is what the sensor sees). A sensor started rootless still reports, but cannot open the card: Sensors then shows "Reporting, not capturing" with the reason; start it as root.

### Other host ports (a port is already taken)

If another program on this machine already holds 8443, 514 or 6514 (a syslog daemon, another Vedette, a web server), `up` stops with "address already in use". The host ports are written in `compose.yaml` and `compose.syslog.yaml`; there is no variable for them, and the release files stay as they are (section 2). Write a file of your own instead, for example `compose.ports.yaml` in the same folder, and put it **last** on every `-f` list. An update replaces only the four release files, so yours stays; when the notes of a release say its compose ports changed, compare your file with the new `compose.yaml`.

```yaml
# compose.ports.yaml: yours, not part of any release. "!override" replaces the whole list of core's ports, so list every port you want.
# Only the left number (this machine's port) is yours to change; the right one is the port inside the container and never changes.
services:
  core:
    ports: !override
      - "${VEDETTE_BIND_IP:?VEDETTE_BIND_IP is empty}:18443:8443"      # the web page, was 8443
      - "127.0.0.1:8444:8444"                                          # the sensor link, this machine only: keep it (below)
      - "127.0.0.1:8765:8765"                                          # the MCP server, this machine only
      # the next three only if you run compose.syslog.yaml; without that file leave them out, or they open syslog anyway
      - "${VEDETTE_BIND_IP:?VEDETTE_BIND_IP is empty}:1514:5514/udp"   # syslog, was 514
      - "${VEDETTE_BIND_IP:?VEDETTE_BIND_IP is empty}:1514:5514/tcp"
      - "${VEDETTE_BIND_IP:?VEDETTE_BIND_IP is empty}:16514:5515/tcp"  # syslog over TLS, was 6514
```

```sh
docker compose --env-file vedette.env -f compose.yaml -f compose.syslog.yaml -f compose.ports.yaml config | grep -E 'host_ip|published'   # read it first
docker compose --env-file vedette.env -f compose.yaml -f compose.syslog.yaml -f compose.ports.yaml up -d
```

`!override` needs Docker Compose 2.24.4 or later (Docker's [merge reference](https://docs.docker.com/reference/compose-file/merge/#replace-value)), also as the provider of `podman compose`; checked with 2.40.3 and 5.1.0. Without the tag, or with the file anywhere but last, compose adds your lines to the ones of the release and still publishes 8443 next to 18443: `config` shows every `published` port, so read it before `up`.

What moving a port changes:

- **8443, the web page.** Open `https://<VEDETTE_HOSTS>:18443`. `VEDETTE_HOSTS` and the certificate hold names and addresses, never a port, so neither changes. **The links the box writes keep `:8443`**: core takes the port of its links from its own listener inside the container (`-listen=:8443`), not from the publish line. Those are the links in notifications and approval requests, the sign-in code mail, the test message, the block-list URL, URL honey tokens, and the osquery install commands under Devices; with 8443 moved they point at a port where Vedette does not answer. So keep 8443 when you use alerts with links, approvals or osquery agents, and move it only for a trial of the page; telling the box its outside port is not possible yet. Do not change `-listen` instead: the health check asks `127.0.0.1:8443` inside the container, so core would never be healthy and the sensors, which wait for it, would not start.
- **8444, the sensor link.** Keep it. The sensor and the scan worker of `compose.sensors.yaml` run on the host network and reach core at `https://127.0.0.1:8444`, which is written in their command lines; with 8444 moved they cannot report. Only a machine without the sensors can move it.
- **8765, the MCP server.** Your MCP client, and the SSH tunnel from another machine, use the new port.
- **514 and 6514, syslog.** Point your devices at the new port (on a device that can only send to 514, keep 514 and stop the other syslog's network input instead). The port field of a log source still hints "Usually 514, or 6514 for TLS". A port above 1023 has one gain on rootless Docker or Podman: it needs no `net.ipv4.ip_unprivileged_port_start`.
- **The firewall.** Allow the new port, not the old one, on your network firewall. A rule in Docker's `DOCKER-USER` chain sees the packet after Docker's port translation, so it sees the container port (8443, 5514, 5515); match the port people connect to with `-m conntrack --ctorigdstport 18443` ([Docker, iptables](https://docs.docker.com/engine/network/firewall-iptables/)).
- **Vedette never calls itself.** A webhook, feed, AI provider or SIEM address on this machine is refused at Vedette's own ports 8443, 8444, 8765, 514 and 6514, so the box cannot loop back into its own API. That list is fixed: with the page moved to 18443, do not enter this machine's address at 18443 anywhere in Vedette; and a program of yours that now holds 8443 or 514 on this machine cannot be such a target.

## 5. Update, and check what you run

Vedette looks for a new release every 6 hours (while the update check is on under Settings → Privacy). When it finds one, Settings → Updates names the version and its notes and shows these commands with the release's own image digests, for Docker or Podman; there is no Apply button.

The page names the newest release of the channel the box was installed from, and this install has no channel switch. The 1.x releases are published on the stable channel; the 0.1.x releases were on beta. So a box first installed from 0.1.3 or a later 0.1.x keeps looking at beta and does not name them (one installed from 0.1.1 or 0.1.2 looks at stable and does): move it yourself with the commands below and the newest release (from 0.1.1 or later straight to it), keeping the files you run now in a folder named after the release they run (for example `vedette-0.1.10`, not `vedette-1.0.0`), and watch the [Releases page](https://github.com/KNT048/vedette/releases) for the releases after it.

An update replaces all four files, not only `vedette.env`, so a release that changes a compose file reaches you. Run it in the folder of section 1, where `vedette.pub`, `vedette-backup.pub` and `cosign.pub` are. The page shows these commands with the real versions and digests, one block per step; here, updating from 1.0.0 to a later 1.0.1:

```sh
# 1. the way back: the four files you run now, in a NEW folder named after the release they run (mkdir refuses an existing folder,
#    so nothing kept is overwritten)
mkdir vedette-1.0.0 && mv -n vedette.env compose.yaml compose.sensors.yaml compose.syslog.yaml vedette-1.0.0/
#    only if vedette-1.0.0 is already there (an update you stopped, or a way back you took): it holds the good files, so first put them
#    back, then rename it, and run step 1 again (renaming it alone would keep the unchecked files of a stopped update as the way back)
cp vedette-1.0.0/* .
mv vedette-1.0.0 vedette-1.0.0-before
# 2. the four files of the new release and their signatures; each signed comment must be exactly "file:<that file> version:1.0.1"
u=https://github.com/KNT048/vedette/releases/download/v1.0.1
for f in vedette.env compose.yaml compose.sensors.yaml compose.syslog.yaml; do curl -fsSLO "$u/$f" && curl -fsSLO "$u/$f.minisig" || { echo "download failed: $f"; break; }; done
for f in vedette.env compose.yaml compose.sensors.yaml compose.syslog.yaml; do [ "$(minisign -VQm "$f" -p vedette.pub)" = "file:$f version:1.0.1" ] && echo "$f ok" || { echo "$f FAILED: stop"; break; }; done
# 3. the images, and that vedette.env names those same digests
cosign verify --key cosign.pub --insecure-ignore-tlog=true ghcr.io/knt048/vedette-core@sha256:<digest>            # and -sensor, -scan
grep -cF -e 'ghcr.io/knt048/vedette-core@sha256:<digest>' -e ... vedette.env         # prints 3, or do not go on
# 4. copy your VEDETTE_BIND_IP and VEDETTE_HOSTS lines from vedette-1.0.0/vedette.env into vedette.env (a release leaves them empty);
#    with the sensors or syslog, add -f compose.yaml -f compose.sensors.yaml -f compose.syslog.yaml after --env-file vedette.env (leave out the add-on you do not run)
docker compose --env-file vedette.env pull           # podman compose ... the same
docker compose --env-file vedette.env up -d
```

A release can also change the compose files (for example, the compose file that publishes the MCP port `127.0.0.1:8765`; with an older `compose.yaml` the MCP server cannot be reached): download `compose.yaml`, `compose.sensors.yaml` and `compose.syslog.yaml` of the new release with their `.minisig`, check each with `minisign -Vm`, and replace yours before `pull` and `up -d`.

**A rescue release**: if the everyday signing key is ever leaked, the next release is signed with the backup key instead, and its release notes and the GitHub release page say "rescue release". Its four files then verify only with `vedette-backup.pub`: in step 2 use `-p vedette-backup.pub` in place of `-p vedette.pub` for that release only, and nothing else (a file signed with the backup key that is not announced as a rescue release is a reason to stop). `cosign.pub` does not change. If you kept no `vedette-backup.pub`, save it from this repository as in section 1 before you check. The releases after a rescue are signed with a new everyday key: replace `vedette.pub` with the one section 1 of this guide gives at the rescue release's tag (`https://github.com/KNT048/vedette/blob/v<rescue version>/docs/INSTALL-CONTAINER.md`), and keep `vedette-backup.pub`.

If any check fails, stop and put your files back. The same commands are the way back after the update (with the same `-f` files if you run the add-ons):

```sh
cp vedette-1.0.0/* .
docker compose --env-file vedette.env pull
docker compose --env-file vedette.env up -d
```

A version that changes the database may not be able to go back: the release notes say so; back up first.

Without an offered release, the page shows only `pull` and `up -d`: they pull again the images `vedette.env` names (the release you run) and start them, for example after you change a line of `vedette.env`. They never move you to a new release, because the image digests are fixed in `vedette.env`.

## 6. Back up, stop, remove

Everything Vedette keeps, including the key that unlocks its secrets, is in the Docker or Podman volume `vedette_data`. The two small `creds-*` volumes hold the sensors' credentials, and core writes them again from `vedette_data` at every start (`core/pki` `Authority.Start`), so they need no backup: after `down --volumes` and a restore of `vedette_data` alone, the sensor reconnects (tested on Podman). There is no snapshot made by a helper in this install, so you copy the volume yourself, with core stopped, and keep the copy as safe as a password:

```sh
docker compose --env-file vedette.env stop core
docker run --rm --network none -v vedette_data:/data:ro -v "$PWD":/backup \
  docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 \
  sh -c 'umask 077 && tar czf /backup/vedette-data.tgz -C /data .'
docker compose --env-file vedette.env start core
```

The image is the Debian image the project pins for its own builds (`deploy/containers/pins.env`, `DEBIAN_IMAGE`; a test keeps the two in step); it runs without a network. The file `vedette-data.tgz` is owned by root with mode 0600: it holds the key, so keep it that way.

To restore into a fresh machine or after `down --volumes`: create the volume without starting core, unpack, then start (same image, core stopped).

```sh
docker compose --env-file vedette.env create core
docker run --rm --network none -v vedette_data:/data -v "$PWD":/backup:ro \
  docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 \
  sh -c 'cd /data && tar xzf /backup/vedette-data.tgz'
docker compose --env-file vedette.env start core
```

With Podman the commands are the same with `podman` for `docker` (`podman compose …`, `podman run …`), as the Docker / Podman switch of Settings → Data and backups shows them. On a machine with SELinux (Fedora, RHEL), the `"$PWD":/backup` mount needs `:Z` in the backup command and `:ro,Z` in the restore command, or the container cannot write or read the file; Podman ignores it where SELinux is off. The backup with Podman:

```sh
podman compose --env-file vedette.env stop core
podman run --rm --network none -v vedette_data:/data:ro -v "$PWD":/backup:Z \
  docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 \
  sh -c 'umask 077 && tar czf /backup/vedette-data.tgz -C /data .'
podman compose --env-file vedette.env start core
```

`down` stops and removes the containers and keeps the data. `down --volumes` deletes the data too. "Delete all data" in Settings → Data and backups makes core exit; Docker restarts it as a fresh box (`restart: unless-stopped`), with a new setup code in the log.

## What each limit looks like in the page

Vedette knows it is a container-only install from `-host-socket=` in `compose.yaml`, and the pages follow it:

- Settings → Updates says whether a newer release exists (version and notes) and shows the commands of section 5 for Docker or Podman, with one `cosign verify` line per image of that release; it says the operating system is yours; there is no Apply, spare slot, rollback, channel or package list.
- Settings → Data and backups shows the backup and restore commands of section 6 instead of Download backup and "Backups on this box". Export, log downloads and Delete all data work as on the appliance.
- Settings → Box network says the network of the machine is yours to set up.
- Settings → Modules shows Honeypot (and Credentialed scans) as "Not on this install"; the setup bundles leave them out. A honeypot turned on before this version shows only why it cannot run; turn it off in Settings → Modules.
- The first-run setup names `docker logs vedette-core` for the setup code.
- Scans → Credentialed scan says the module is not on this install instead of inviting you to turn it on.
- Settings → MCP server says the port is published on `127.0.0.1:8765` of the machine that runs Docker or Podman only; a tool on another machine goes through an SSH tunnel or a reverse proxy you set up.
- Settings → SIEM forwarding greys out "Honeypot touches": there is no honeypot to forward.

- "This box" in the device list says its package list is not available in a container-only install.
- Settings → Data and backups has no Scheduled backups (the appliance keeps a daily copy on the box): back up the volume yourself, section 6.

## Never tested

A real SPAN card, the source address of syslog through Docker's NAT, Docker Desktop, rootful Podman on Ubuntu 24.04 (Podman 4.9) with a real sensor, and a first run by someone who has never seen Vedette.
