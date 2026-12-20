# The box's own network

Installing Vedette means Vedette manages the box's network. Uninstalling gives it back. Installing and updating change no network
file. Changes are made later, by a person in **Settings → Box network**, or by the SPAN card upkeep that a person turned on. This
page is the model. The rules are in host [`CONTRACT.md`](../../modules/host/CONTRACT.md) (INV-8, INV-8b, NET-1 to NET-20), core
[`CONTRACT.md`](../../modules/core/CONTRACT.md) (INV-25 and "What Vedette does with the box's own connection") and
[`specs/host-api.md`](../specs/host-api.md) (`net.*` commands). Operator steps are in [RUNBOOK.md](../RUNBOOK.md) §2.

Only `vedette-host` (root, fixed command list) touches network files. `core` asks it over the internal socket and shows the result.

## Consent

`install.sh` prints a five-point notice of what Vedette does with the network cards. It then writes the consent marker
`/var/lib/vedette-install/network-consent`, which holds the consent version (`2`), and installs the host package. At its first start
the host records the consent in `<state>/net-own.json`. Consent comes from the install (the marker), from an update (an earlier
release provably ran), or not at all. Version 1 covers the SPAN card behaviours. Version 2 also covers the box's own connection (the
record, Restore and Keep). An older consent is raised to version 2 once: by this release's installer, or by an update, after which core shows one notice and
writes one audit row.

## Who sets the management card

The host reads, without running a program, which setup holds the card that carries the box's default route (NET-18,
`management.state`). Core turns that into the state Box network shows (`managed.state`):

| Host `management.state` | Box network `managed.state` | What a person can do |
|---|---|---|
| `own_file`: the host's own netplan file `/etc/netplan/90-vedette.yaml` | `changeable` | change the address, mode and DNS in the form |
| `tool`: the card's own ifupdown stanza or NetworkManager profile, in a shape the host carries (NET-20) | `changeable` | the same, through that tool |
| `recorded`: anything else (`reason` names the first rule that does not hold, for example `several_files`) | `recorded` | nothing in the form; files are recorded and drift is shown |
| `left`: the leave marker `/etc/vedette-leave-network` (a test machine) | `left` | nothing; NTP and SPAN outside the host's netplan file still work |
| any other state, without consent version 2 | `none` | the page points to `install.sh` |

Every change of the management card runs in a **confirmation window** of 5 minutes (core's `confirmWindow`, `modules/core/handlers_network.go`). The trial runs from `/run` only (a netplan
overlay, `ifup -i <trial>`, or `nmcli device modify`). It goes back by itself unless a person confirms from the new address. Only the
confirm writes to `/etc`. A static address is ARP-probed first and refused when taken. On NetworkManager the confirm also writes
`/etc/NetworkManager/conf.d/90-vedette-mgmt.conf` (`keep-configuration=no` for that card only), so the confirmed profile applies at
every start. Ubuntu 26.04 Server needs this setting, because its initramfs brings every card up with DHCP.

## The record, drift, Restore and Keep

With consent version 2, the host's first start records every network file: netplan, NetworkManager, ifupdown, systemd-networkd and
cloud-init's network files, with a copy of each (`<state>/net/baseline.json`, NET-19). The host's own files are left out. When a file
later differs from the record, Box network lists it ("You changed this box's network settings"). **Keep these settings** accepts the
change. **Restore** is offered only when it is safe, and says per file what happens (written back, removed with a copy kept, or left
as it is). The host never restores by itself.

## The SPAN card

The SPAN card has no address and only listens (sensor-passive). The host sets it through whichever tool owns that card, and writes
only files of its own, except the recorded, reversible take-over of an ifupdown stanza (INV-8):

| Owner of the card | What the host writes |
|---|---|
| systemd-networkd | `/etc/systemd/network/05-vedette-span.network` |
| NetworkManager | the profile `vedette-span` (IPv4 and IPv6 disabled) and `/etc/NetworkManager/conf.d/91-vedette-span.conf` (`keep-configuration=no`) |
| no tool | a udev rule `/etc/udev/rules.d/60-vedette-span.rules` |
| an ifupdown stanza | the same rule, plus a recorded, reversible take-over of the card's own stanza |

A card that ever carried the box's default route or a global address is never set as the SPAN card. An owner other than
networkd is acted on only after it has been seen steady. **Stop managing** (`net.release`) removes only files that carry the host's
header.

## Uninstall

`install.sh --uninstall --yes` (and `apt remove vedette-host`) gives back only what Vedette changed. It removes the host's own
files, puts back each file the host edited from the copy kept before the first write (`/var/lib/vedette-host/net/given/`, unless the
file changed since), and gives back an ifupdown take-over. Once the SPAN files are gone it reloads networkd, NetworkManager and udev. The management
card's settings are not applied: the box takes them at its next restart (a change still waiting for confirmation is undone at
once, `revert_trial`), and the output names what was put back. `--keep-data` keeps the SPAN card's settings and Vedette's network
file.

```mermaid
flowchart TD
    I[install.sh: notice + consent marker] --> H[vedette-host first start: consent, record of network files]
    H --> S{management.state}
    S -->|own_file / tool| C[Box network: changeable, confirm window]
    S -->|recorded| R[Box network: recorded, Keep or Restore]
    S -->|left| L[test machine: left alone]
    H --> P[SPAN upkeep: owner's own file]
    U[install.sh --uninstall] --> G[give back host files and copies, apply nothing]
```
