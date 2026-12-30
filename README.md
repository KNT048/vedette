<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/readme-hero-dark.svg">
  <img src="docs/brand/readme-hero.svg" alt="Vedette: know early, know exactly, know what to do" width="830">
</picture>

# Vedette

**Know early. Know exactly. Know what to do.**

Vedette is free, open-source software for a small or mid-size office. It runs on one machine on your network and tells you, within an hour, when software or a device you own is on a list of vulnerabilities **being exploited in the wild**: which device, where it is exposed, and what to do about it.

[![Live demo](https://img.shields.io/badge/live_demo-try_it-6bbe9c)](https://knt048.github.io/vedette/demo/)
[![Release](https://img.shields.io/github/v/release/KNT048/vedette?label=release)](https://github.com/KNT048/vedette/releases/latest)
[![CI](https://github.com/KNT048/vedette/actions/workflows/ci.yml/badge.svg)](https://github.com/KNT048/vedette/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

<p>
  <a href="https://knt048.github.io/vedette/demo/"><b>Try the live demo</b></a> (in your browser, no sign-up) ·
  <a href="#quick-start"><b>Install</b></a> ·
  <a href="https://knt048.github.io/vedette/"><b>Website</b></a> ·
  <a href="docs/cookbook/"><b>Guides</b></a>
</p>

<img src="docs/images/how-it-works.webp" alt="Animation: on one side the devices of an office (a FortiGate, a Synology NAS, Windows Server, a WordPress site, staff PCs), on the other the sources checked every hour (CISA KEV, CVE records, vendor advisories, FIRST EPSS); Vedette in the middle matches CVE-2024-21762 to the FortiGate's FortiOS 7.2.4 and shows it as exploited now and reachable from the Internet" width="830">

## What it does

- **Watches what attackers are using now.** The CISA list of known exploited vulnerabilities, every hour, with FIRST EPSS, CVE.org and NVD for detail; VulnCheck's list can be added. Each feed comes straight from its source, except the bulk of the NVD and CVE.org records: those start from a signed copy the project publishes each day, so a new box is ready sooner.
- **Knows what you have.** Devices are found by listening on the network, by asking them to announce themselves and by scanning (or added by hand and by import), with vendor, model, version and open services. What a device says about itself is shown as *not confirmed* until you confirm it. Nothing is installed on staff computers.
- **Matches the two, and says how sure it is.** Confirmed (the device reports its version) or suspected (read from a banner), reachable from the Internet or not. Older CVEs of the software you run are reported too, for an affected version. Every device says whether it was checked or what is missing to check it. Programs are recognised by the many names installers, vendors and the vulnerability lists give them, and each one is compared by its maker's own release lines. When the data cannot decide, the CVE is *Not decided*, never guessed; with your own AI provider, one click reads the vendor's advisory and proposes an answer for you to confirm.
- **Tells you what to do.** Each finding starts with the update that fixes it. For a growing set of exploited CVEs: a checked workaround, a ready firewall rule to cut off access (FortiGate, MikroTik or generic) and how to tell whether you were already hit.
- **Tells the right people.** Email (Microsoft 365, Gmail or any SMTP server), Slack, Telegram or webhook, only for devices you have: at once for what is exploited in the wild and for attacks the box sees, the rest in an optional daily summary.
- **Says when it is not well itself.** A backup that failed, a silent log source, a full disk or a sensor that stopped is listed in the system log with what to do, and told through the same channels; an audit log keeps who changed what, and from where.
- **Sees your outside.** Your public IP and the domains you verify, scanned the way an attacker sees them: subdomains, open ports and services, known flaws, WordPress and plugin versions (nmap, nuclei, ZAP, and OpenVAS on a machine with enough memory). An exploited vulnerability found there shows on Home and in Findings, and each scan can send its report by email.
- **In preview** (off by default, under Settings › Modules):
  - **Logs.** Your firewalls, servers and NAS send their logs; Vedette reads who signed in, from where, and what was changed in the logs of 37 kinds of device, makes what one person did one incident, and asks *was this you?* when it needs to know. Known-bad connections and firewall alerts are read too.
  - **An AI assistant** with your own provider and key, or a model inside your network. It watches the log lines for break-ins fixed rules cannot see, gives an incident a second opinion, helps Vedette learn to read a device of a maker it does not know, and answers questions about your devices, findings, incidents and logs. It can hand you commands to run yourself, and runs nothing.
  - **Reports.** One page for management with what has to be decided, then a work plan for IT, by email every week or month.
  - **Traps** that alert when touched, and safe checks of your internal devices.

What it does **not** do: it does not sit in the network path, block traffic or replace your firewall, and it does not find every vulnerability. It watches and warns; the change is yours to make.

## A look inside

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="https://knt048.github.io/vedette/demo/"><picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.webp">
        <img src="docs/images/home-light.webp" alt="The home page: the one update to do first, open findings by urgency and severity with their trend, devices affected, the next fixes and what needs review">
      </picture></a>
      <b>Home.</b> The one update to do first, then the next fixes, most urgent first.
    </td>
    <td width="50%" valign="top">
      <a href="https://knt048.github.io/vedette/demo/devices"><picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/devices-dark.webp">
        <img src="docs/images/devices-light.webp" alt="The Devices page: each device with its vendor, model, version, risk and the sources that found it">
      </picture></a>
      <b>Devices.</b> Vendor, model and version of everything on the network, and how each was found.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="https://knt048.github.io/vedette/demo/findings/fv-fw01-fos-1"><picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/fix-dark.webp">
        <img src="docs/images/fix-light.webp" alt="A finding for an exploited FortiOS vulnerability on a firewall: the version to update to, why it matters and how sure Vedette is that the device is affected">
      </picture></a>
      <b>A finding.</b> What to do, why it matters and how Vedette knows, on the device it concerns.
    </td>
    <td width="50%" valign="top">
      <a href="https://knt048.github.io/vedette/demo/cve/CVE-2024-27834"><picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/cve-dark.webp">
        <img src="docs/images/cve-light.webp" alt="A CVE page: the exploit evidence from CISA KEV, what to do, and two devices that may be affected, marked Maybe">
      </picture></a>
      <b>Honest when unsure.</b> A device it cannot rule in or out is marked <i>Maybe</i>, with what would decide it.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="https://knt048.github.io/vedette/demo/exposure"><picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/exposure-dark.webp">
        <img src="docs/images/exposure-light.webp" alt="The External exposure page: verified targets, their open services and open issues">
      </picture></a>
      <b>External exposure.</b> Your public addresses and domains, the way an attacker sees them.
    </td>
    <td width="50%" valign="middle" align="center">
      <a href="https://knt048.github.io/vedette/demo/"><b>Open the live demo →</b></a><br>
      <sub>Every screen, on the made-up sample data of a small office, read-only, in your browser.</sub>
    </td>
  </tr>
</table>

<sub>All screenshots show the made-up sample data of the demo.</sub>

## How it works

```mermaid
flowchart LR
  subgraph sources["Public sources"]
    kev["CISA KEV (every hour)<br>VulnCheck KEV (optional)"]
    cve["CVE.org · NVD · FIRST EPSS"]
  end
  subgraph office["Your network"]
    devices["Devices and software"]
    box(["Vedette<br>one machine, beside the network"])
  end
  kev --> box
  cve --> box
  devices -- "listen and scan" --> box
  box -- "scan what you verify" --> outside["Your public IP and domains"]
  box --> alerts["Alerts: email, Slack, Telegram, webhook"]
  box --> console["Web console :8443"]
```

The box never sits in the traffic path, and your inventory, findings and logs stay on it unless you turn on a flow that sends them ([what can](#what-leaves-your-machine)); an AI model you add is one.

## Quick start

**You need** a fresh machine (a small PC, server or VM) with Ubuntu 26.04, Ubuntu 24.04 or Debian 13, amd64 or arm64, 4 GB of memory (8 GB recommended), 6 GB free under `/var` on an SSD (a hard disk works, but starting and saving take much longer), a wired network port, and free ports 8443, 8444, 8765, 514 and 6514.

**1. Install.** Take `install.sh` from the newest [release](https://github.com/KNT048/vedette/releases/latest) and run it as root:

```sh
curl -fsSLO https://github.com/KNT048/vedette/releases/latest/download/install.sh
sudo sh install.sh
```

If the machine reaches the Internet only through your company's HTTP proxy, name it: `sudo sh install.sh --proxy proxy.example.com:3128` (a user name, a password and a company certificate: [docs/RUNBOOK.md](docs/RUNBOOK.md) §8.8), and download `install.sh` itself with `curl -x`.

Each `install.sh` installs the release it comes from. To install one release in particular, use its own address, for example `https://github.com/KNT048/vedette/releases/download/v1.3.0/install.sh`.

**2. Open the address it prints**, `https://<address of the machine>:8443`. The certificate is self-signed: accept it once.

**3. Follow the setup wizard:** terms of use, your organization and admin account (with the one-time setup code the installer printed), your network range, and the modules to turn on; an optional step adds a VulnCheck key, an AI model and an alert channel. The last step shows the first load of the vulnerability data. Until it ends, devices show *Waiting for data*; on a small test machine the first device was checked about 7 minutes after the start, and a slow Internet connection takes longer.

<details>
<summary><b>Check the installer's signature before you run it</b></summary>

Every release file is signed with [minisign](https://jedisct1.github.io/minisign/). Download the signature next to `install.sh` and check it against the release key (key ID `7B78764E550D48D0`, also in [docs/RELEASE_KEYS.md](docs/RELEASE_KEYS.md)):

```sh
curl -fsSLO https://github.com/KNT048/vedette/releases/latest/download/install.sh.minisig
minisign -Vm install.sh -P RWTQSA1VTnZ4e4eM2iBmUKE1/t5l9pmrScK2+wR/EohjSfFEZQ8VwT/m
```

It must print `Trusted comment: file:install.sh version:` followed by the release you meant to install (for example `version:1.3.0`). The script itself carries the checksum of the package it installs, and the container images are checked against signing keys built into Vedette before anything starts.
</details>

<details>
<summary><b>What the installer changes, and how to remove it</b></summary>

It checks the machine first and stops, changing nothing, if something is missing. Then it installs only the packages Vedette needs that are not there yet (Podman, chrony, nftables and a few others; nothing already installed is upgraded), installs the signed `vedette-host` package of that release, pulls the signed container images by digest and starts Vedette. From then on Vedette manages the machine's network, but installing and updating change nothing in it: Settings > Box network shows what Vedette can change on this machine, and `sh install.sh --uninstall --yes` puts back the network files Vedette changed on its own (files you restore in Box network stay as restored; the copies of what they replaced are saved in `/var/backups/vedette-network-<UTC time>`).

Keep `install.sh`. Run it again to repair an install or to finish one that stopped half way. To remove Vedette and put the machine back as it was, download the newest `install.sh` and run the line below. It deletes Vedette's data and the OpenVAS that Vedette installed, and cannot be undone; `--keep-data` keeps both. An OpenVAS that was on the machine before Vedette stays:

```sh
sudo sh install.sh --uninstall --yes
```

Every option and the checks after an install: [docs/RUNBOOK.md](docs/RUNBOOK.md), section 1.
</details>

`install.sh` on one of these three systems is the only supported install. Running the containers alone on your own Docker or Podman is no longer supported or tested ([what that means](docs/INSTALL-CONTAINER.md)).

## Status

**Vedette 1.3.0 is the newest stable release** (2026-12-30; 1.0, the first, came out on 2026-12-02), for everyday use in a real office. A new install follows the stable channel and updates in place from **Settings › Updates**: every release is signed, and you can roll back to the previous version from the same page (going back from 1.3.0 restores the database backup taken just before the update, so later changes are lost).

New in 1.3.0: sign-ins and changes read from your logs, an AI watch over them, a system log, networks behind a proxy, a report page for management, and far more programs and network devices compared with their vulnerabilities. **Before you update**, read its [upgrade notes](CHANGELOG.md): expect new findings that were there unseen, and shared research now also sends sealed program names ([what leaves your machine](#what-leaves-your-machine)).

What changed in each release is in the [changelog](CHANGELOG.md); a machine still on a 0.1.x release moves to 1.x as [docs/UPDATES.md](docs/UPDATES.md) §2 says. Please [open an issue](https://github.com/KNT048/vedette/issues) for anything that looks wrong.

## What leaves your machine

Your devices, findings, logs and keys stay on the machine. The only data that goes out is listed in [PRIVACY.md](PRIVACY.md), and the app shows the same list under **Settings › Privacy**, with a switch for each flow that can be turned off. If you add an AI model, it reads lines of your logs, names and addresses included, and they go to that model until you switch that off; a model inside your network keeps them there. Vedette sends no usage data. Only two things about what your box runs or found can reach the Vedette project: the update check (the running version, in the request to GitHub releases) and, while its switch is on, shared research: what the public pages your AI's CVE research read state about a product; which public product a program's name stands for, as your AI placed it, sent only when that name holds nothing but the product's own and generic words; and, with or without an AI provider, the names of installed programs Vedette cannot place, or, for a known product whose version it cannot compare, that product's public name and the form of the version, sealed so that only the project's daily run can read them. Never your devices, addresses, users or installed versions. The box also downloads signed data files from the project's GitHub releases (the daily CVE records among them); those requests carry nothing from the box.

## Documentation

| | |
|---|---|
| [Cookbook](docs/cookbook/) | Step-by-step guides for everyday tasks |
| [Operations runbook](docs/RUNBOOK.md) | Install, update, roll back, back up, troubleshoot |
| [Container-only install](docs/INSTALL-CONTAINER.md) | No longer supported or tested; kept for those who already run it |
| [Product](docs/PRODUCT.md) · [Architecture](docs/ARCHITECTURE.md) · [Deployment](docs/DEPLOYMENT.md) | How Vedette is designed and built |
| [Changelog](CHANGELOG.md) · [Roadmap](docs/ROADMAP.md) · [Updates](docs/UPDATES.md) | What changed in each release, what 1.0 covers, how releases are signed and delivered |
| [Contributing](CONTRIBUTING.md) | Run it from source, tests, pull requests |
| [Security policy](SECURITY.md) | Report a vulnerability in Vedette privately |
| [Privacy](PRIVACY.md) · [Terms of use](TERMS.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) | What leaves the machine, your responsibilities, the licenses of what Vedette uses |

## License

Vedette's own code is licensed under [Apache-2.0](LICENSE); third-party components keep their own licenses ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)). It is provided as is, without warranty. Vedette is a security testing tool: scan only systems you own or are authorized to test ([TERMS.md](TERMS.md)).

*Vedette* (French): a mounted sentry posted ahead of an outpost to raise the alarm early. It watches and warns; it does not fight.
