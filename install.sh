#!/bin/sh
# Vedette installer for a fresh Ubuntu 24.04 / 26.04 or Debian 13 box. Run as root:
#
#   curl -fsSL https://github.com/KNT048/vedette/releases/download/v<version>/install.sh | sudo sh
#   sh install.sh [--network-handover] [--uninstall --yes [--keep-data]] [--test-artifacts DIR]
#   sh install.sh --proxy HOST:PORT [--proxy-user NAME [--proxy-password-file FILE]] [--proxy-ca FILE]
#      (a network that reaches the Internet only through a proxy; later it is changed in Settings > Internet access)
#
# What it does, in this order, and stops at the first thing it cannot do (a refusal in step 1 changes nothing):
#   1. preflight: OS, architecture, root, systemd, disk, ports 8443/8444/8765 and the syslog ports 514 and 6514, no other Vedette, a sane clock
#   1b. prints what Vedette does with the machine's network (read it before you go on; Ctrl-C stops here); the install is the
#      consent to it, recorded in $STATE/network-consent (the consent version, 2) just before the host package is installed
#   2. installs the packages Vedette needs that are MISSING (podman, chrony, netplan.io, nftables, ...) with apt, never upgrading
#      a package that is already there
#   3. downloads the vedette-host .deb of THIS release, checks its sha256 against the value written into this script by the
#      release job, keeps it as /var/lib/vedette-host/selfupdate/packages/vedette-host_<version>_<arch>.deb (vedette-host goes
#      back to it when a later self-update fails) and installs it (the package makes the users, folders and the unit); the
#      consent marker is written just before it
#   4. writes /etc/vedette/host.conf from the users' real ids and the network of the containers (chrony's own configuration is
#      left as it is)
#   5. the box's network is left exactly as it is: from now on Vedette manages it (Settings > Box network says what it can change on
#      this box); installing and updating change no network file (--network-handover is accepted and does nothing)
#   6. vedette-host -bootstrap: verifies the signed release (keys built into vedette-host, not into this script) and pulls
#      the signed images by digest; then starts vedette-host and core, waits until core is healthy and prints the address
#      and the one-time setup code
# Running it again repairs (also after a run that stopped half way) or upgrades the host package and changes nothing that is
# already right. --uninstall --yes puts the box back as it was and gives back the network files Vedette changed on its own, never
# removing the last network setting of a card (files a person restored in Box network stay as restored; the copies of what they
# replaced are saved in /var/backups/vedette-network-<UTC time>) (--keep-data keeps the data and the users, the SPAN card's settings and Vedette's network file;
# running this script again then installs its release over them, and refuses a release older than the one that last ran on them);
# a podman that holds anything
# that is not Vedette's stays with its storage, and so does any podman with --keep-data. Nothing is read from the environment.
#
# The three values below are filled by the release job and are empty in the repository: an empty value makes the
# customer path stop with a clear message, so a script that is not tied to a release can never install anything. A script that
# has them filled never installs test artifacts.
VEDETTE_VERSION=""
VEDETTE_DEB_SHA256_AMD64=""
VEDETTE_DEB_SHA256_ARM64=""
REPO_URL="https://github.com/KNT048/vedette"

set -eu
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
# One byte order for every tool: Ubuntu 26.04's uutils sort collates by the locale while its comm checks bytes, so under
# LANG=en_US.UTF-8 `sort | comm` failed on the accounts list (_apt, _chrony) and stopped every install and uninstall (#298).
LC_ALL=C
export LC_ALL
unset IFS

STATE=/var/lib/vedette-install
HOST_BIN=/usr/lib/vedette/vedette-host
HOST_STATE=/var/lib/vedette-host
UNIT_DIR=/etc/containers/systemd
NETWORK_FILE=$UNIT_DIR/vedette-int.network
MIRROR_FILE=/etc/containers/registries.conf.d/vedette-test-mirror.conf
REGISTRY_UNIT=vedette-testregistry
REGISTRY_ADDR=127.0.0.1:5077
CLOUD_FILE=/etc/cloud/cloud.cfg.d/99-vedette-network.cfg
SPAN_FILE=/etc/systemd/network/05-vedette-span.network
COMPANION_FILE=/etc/systemd/network/04-vedette-span-unmanaged.network
NM_FILE=/etc/NetworkManager/system-connections/vedette-span.nmconnection
NM_SPAN_KEEP=/etc/NetworkManager/conf.d/91-vedette-span.conf
UDEV_FILE=/etc/udev/rules.d/60-vedette-span.rules
IFUP_ROOT=/etc/network
HOST_HEADER="# Written by vedette-host. Do not edit: the host rewrites this file."
BACKUP_ROOT=/var/backups
NETPLAN_DIR=/etc/netplan
NETPLAN_RUN=/run/netplan
# the ZAP image vedette-host pulls when a box first runs a passive web scan (zap.baseline): ZAP_IMAGE of deploy/containers/pins.env
# without its tag (TestZapPinsAgree); --uninstall removes it by this digest and nothing else of ghcr.io/zaproxy
ZAP_IMAGE=ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af
# iptables: netavark 1.4 (Ubuntu 24.04) programs the firewall through it and fails with "No such file" without it (found by install-check)
# conntrack: vedette-host deletes the stale UDP conntrack entries of the published syslog port after core restarts
PACKAGES="ca-certificates curl podman chrony netplan.io nftables iptables iproute2 procps unattended-upgrades passwd conntrack"
OPTIONAL_PACKAGES="netavark aardvark-dns catatonit"
MIN_FREE_KB=6291456 # 6 GiB under /var/lib and /var/tmp: the images are about 1 GB, the data grows
CLOCK_FLOOR=1793491200 # 2026-11-01: a clock before this is not set

MODE=install
HANDOVER=
KEEP_DATA=
KEEP_PODMAN=
PM_LIMIT=
KEPT_MANUAL=
PODMAN_OURS=
PODMAN_IN_USE=
OTHERS=
RUNNING=
# where running_conmons reads the processes, and how long still_running waits for a conmon that is ending
PROC=/proc
CONMON_WAIT=10
APT_HISTORY=/var/log/apt/history.log
# the root of the osquery agent's files that remove_box_agent looks at ("" on a real box; a test's folder in the tests)
OSQ_ROOT=
HOST_STOPPED=
HP_STOPPED=
RELEASE=
SERVICES=
YES=
TEST_DIR=
ART=
TMP=
WANT=customer
# the proxy of --proxy; PROXY_URL (with the user and password, percent-encoded) goes to curl and apt in their environment only, never in
# an argument other users of the machine could read
PROXY=
PROXY_USER=
PROXY_PASSWORD_FILE=
PROXY_PASSWORD=
PROXY_CA=
PROXY_URL=
proxy_proved=
proxy_kept=
PROXY_BYPASS=localhost,127.0.0.1
tty_state=

say() { printf 'vedette-install: %s\n' "$*"; }
warn() { printf 'vedette-install: WARNING: %s\n' "$*" >&2; }
die() {
	printf 'vedette-install: ERROR: %s\n' "$*" >&2
	exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
	cat <<'EOF'
usage: install.sh [options]
  (no option)            install, or repair/upgrade an install made by this script
  --network-handover     no longer needed: Vedette manages the box's network from the install (accepted, does nothing)
  --uninstall --yes      remove Vedette and put the box back as it was; without --yes it only says what it would remove
  --keep-data            with --uninstall: keep /var/lib/vedette*, /etc/vedette and the users (the key and the database), podman, the SPAN card's settings and Vedette's network file
  --proxy HOST:PORT      the network reaches the Internet only through this HTTP proxy: used by the install and by Vedette from then on
                         (Settings > Internet access changes it); "none" removes it
  --proxy-user NAME      the proxy's user name; its password is asked for here, or read from the first line of --proxy-password-file
  --proxy-password-file FILE
  --proxy-ca FILE        the company's certificate authority (PEM), for a proxy that opens encrypted connections
  --test-artifacts DIR   TEST INSTALL from a folder made by `make install-artifacts`: not for customers
EOF
}

banner() {
	printf '\n'
	printf '#####################################################################\n'
	printf '#  TEST INSTALL - NOT FOR CUSTOMERS                                 #\n'
	printf '#  Signed with throwaway keys from %s\n' "$TEST_DIR"
	printf '#  The release keys and the published images are not used.          #\n'
	printf '#####################################################################\n\n'
}

cleanup() {
	rc=$?
	[ -z "$tty_state" ] || stty "$tty_state" </dev/tty 2>/dev/null || true
	if [ -n "$TEST_DIR" ]; then
		systemctl stop "$REGISTRY_UNIT.service" >/dev/null 2>&1 || true
		rm -f "$MIRROR_FILE"
	fi
	[ -z "$TMP" ] || rm -rf "$TMP"
	# a run that stopped vedette-host for the bootstrap and then failed leaves it running again, as it was, with the honeypot
	if [ "$rc" -ne 0 ] && [ -n "$HOST_STOPPED" ]; then
		systemctl start vedette-host.service >/dev/null 2>&1 || true
		[ -z "$HP_STOPPED" ] || systemctl start vedette-honeypot.service >/dev/null 2>&1 || true
	fi
	[ -e "$STATE/owner" ] || rm -rf "$STATE/art" # a refusal before the first change leaves nothing behind
	rmdir "$STATE" 2>/dev/null || true
	if [ "$rc" -ne 0 ] && [ "$MODE" = install ] && [ -d "$STATE" ]; then
		say "stopped before the end. Run the script again to repair, or --uninstall --yes to remove what was made."
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- arguments -------------------------------------------------------------------------------------------------------

while [ $# -gt 0 ]; do
	case $1 in
	--uninstall) MODE=uninstall ;;
	--yes) YES=1 ;;
	--keep-data) KEEP_DATA=1 ;;
	--network-handover) HANDOVER=1 ;;
	--proxy | --proxy-user | --proxy-password-file | --proxy-ca)
		[ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"
		case $1 in
		--proxy) PROXY=$2 ;;
		--proxy-user) PROXY_USER=$2 ;;
		--proxy-password-file) PROXY_PASSWORD_FILE=$2 ;;
		--proxy-ca) PROXY_CA=$2 ;;
		esac
		shift
		;;
	--test-artifacts)
		[ $# -ge 2 ] || die "--test-artifacts needs a folder"
		TEST_DIR=$2
		WANT='test'
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		die "unknown option: $1"
		;;
	esac
	shift
done
[ "$MODE" = uninstall ] || [ -z "$KEEP_DATA$YES" ] || die "--yes and --keep-data belong to --uninstall"
[ "$MODE" = install ] || [ -z "$PROXY$PROXY_USER$PROXY_PASSWORD_FILE$PROXY_CA" ] || die "--proxy belongs to the install"
[ -n "$PROXY" ] || [ -z "$PROXY_USER$PROXY_PASSWORD_FILE$PROXY_CA" ] || die "--proxy-user, --proxy-password-file and --proxy-ca belong to --proxy HOST:PORT"
[ "$MODE" = install ] || [ -z "$HANDOVER" ] || die "--network-handover belongs to the install"
[ -z "$TEST_DIR" ] || case $TEST_DIR in /*) ;; *) die "--test-artifacts needs an absolute path" ;; esac
[ -z "$TEST_DIR" ] || [ -z "$VEDETTE_VERSION" ] || die "this install.sh belongs to release $VEDETTE_VERSION and never installs test artifacts"

[ "$(id -u)" = 0 ] || die "run as root (sudo sh install.sh ...)"

# ---- small helpers ---------------------------------------------------------------------------------------------------

# kv <key> <file>: the value of KEY=value in a file this script's own build wrote; only a plain word is accepted
kv() {
	v=$(sed -n "s/^$1=//p" "$2" | head -n 1)
	printf '%s' "$v" | grep -Eq '^[A-Za-z0-9._,+-]*$' || die "$2: the value of $1 is not a plain word"
	printf '%s' "$v"
}

ip2int() (
	IFS=.
	# shellcheck disable=SC2086 # split on dots on purpose
	set -- $1
	echo $((($1 << 24) | ($2 << 16) | ($3 << 8) | $4))
)

# cidr_overlap a.b.c.d/n e.f.g.h/m: true when the two networks share an address
cidr_overlap() {
	_al=${1#*/}
	_bl=${2#*/}
	_l=$_al
	[ "$_bl" -ge "$_l" ] || _l=$_bl
	_mask=$(((0xFFFFFFFF << (32 - _l)) & 0xFFFFFFFF))
	[ $(($(ip2int "${1%/*}") & _mask)) -eq $(($(ip2int "${2%/*}") & _mask)) ]
}

port_listening() { ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"; }
# port_listening_any <port>: the same for TCP and UDP (the syslog port 514 is both; rootful podman publishes it for core)
port_listening_any() { ss -H -ltnu 2>/dev/null | awk '{print $5}' | grep -Eq "[:.]$1\$"; }

installed_pkg() { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | grep -qx installed; }

# host_version_ok <version>: the one name rule of a host package (host-api 6.14; release.ParseHostPackageName in Go, a test
# keeps the two the same): SemVer of at most 64 characters, no build metadata, and a prerelease of at most 32 characters made of
# dot-separated identifiers with no "-" inside, so that the Debian version (its first "-" turned into "~") is exact
host_version_ok() {
	case $1 in *[!0-9A-Za-z.-]* | '') return 1 ;; esac
	[ ${#1} -le 64 ] || return 1
	_pre=${1#*-}
	[ "$_pre" = "$1" ] || [ ${#_pre} -le 32 ] || return 1
	printf '%s\n' "$1" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z][0-9A-Za-z]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z][0-9A-Za-z]*))*)?'
}

# needrestart (Ubuntu) must only list, never restart a service behind the administrator's back
apt_run() {
	( # the proxy's variables end with the command: Vedette's own checks on this machine never use it
		if [ -n "${PROXY_URL:-}" ]; then # apt's own Acquire::http::Proxy, when there is one, wins over these
			http_proxy=$PROXY_URL https_proxy=$PROXY_URL no_proxy=$PROXY_BYPASS
			export http_proxy https_proxy no_proxy
		fi
		DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 apt-get -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confold -y -q "$@"
	)
}

# apt_sim <apt-get arguments>: the names apt would REMOVE for them, one per line
apt_sim() { apt-get -s -q "$@" 2>/dev/null | awk '/^(Remv|Purg) / {print $2}' | sort -u; } # a simulated purge prints Purg, not Remv

os_field() { sed -n "s/^$1=//p" /etc/os-release | head -n 1 | tr -d '"'; }

# add_line <file> <line>: append unless the exact line is there
add_line() {
	touch "$1"
	grep -qxF "$2" "$1" || printf '%s\n' "$2" >>"$1"
}

# ---- 1. preflight ----------------------------------------------------------------------------------------------------

# prepare_test: the test folder must be root's and closed, and is copied into the installer's own folder before anything is
# checked or used, so that nobody who can write the folder can change a file between the check and its use (L2 of review 1)
prepare_test() {
	[ -d "$TEST_DIR" ] || die "$TEST_DIR is not a folder"
	bad=$(find "$TEST_DIR" \( ! -user root -o -perm /022 -o -type l \) 2>/dev/null | head -n 1)
	[ -z "$bad" ] || die "$bad is not owned by root, is writable by group or others, or is a link. Copy the folder as root (rsync -a --chown=root:root, then chmod -R go-w) and run again."
	[ -d "$TEST_DIR/registry" ] || die "$TEST_DIR is not a folder made by make install-artifacts (no registry/)"
	ART=$STATE/art
	rm -rf "$ART"
	mkdir -m 0700 "$ART"
	for f in test-channel.env SHA256SUMS index.json index.json.minisig release-manifest.json release-manifest.json.minisig vedette-testchannel; do
		[ -f "$TEST_DIR/$f" ] || die "$TEST_DIR is not a folder made by make install-artifacts (no $f)"
		cp "$TEST_DIR/$f" "$ART/$f"
	done
	chmod 0755 "$ART/vedette-testchannel"
	RELEASE=$(kv VERSION "$ART/test-channel.env")
	SERVICES=$(kv SERVICES "$ART/test-channel.env")
	case $RELEASE in *-test.*) ;; *) die "the test release '$RELEASE' has no -test. prerelease: refusing (a test release must never look like a real one)" ;; esac
	host_version_ok "$RELEASE" || die "the test release '$RELEASE' cannot name a host package (SemVer, a prerelease of letters, digits and dots only): refusing"
	[ "$(kv ARCH "$ART/test-channel.env")" = "$ARCH" ] || die "the artifacts are for $(kv ARCH "$ART/test-channel.env"), this machine is $ARCH"
	[ -f "$TEST_DIR/vedette-host_${RELEASE}_${ARCH}.deb" ] || die "no vedette-host_${RELEASE}_${ARCH}.deb in $TEST_DIR"
	cp "$TEST_DIR/vedette-host_${RELEASE}_${ARCH}.deb" "$ART/"
	# the registry blobs are not copied (they are large); podman and vedette-host check every one of them against its digest
	(cd "$ART" && grep -v ' registry/' SHA256SUMS | sha256sum -c --quiet) || die "SHA256SUMS of $TEST_DIR does not match its files"
}

preflight() {
	rerun=
	say "preflight"
	[ "$(uname -s)" = Linux ] || die "Vedette installs only on Linux (Ubuntu 24.04, 26.04, Debian 13)"
	[ -r /etc/os-release ] || die "no /etc/os-release: cannot tell the OS; supported: Ubuntu 24.04, Ubuntu 26.04, Debian 13"
	id=$(os_field ID)
	ver=$(os_field VERSION_ID)
	case "$id:$ver" in
	ubuntu:24.04 | ubuntu:26.04 | debian:13) ;;
	*) die "unsupported OS '$id $ver'. Supported: Ubuntu 24.04, Ubuntu 26.04, Debian 13 (docs/DEPLOYMENT.md section 4). Nothing was changed." ;;
	esac
	have dpkg || die "dpkg is missing"
	ARCH=$(dpkg --print-architecture)
	case $ARCH in amd64 | arm64) ;; *) die "unsupported architecture '$ARCH' (amd64 and arm64 only)" ;; esac
	[ "$(cat /proc/1/comm 2>/dev/null)" = systemd ] && [ -d /run/systemd/system ] || die "systemd is not PID 1 on this machine (a plain container?); Vedette needs a real systemd host"
	for t in ss ip awk sed grep sha256sum getent find; do have "$t" || die "$t is missing; install it first (iproute2, coreutils, libc-bin, findutils)"; done
	now=$(date -u +%s)
	[ "$now" -ge "$CLOCK_FLOOR" ] || die "the clock says $(date -u +%F): it is not set. Fix the date (timedatectl set-time) and run again."
	if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo yes)" = no ]; then
		warn "the clock is not synchronised yet; chrony will do it, but certificates are checked against it"
	fi
	# the two channels never mix: a test mirror is removed wherever it is found, and no other configuration may redirect our registry
	if [ -e "$MIRROR_FILE" ]; then
		systemctl stop "$REGISTRY_UNIT.service" >/dev/null 2>&1 || true
		rm -f "$MIRROR_FILE"
		warn "removed a test mirror ($MIRROR_FILE) left behind by an earlier run"
	fi
	redirect=$(grep -rl 'knt048' /etc/containers/registries.conf /etc/containers/registries.conf.d 2>/dev/null | head -n 1 || true)
	[ -z "$redirect" ] || die "$redirect redirects or restricts ghcr.io/knt048, the registry of Vedette's images. Remove that first. Nothing was changed."
	mkdir -p "$STATE"
	chmod 0700 "$STATE"
	# a keep-network marker is written only by an --uninstall --keep-data that is about to remove the package: one found here is stale
	rm -f "$STATE/keep-network"
	free=$(df -Pk "$STATE" | awk 'NR==2 {print $4}')
	[ "${free:-0}" -ge "$MIN_FREE_KB" ] || die "less than 6 GiB free under /var ($((free / 1024)) MiB): free some space and run again"
	mem=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
	[ "${mem:-0}" -ge 3600000 ] || warn "only $((mem / 1024)) MiB of memory: the minimum is 4 GiB (8 GiB recommended)"
	if [ -s "$STATE/owner" ]; then
		# our own marker: a run that stopped half way, or a finished install: repair or upgrade it, in the same channel
		rerun=1
		have_channel=$(kv channel "$STATE/owner")
		[ "$have_channel" = "$WANT" ] || die "this box has a $have_channel install of Vedette, and this is the $WANT channel. Run sh install.sh --uninstall --yes (from the $have_channel channel) first. Nothing was changed."
	else
		# podman reserves the published ports for core (8444 and 8765 on 127.0.0.1): one held by another program stops core starting
		for p in 8443 8444 8765; do
			! port_listening "$p" || die "port $p is already in use by another program (ss -ltnp). Vedette needs 8443 (interface), 8444 (sensor link) and 8765 (MCP server, this machine only)."
		done
		# syslog: podman reserves 514 (udp+tcp) and 6514 (tcp, TLS) for core; rsyslog's imudp/imtcp usually holds them, and core
		# (and 8443 with it) would not start
		for p in 514 6514; do
			! port_listening_any "$p" || die "port $p is already in use by another program (ss -lntup). Vedette needs 514 (syslog, udp and tcp) and 6514 (syslog over TLS, tcp): stop rsyslog's network input (imudp, imtcp) or the other syslog service and run this again."
		done
		if [ -e /etc/vedette/host.conf ] || installed_pkg vedette-host || getent passwd vedette >/dev/null; then
			die "another Vedette install is here (host.conf, the package or the user vedette) that this script did not make. Remove it first (docs/RUNBOOK.md) or use --uninstall from the script that made it."
		fi
		if have podman && podman ps -a --format '{{.Names}}' 2>/dev/null | grep -Eq '^vedette-'; then
			die "containers named vedette-* exist already; refusing to mix with them"
		fi
		if have docker && docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Eq '^vedette'; then
			die "a Docker container named vedette* exists (a container-only Vedette?); refusing to mix with it"
		fi
	fi
	if [ -n "$TEST_DIR" ]; then
		prepare_test
		banner
	else
		[ -n "$VEDETTE_VERSION" ] || die "this install.sh is not tied to a release: its version and package checksum are empty. Download install.sh from a Vedette release page (${REPO_URL}/releases). Nothing was changed."
		case $VEDETTE_VERSION in *-test.*) die "release $VEDETTE_VERSION has a -test. prerelease: that is a test version, never a release" ;; esac
		host_version_ok "$VEDETTE_VERSION" || die "release '$VEDETTE_VERSION' cannot name a host package (SemVer, a prerelease of letters, digits and dots only). Nothing was changed."
		RELEASE=$VEDETTE_VERSION
		case $ARCH in amd64) DEB_SUM=$VEDETTE_DEB_SHA256_AMD64 ;; arm64) DEB_SUM=$VEDETTE_DEB_SHA256_ARM64 ;; esac
		printf '%s' "$DEB_SUM" | grep -Eq '^[0-9a-f]{64}$' || die "this install.sh has no package checksum for $ARCH. Nothing was changed."
	fi
	kept_release_ok "$RELEASE"
	# a self-update of vedette-host under way owns the package until it ends: installing over it would race its applier
	if [ -e "$HOST_STATE/selfupdate/journal.json" ]; then
		die "a self-update of vedette-host is under way or stopped half way ($HOST_STATE/selfupdate/journal.json): wait for it to end, or follow docs/RUNBOOK.md if it does not. Nothing was changed."
	fi
	case $(systemctl is-active vedette-host-upgrade.service 2>/dev/null || true) in
	inactive | failed | unknown | '') ;;
	*) die "a self-update of vedette-host is running (vedette-host-upgrade.service): wait for it to end. Nothing was changed." ;;
	esac
	# the last step before the first change: from here on a re-run repairs instead of refusing (H1 of review 1)
	[ -s "$STATE/owner" ] || printf 'channel=%s\n' "$WANT" >"$STATE/owner"
	if [ -n "$rerun" ]; then
		# a re-run does not check the ports: Vedette itself may hold them (the check above is for a fresh box only)
		say "ok: $id $ver $ARCH, $((free / 1048576)) GiB free, re-run of an earlier install (ports 8443, 8444, 8765, 514 and 6514 not checked)"
	else
		say "ok: $id $ver $ARCH, $((free / 1048576)) GiB free, ports 8443, 8444, 8765, 514 and 6514 free"
	fi
}

# ---- 2. packages -----------------------------------------------------------------------------------------------------

# record_new_packages <apt-get arguments>: every package (dependencies too) apt would newly install for them, before it does.
# A dependency that another installed package merely Recommends is never found by autoremove; this list lets --uninstall look
# at it again (purging it only when nothing else depends on it).
record_new_packages() {
	# only NEW packages: an upgrade of an installed one is "Inst name [old-version] (new ...)" and is not ours to remove (N1)
	apt-get -s -q "$@" 2>/dev/null | awk '/^Inst / && $3 !~ /^\[/ {print $2}' | while read -r p; do add_line "$STATE/installed-by-us" "$p"; done
	touch "$STATE/installed-by-us"
}

snapshot_accounts() {
	getent passwd | cut -d: -f1 | sort >"$TMP/passwd.before"
	getent group | cut -d: -f1 | sort >"$TMP/group.before"
}

# record_accounts: the system accounts the scripts of the packages of this run made (a purge keeps accounts)
record_accounts() {
	getent passwd | cut -d: -f1 | sort | comm -13 "$TMP/passwd.before" - >>"$STATE/added-users"
	getent group | cut -d: -f1 | sort | comm -13 "$TMP/group.before" - >>"$STATE/added-groups"
	for f in added-users added-groups; do
		touch "$STATE/$f"
		sort -u -o "$STATE/$f" "$STATE/$f"
	done
}

install_packages() {
	say "installing the missing packages (apt)"
	# apt-get update succeeds with a warning when no mirror answers; the packages are then missing and that is what is said
	rc=0
	apt_run update >/dev/null 2>"$TMP/apt.err" || rc=$?
	cat "$TMP/apt.err" >&2
	[ "$rc" -eq 0 ] || die "apt-get update failed: is the box online and are its apt sources reachable? $(apt_hint "$TMP/apt.err")"
	pkgs=$PACKAGES
	for p in $OPTIONAL_PACKAGES; do
		if apt-cache policy "$p" 2>/dev/null | grep -q 'Candidate: [^(]'; then pkgs="$pkgs $p"; else warn "package $p is not available here; skipped"; fi
	done
	# only what is missing: a package that is already installed is not upgraded, not re-marked and not recorded (H2, M2)
	missing=
	for p in $pkgs; do installed_pkg "$p" || missing="$missing $p"; done
	if [ -n "$missing" ]; then
		# shellcheck disable=SC2086 # package names, one word each
		remv=$(apt_sim install --no-upgrade --no-install-recommends $missing)
		for r in $remv; do
			[ "$r" = systemd-timesyncd ] || die "installing $missing would remove the package $r; refusing (nothing was changed)"
		done
		# recorded BEFORE apt runs, so a failure in the middle is still undone by --uninstall
		for p in $missing; do add_line "$STATE/asked-packages" "$p"; done
		for r in $remv; do add_line "$STATE/removed-packages" "$r"; done
		# shellcheck disable=SC2086 # package names, one word each
		record_new_packages install --no-upgrade --no-install-recommends $missing
		snapshot_accounts
		# shellcheck disable=SC2086 # package names, one word each
		apt_run install --no-upgrade --no-install-recommends $missing >/dev/null || die "apt-get install failed (apt output above); run again after fixing it. $(apt_hint "$TMP/apt.err")"
		record_accounts
	else
		say "every package it needs is already installed; nothing was installed or upgraded"
	fi
	check_proxy
	touch "$STATE/asked-packages" "$STATE/removed-packages"
	podman_ver=$(podman --version | awk '{print $3}')
	[ "$(printf '4.8\n%s\n' "${podman_ver%%-*}" | sort -V | head -n 1)" = 4.8 ] || die "podman $podman_ver is older than 4.8 (Quadlet ContainersConfModule=)"
	say "podman $podman_ver"
	# effect, not exit code of apt: the tool vedette-host runs after core restarts answers
	/usr/sbin/conntrack --version >/dev/null 2>&1 || die "conntrack is not usable at /usr/sbin/conntrack after the install"
}

# save_runtime_state: what netavark changes on the host when the first container network comes up, written down before it does
save_runtime_state() {
	[ ! -e "$STATE/runtime-saved" ] || return 0
	cat /proc/sys/net/ipv4/ip_forward >"$STATE/ip_forward.orig" 2>/dev/null || true
	cat /proc/sys/net/ipv6/conf/all/forwarding >"$STATE/ip6_forward.orig" 2>/dev/null || true
	if have nft; then nft list tables >"$STATE/nft.before" 2>/dev/null || : >"$STATE/nft.before"; fi
	: >"$STATE/runtime-saved"
}

# ---- 3. the package --------------------------------------------------------------------------------------------------

# web <curl arguments>: curl over https, through the proxy when there is one
web() {
	( # the proxy's variables end with the command
		set -- --proto '=https' --tlsv1.2 "$@"
		if [ -n "$PROXY_URL" ]; then
			https_proxy=$PROXY_URL no_proxy=$PROXY_BYPASS
			export https_proxy no_proxy
			if [ -n "$PROXY_CA" ]; then # beside the system's authorities, not instead of them
				cat /etc/ssl/certs/ca-certificates.crt "$PROXY_CA" >"$TMP/ca.pem" || exit 77
				set -- --cacert "$TMP/ca.pem" "$@"
			fi
		fi
		curl "$@"
	)
}

# proxy_hint <curl exit code> <curl's messages> [<the proxy's answer>]: what to do about a download that failed
proxy_hint() {
	if [ -n "$PROXY_URL" ]; then
		if grep -q ' 407' "$2"; then
			schemes=$(sed -n 's/^[Pp]roxy-[Aa]uthenticate: *\([A-Za-z]*\).*/\1/p' "${3:-/dev/null}" | sort -u)
			if [ -n "$schemes" ] && ! printf '%s\n' "$schemes" | grep -qix basic; then
				# shellcheck disable=SC2086,SC2116 # one word each, on one line
				echo "The proxy accepts only $(echo $schemes) sign-in, and Vedette signs in with a user name and password (Basic): ask its administrator to let this box through without signing in."
			elif [ -z "$PROXY_USER" ]; then
				echo "The proxy asks for a user name and password: add --proxy-user NAME."
			else
				echo "The proxy did not accept the user name and password: check --proxy-user and its password."
			fi
		elif grep -q ' 403' "$2"; then
			echo "The proxy does not let this box reach that site: ask its administrator to allow it."
		elif grep -Eq 'response (404|5[0-9][0-9])' "$2"; then
			echo "The proxy could not reach that site."
		else
			case $1 in
			5) echo "The proxy's name in --proxy $PROXY could not be resolved: check it, or give the proxy's IP address." ;;
			7 | 28) echo "The proxy $PROXY does not answer: check its address and port." ;;
			60) if [ -n "$PROXY_CA" ]; then
				echo "The proxy opens encrypted connections, and the certificate authority in $PROXY_CA did not sign what it shows: check the file."
			else
				echo "The proxy opens encrypted connections with a certificate this box does not trust: give the company's certificate authority with --proxy-ca FILE."
			fi ;;
			1 | 52 | 56 | 97) echo "$PROXY answers, but not as an HTTP proxy: check its address and port." ;;
			esac
		fi
		return 0
	fi
	case $1 in 5 | 6 | 7 | 28 | 35) ;; *) return 0 ;; esac
	printf 'If this network reaches the Internet only through a proxy, run again with --proxy HOST:PORT.'
	# the proxy the administrator gave apt, without its password, is the likely one
	p=$(apt-config dump --format '%v%n' Acquire::https::Proxy Acquire::http::Proxy 2>/dev/null | sed -n 's|^http://||p' | sed 's|^.*@||; s|/.*$||' | head -n 1)
	case $p in '' | *[!A-Za-z0-9.:-]*) ;; *) printf ' apt on this box uses the proxy %s.' "$p" ;; esac
	echo
}

# apt_hint <apt's messages>: the same for apt, which reports a mirror it cannot reach in words of its own
apt_hint() {
	if grep -Eq ' 40[37] ' "$1"; then
		proxy_hint 56 "$1"
	elif grep -Eqi 'certificate' "$1" && [ -n "$PROXY_CA" ]; then
		echo "This box's apt sources use https and the proxy opens it: add the company's certificate authority to the system (a .crt file in /usr/local/share/ca-certificates, then update-ca-certificates) and run again."
	elif grep -Eqi 'could not connect|unable to connect|cannot initiate the connection|could not resolve|temporary failure resolving|timed out' "$1"; then
		proxy_hint 7 /dev/null
	fi
}

# check_proxy: the way to the Internet is tried once, before anything is changed, because apt waits for minutes before it gives up. A
# proxy that does not work stops the install; without a proxy it is only said (apt may have a mirror inside the network). A box without
# curl gets here again when apt has installed it.
check_proxy() {
	[ -z "$proxy_proved" ] && have curl || return 0
	proxy_proved=1
	rc=0
	web -sS -o /dev/null -D "$TMP/proxy.head" --connect-timeout 15 --max-time 45 https://github.com/ 2>"$TMP/proxy.err" || rc=$?
	[ "$rc" -ne 0 ] || return 0
	sed 1q "$TMP/proxy.err" >&2
	if [ -n "$PROXY_URL" ]; then die "cannot reach https://github.com through the proxy. $(proxy_hint "$rc" "$TMP/proxy.err" "$TMP/proxy.head")"; fi
	warn "https://github.com does not answer this machine. $(proxy_hint "$rc" "$TMP/proxy.err")"
}

# urlencode: standard input, byte by byte
urlencode() { od -An -v -tx1 | tr -d ' \n' | sed 's/../%&/g'; }

# kept_proxy: a box that has a proxy already (a repair, an update, a reinstall over kept data) uses it for this run too
kept_proxy() {
	PROXY_URL=$(sed -n 's/^https_proxy="\(http:[^"]*\)"$/\1/p' "$HOST_STATE/proxy.env" 2>/dev/null | head -n 1)
	[ -n "$PROXY_URL" ] || return 0
	proxy_kept=1
	kept=$(sed -n 's/^no_proxy="\([^"]*\)"$/\1/p' "$HOST_STATE/proxy.env" | head -n 1)
	PROXY_BYPASS=${kept:-$PROXY_BYPASS} # Settings > Internet access, "Reached directly"
	PROXY=${PROXY_URL#http://}
	case $PROXY in *@*) PROXY_USER=kept PROXY=${PROXY##*@} ;; esac
	[ ! -s "$HOST_STATE/proxy-ca/proxy.pem" ] || PROXY_CA=$HOST_STATE/proxy-ca/proxy.pem
	say "using the proxy this box has, $PROXY, for the downloads (another one: --proxy HOST:PORT; none: --proxy none)"
}

# read_proxy: checks what --proxy gave and asks for the password
read_proxy() {
	[ -n "$PROXY" ] || { kept_proxy; return 0; }
	[ "$PROXY" != none ] || { [ -z "$PROXY_USER$PROXY_PASSWORD_FILE$PROXY_CA" ] || die "--proxy none takes no other proxy option"; return 0; }
	PROXY=${PROXY#http://}
	PROXY=${PROXY%/}
	case $PROXY in
	*@*) die "leave the user name and password out of --proxy (they would stay in the shell's history and in sudo's log): use --proxy-user NAME" ;;
	https://* | socks*://*) die "--proxy takes an HTTP proxy as HOST:PORT" ;;
	*[!A-Za-z0-9.:_\[\]-]* | *: | :*) die "--proxy is the proxy's name or address with its port, for example proxy.example.com:3128" ;;
	*:*) ;;
	*) die "--proxy needs the port too, for example $PROXY:3128" ;;
	esac
	if [ -n "$PROXY_CA" ]; then
		grep -qs 'BEGIN CERTIFICATE' "$PROXY_CA" || die "--proxy-ca: $PROXY_CA is not a certificate in PEM form"
	fi
	if [ -n "$PROXY_USER" ]; then
		if [ -n "$PROXY_PASSWORD_FILE" ]; then
			[ -r "$PROXY_PASSWORD_FILE" ] || die "--proxy-password-file: cannot read $PROXY_PASSWORD_FILE"
			IFS= read -r PROXY_PASSWORD <"$PROXY_PASSWORD_FILE" || [ -n "$PROXY_PASSWORD" ] || die "--proxy-password-file: the file is empty"
		elif (: </dev/tty) 2>/dev/null; then # not standard input: that is this script under curl | sh
			printf 'vedette-install: password of %s at the proxy: ' "$PROXY_USER" >/dev/tty
			tty_state=$(stty -g </dev/tty) # cleanup puts it back when the question is interrupted
			stty -echo </dev/tty
			IFS= read -r PROXY_PASSWORD </dev/tty || PROXY_PASSWORD=
			stty "$tty_state" </dev/tty
			tty_state=
			printf '\n' >/dev/tty
		else
			die "there is no terminal to ask for the proxy password: put it in a file only root reads and add --proxy-password-file FILE"
		fi
		PROXY_URL="http://$(printf '%s' "$PROXY_USER" | urlencode):$(printf '%s' "$PROXY_PASSWORD" | urlencode)@$PROXY"
	else
		[ -z "$PROXY_PASSWORD_FILE" ] || die "--proxy-password-file belongs to --proxy-user NAME"
		PROXY_URL="http://$PROXY"
	fi
	say "using the proxy $PROXY for the downloads"
}

# store_proxy: vedette-host keeps the proxy for the images, the updates and Vedette's own data (Settings > Internet access)
store_proxy() {
	[ -n "$PROXY" ] && [ -z "$proxy_kept" ] || return 0
	{
		printf '%s\n%s\n%s\n' "$PROXY" "$PROXY_USER" "$PROXY_PASSWORD"
		[ -z "$PROXY_CA" ] || cat "$PROXY_CA"
	} | "$HOST_BIN" -set-proxy || die "vedette-host did not take the proxy (its message is above)"
	systemctl daemon-reload
}

fetch() { # fetch <url> <file> <max bytes>
	rc=0
	web -fsSL --retry 3 --connect-timeout 20 --max-time 900 --max-filesize "$3" -o "$2" "$1" 2>"$TMP/fetch.err" || rc=$?
	[ "$rc" -ne 0 ] || return 0
	cat "$TMP/fetch.err" >&2
	die "download failed: $1. $(proxy_hint "$rc" "$TMP/fetch.err")"
}

install_deb() {
	if [ -n "$TEST_DIR" ]; then
		DEB=$ART/vedette-host_${RELEASE}_${ARCH}.deb
		DOCS=$ART
	else
		RELEASE=$VEDETTE_VERSION
		SERVICES=
		DEB=$TMP/vedette-host.deb
		DOCS=$TMP
		say "downloading vedette-host $RELEASE ($ARCH)"
		fetch "$REPO_URL/releases/download/v$RELEASE/vedette-host_${RELEASE}_${ARCH}.deb" "$DEB" 209715200
		got=$(sha256sum "$DEB" | awk '{print $1}')
		[ "$got" = "$DEB_SUM" ] || die "the package checksum is $got, this script expects $DEB_SUM: refusing to install it"
	fi
	[ -s "$DEB" ] || die "no package at $DEB"
	# dpkg writes a SemVer prerelease with a tilde (0.1.0-beta.1 is 0.1.0~beta.1); the asset keeps the SemVer name. Exact, because
	# host_version_ok (preflight) refused a "-" inside the prerelease.
	debver=$(printf '%s' "$RELEASE" | sed 's/-/~/')
	[ "$(dpkg-deb -f "$DEB" Package)" = vedette-host ] && [ "$(dpkg-deb -f "$DEB" Version)" = "$debver" ] || die "$DEB is not vedette-host $RELEASE"
	# the package adds one containers: line to /etc/subuid and /etc/subgid when there is none: note whether it was ours (M5)
	for f in subuid subgid; do
		if [ ! -e "$STATE/$f-seen" ]; then
			: >"$STATE/$f-seen"
			if ! grep -q '^containers:' "/etc/$f" 2>/dev/null; then
				: >"$STATE/$f-added"
				[ -e "/etc/$f" ] || : >"$STATE/$f-absent"
			fi
		fi
	done
	installed_pkg vedette-host || add_line "$STATE/asked-packages" vedette-host
	record_new_packages install --no-install-recommends "$DEB"
	snapshot_accounts
	before=$(host_pkg_state)
	keep_package
	record_network_consent
	say "installing vedette-host $RELEASE"
	if ! apt_run install --no-install-recommends "$DEB" >/dev/null; then
		# a kept file of a version that is not installed is no way back: take it out again when this run put it there
		if [ -n "$KEPT_WROTE" ] && [ "$(host_pkg_state)" != "$debver|installed" ]; then rm -f "$KEPT"; fi
		die "installing the package failed (its message is above)"
	fi
	record_accounts
	[ -x "$HOST_BIN" ] || die "$HOST_BIN is missing after the install"
	[ "$("$HOST_BIN" -version)" = "$RELEASE" ] || die "vedette-host reports $("$HOST_BIN" -version), expected $RELEASE"
	for u in vedette vedette-sensor; do getent passwd "$u" >/dev/null || die "the package did not make the user $u"; done
	kept_ok || die "$KEPT is not the package just installed (0600 root, same sha256) after the install"
	# the same version was installed already, so apt changed nothing and postinst restarted nobody: a running host that has not
	# recorded this package (versions.json gone or naming another one) adopts it only at a start, so it gets one now. A host that
	# is not running starts later (start_and_wait) and adopts it then.
	if [ "$before" = "$debver|installed" ] && ! grep -qs "$DEB_GOT" "$HOST_STATE/selfupdate/versions.json"; then
		systemctl try-restart vedette-host.service || die "vedette-host did not restart (journalctl -u vedette-host)"
	fi
}

# host_pkg_state: <Debian version>|<status> of vedette-host, empty when dpkg does not know it
host_pkg_state() { dpkg-query -W -f='${Version}|${db:Status-Status}' vedette-host 2>/dev/null || true; }

# keep_package (host-api 6.14 adopting the first package): the verified .deb is kept as
# selfupdate/packages/vedette-host_<SemVer>_<arch>.deb, the name of the release asset and of host.files[].name (never Debian's "~"),
# so that vedette-host can go back to this version when a later self-update fails. It goes there BEFORE apt installs it: on an
# upgrade the package's postinst restarts vedette-host inside that apt run, and the host adopts the file when it starts (a first
# install starts it later, in start_and_wait). Every install, repair and upgrade puts it there again when it is not already right.
keep_package() {
	KEPT=$HOST_STATE/selfupdate/packages/vedette-host_${RELEASE}_${ARCH}.deb
	KEPT_WROTE=
	DEB_GOT=$(sha256sum "$DEB" | awk '{print $1}')
	kept_ok && return 0
	install -d -m 0700 -o root -g root "$HOST_STATE" "$HOST_STATE/selfupdate" "$HOST_STATE/selfupdate/packages"
	# a temporary name, on disk before the rename, and the rename on disk too (spec 6.14): a power cut leaves the old file or the
	# whole new one, never a short one under the kept name
	rm -f "$KEPT.new"
	if ! { install -m 0600 -o root -g root "$DEB" "$KEPT.new" && sync -- "$KEPT.new"; }; then
		rm -f "$KEPT.new"
		die "could not copy the package to $KEPT (disk full?)"
	fi
	mv -fT "$KEPT.new" "$KEPT"
	sync -- "$(dirname "$KEPT")"
	KEPT_WROTE=1
	kept_ok || die "could not keep the package at $KEPT"
}

# kept_ok: the kept package is a plain file, 0600 root, with the sha256 of the package being installed
kept_ok() {
	[ -f "$KEPT" ] && [ ! -L "$KEPT" ] && [ "$(stat -c '%a %u' "$KEPT")" = "600 0" ] && [ "$(sha256sum "$KEPT" | awk '{print $1}')" = "$DEB_GOT" ]
}

# ---- 4. host.conf, chrony, the container network ---------------------------------------------------------------------

write_host_conf() {
	core_uid=$(getent passwd vedette | cut -d: -f3)
	core_gid=$(getent group vedette | cut -d: -f3)
	sensor_uid=$(getent passwd vedette-sensor | cut -d: -f3)
	sensor_gid=$(getent group vedette-sensor | cut -d: -f3)
	for n in "$core_uid" "$core_gid" "$sensor_uid" "$sensor_gid"; do
		printf '%s' "$n" | grep -Eq '^[1-9][0-9]*$' || die "an id of the vedette users is not a plain number: '$n'"
	done
	cat >"$TMP/host.conf" <<EOF
# Written by install.sh from the ids of the users the package made. Do not edit: run install.sh again.
core_uid = $core_uid
core_gid = $core_gid
socket_gid = $core_gid
sensor_uid = $sensor_uid
sensor_gid = $sensor_gid
core_unit = vedette-core.service
socket = /run/vedette/host.sock
core_data = /var/lib/vedette
EOF
	if [ -f /etc/vedette/host.conf ] && cmp -s "$TMP/host.conf" /etc/vedette/host.conf; then
		say "host.conf is already right"
	else
		install -m 0644 -o root -g root "$TMP/host.conf" /etc/vedette/host.conf.new
		mv -f /etc/vedette/host.conf.new /etc/vedette/host.conf
		say "wrote /etc/vedette/host.conf"
	fi
}

# chrony: its configuration is the distribution's (a default file already lists /etc/chrony/sources.d, where vedette-host writes
# vedette.sources when an NTP server is set in Box network) and is never rewritten or restarted here (M1 of review 1). This only checks.
check_chrony() {
	if ! systemctl is-active --quiet chrony.service 2>/dev/null; then
		warn "chrony is installed but not running; the clock is not kept in step (systemctl status chrony)"
		return 0
	fi
	n=0
	until [ "$(chronyc -n -c sources 2>/dev/null | wc -l)" -gt 0 ] || [ "$n" -ge 15 ]; do
		sleep 1
		n=$((n + 1))
	done
	if [ "$(chronyc -n -c sources 2>/dev/null | wc -l)" -gt 0 ]; then
		say "chrony has time sources (its own configuration, unchanged)"
	else
		warn "chrony lists no time source: the clock may not synchronise (chronyc sources). Its configuration was left as it is."
	fi
}

# gather_used <skip cidr> <skip address cidr>: every IPv4 network this box knows (routes, addresses, podman and docker networks), but our own
gather_used() {
	{
		ip -4 -o route show 2>/dev/null | awk '$1 ~ /^[0-9.]+\/[0-9]+$/ {print $1}'
		ip -4 -o addr show 2>/dev/null | awk '{print $4}'
		for c in podman docker; do
			have "$c" || continue
			ids=$($c network ls -q 2>/dev/null || true)
			[ -z "$ids" ] || {
				# shellcheck disable=SC2086 # network ids, one word each
				if [ "$c" = podman ]; then $c network inspect --format '{{range .Subnets}}{{.Subnet}} {{end}}' $ids; else $c network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' $ids; fi 2>/dev/null | tr ' ' '\n'
			}
		done
	} | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' | grep -vxF -e "$1" -e "$2" >"$TMP/used" || true
}

clash_with_used() { # clash_with_used <cidr>: the first used network that overlaps it
	while read -r u; do
		if cidr_overlap "$1" "$u"; then
			printf '%s' "$u"
			return 0
		fi
	done <"$TMP/used"
	return 1
}

pick_subnet() {
	if [ -e "$NETWORK_FILE" ]; then
		# an existing file is kept (a re-run changes nothing), but it is checked again: a network that appeared since may clash (L3)
		cur=$(sed -n 's/^Subnet=//p' "$NETWORK_FILE" | head -n 1)
		printf '%s' "$cur" | grep -Eq '^172\.30\.[0-9]{1,3}\.0/24$' || die "$NETWORK_FILE has an unexpected Subnet '$cur'"
		gather_used "$cur" "${cur%.0/24}.1/24"
		if clash=$(clash_with_used "$cur"); then
			die "the network of the containers ($cur, $NETWORK_FILE) clashes with $clash, which this box uses. Run --uninstall --yes and install again, or free that network."
		fi
		return 0
	fi
	gather_used none none
	i=77
	while [ "$i" -le 254 ]; do
		clash_with_used "172.30.$i.0/24" >/dev/null || break
		i=$((i + 1))
	done
	[ "$i" -le 254 ] || die "no free 172.30.x.0/24 network for the containers: every one clashes with a route or a container network"
	SUBNET=172.30.$i.0/24
	GATEWAY=172.30.$i.1
	cat >"$TMP/network" <<EOF
[Network]
NetworkName=vedette-int
Subnet=$SUBNET
Gateway=$GATEWAY
# The bridge has a fixed name so that vedette-host can bind its DOCKER-USER rules to it. PodmanArgs= is the key every supported Podman
# knows (4.9 on Ubuntu 24.04, 5.x on 26.04 and Debian 13); InterfaceName= is only in Podman 5.7 and newer.
PodmanArgs=--interface-name=vedette0
# Picked by install.sh so that it clashes with no route or container network of this box (docs/DEPLOYMENT.md 6.1)
EOF
	install -m 0644 -o root -g root "$TMP/network" "$NETWORK_FILE"
	say "container network vedette-int: $SUBNET"
}

# ---- 5. the network: left as it is ---------------------------------------------------------------------------------

# network_consent says what Vedette does with the machine's network, before anything is changed. It does not wait for an answer
# (curl | sh has no keyboard): reading it and pressing Ctrl-C stops the install, and the install is the consent. The marker the host
# reads (record_network_consent) is written later, just before the host package is installed.
network_consent() {
	say "network: what Vedette does with this machine's network (press Ctrl-C now to stop; nothing has been changed yet)"
	say "  1. From this install until you uninstall it, Vedette manages this machine's network. Installing and updating change nothing in it."
	say "  2. On setups Vedette can change (Box network says which), change it in Settings > Box network: an address change goes back by itself unless you confirm it."
	say "  3. Vedette keeps the SPAN card you choose set up and puts its settings back if something removes them."
	say "  4. sh install.sh --uninstall --yes puts back the network files Vedette changed on its own; files you restore in Box network stay as restored, and the copies of what they replaced are saved in /var/backups. --keep-data keeps Vedette in charge."
	say "  5. Use a dedicated machine: Vedette never touches a card with a bridge, VM, container network, VPN or bond, or your SSH settings."
}

# record_network_consent leaves the marker vedette-host reads at its first start: the version of what the person read above (an
# older installer left the file empty, which the host reads as version 1).
record_network_consent() {
	printf '2\n' >"$STATE/network-consent.new"
	mv -f "$STATE/network-consent.new" "$STATE/network-consent"
}

# network_note: the install leaves the box's network as it is; an old flag only gets a line.
network_note() {
	if [ -n "$HANDOVER" ]; then say "--network-handover is no longer needed: Vedette manages the network from the install."; fi
}

# drop_span removes the SPAN file vedette-host writes on a box whose network was not handed over (net.span); a symlink there is
# not the host's and stays. span_dropped says whether it went, span_card is the card it applies to: the Name= of format 0, or for
# format 1 the card that holds its MACAddress= or PermanentMACAddress= now (span_card_by_mac), else the name the file was written for.
drop_span() {
	span_dropped=
	span_card=
	if [ -f "$SPAN_FILE" ] && [ ! -L "$SPAN_FILE" ]; then
		span_card=$(sed -n 's/^Name=\([A-Za-z0-9][A-Za-z0-9_.@-]\{0,14\}\)$/\1/p' "$SPAN_FILE" | head -n 1)
		if [ -z "$span_card" ]; then
			span_mac=$(sed -n 's/^\(Permanent\)\{0,1\}MACAddress=\([0-9a-f][0-9a-f]\(:[0-9a-f][0-9a-f]\)\{5\}\)$/\2/p' "$SPAN_FILE" | head -n 1)
			span_card=$(span_card_by_mac "$span_mac")
			[ -n "$span_card" ] || span_card=$(sed -n 's/^# The SPAN port (\([A-Za-z0-9][A-Za-z0-9_.@-]\{0,14\}\) when written).*$/\1/p' "$SPAN_FILE" | head -n 1)
		fi
		rm -f "$SPAN_FILE"
		span_dropped=1
	fi
}

# span_card_by_mac prints the one physical card whose address is $1 (the burned-in address of a card is its address unless something
# changed it); nothing when none or several are.
span_card_by_mac() {
	[ -n "$1" ] || return 0
	found=
	for d in "${SYS_NET:-/sys/class/net}"/*; do
		[ -e "$d/device" ] || continue
		if [ "$(cat "$d/address" 2>/dev/null)" = "$1" ]; then
			[ -z "$found" ] || return 0
			found=${d##*/}
		fi
	done
	printf '%s' "$found"
}

# own_file_header: file $1 is a plain file (no link) whose first line is $2, or, with $3 set, starts with $2
own_file_header() {
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	first=$(head -n 1 "$1" 2>/dev/null || true)
	case $first in
	"$2"*) [ -n "${3:-}" ] || [ "$first" = "$2" ] ;;
	*) return 1 ;;
	esac
}

# release_network_files is the uninstall of a box whose host package is already gone (an earlier --uninstall --keep-data left the
# SPAN card's settings and, on an ifupdown box, the commented-out stanzas): what the package's release does by itself, by shell.
# It strips the host's marker from the stanzas of /etc/network/interfaces and interfaces.d (same mode and owner, a temp file in
# /etc/network, then a rename; plain files only) and removes the host's own files, each only when it carries the host's header.
# released lists what it did.
release_network_files() {
	released=
	given_back=
	revert_trial
	for f in "$IFUP_ROOT/interfaces" "$IFUP_ROOT/interfaces.d"/*; do
		{ [ -f "$f" ] && [ ! -L "$f" ]; } || continue
		grep -q '^#vedette-taken# ' "$f" 2>/dev/null || continue
		t=$(mktemp "$IFUP_ROOT/.vedette-restore.XXXXXX") || continue
		if cp -p "$f" "$t" && sed 's/^#vedette-taken# //' "$f" >"$t" && mv -f "$t" "$f"; then
			released="$released $f"
		else
			rm -f "$t"
			warn "could not put back the lines Vedette commented out in $f"
		fi
	done
	reload_nm=
	reload_udev=
	reload_net=
	if own_file_header "$COMPANION_FILE" "# vedette-span-companion format=" prefix; then
		rm -f "$COMPANION_FILE"
		released="$released $COMPANION_FILE"
		reload_net=1
	fi
	if own_file_header "$NM_FILE" "# vedette-span format=" prefix; then
		rm -f "$NM_FILE"
		released="$released $NM_FILE"
		reload_nm=1
	fi
	if own_file_header "$NM_SPAN_KEEP" "# vedette-span-keep format=" prefix; then
		rm -f "$NM_SPAN_KEEP"
		released="$released $NM_SPAN_KEEP"
	fi
	if own_file_header "$UDEV_FILE" "# Written by vedette-host. Do not edit: the host rewrites this file."; then
		rm -f "$UDEV_FILE"
		released="$released $UDEV_FILE"
		reload_udev=1
	fi
	if [ -n "$reload_net" ] && have networkctl; then networkctl reload >/dev/null 2>&1 || true; fi
	if [ -n "$reload_nm" ] && have nmcli; then nmcli connection reload >/dev/null 2>&1 || true; fi
	if [ -n "$reload_udev" ] && have udevadm; then udevadm control --reload >/dev/null 2>&1 || true; fi
	# last, and with no reload after it: NetworkManager does not watch its files, so the running connection stays as it is until the
	# next restart, even when the profile's file goes
	give_back_mgmt
	[ -z "$given_back" ] || released="$released$given_back"
}

# revert_trial brings back from /etc a change of the management card that was still waiting for confirmation when the host went
# (its trial in /run/vedette-net): ifupdown takes the card down as the trial brought it up (--force: also what a trial that failed
# half way left) and up from /etc; NetworkManager applies the profile on disk again. The host's release does the same first.
revert_trial() {
	run=${NET_ROOT:-}/run/vedette-net
	if [ -f "$run/interfaces.trial" ] && [ ! -L "$run/interfaces.trial" ]; then
		c=$(sed -n 's/^iface \([A-Za-z0-9][A-Za-z0-9_.@-]\{0,14\}\) inet .*/\1/p' "$run/interfaces.trial" | head -n 1)
		if [ -n "$c" ] && have ifdown; then
			ifdown --force -i /run/vedette-net/interfaces.trial "$c" >/dev/null 2>&1 || ifdown "$c" >/dev/null 2>&1 || true
			ifup "$c" >/dev/null 2>&1 || warn "ifup $c did not bring the card back: the next restart does"
			resolv_back "$run/resolv.conf.before" || rb_keep=1
			say "network: the change of $c that waited for confirmation was undone"
		fi
		rm -f "$run/interfaces.trial"
	fi
	[ -n "${rb_keep:-}" ] || rm -f "$run/resolv.conf.before" # kept when it could not go back: the warning names it
	if [ -f "$run/nm.trial" ] && [ ! -L "$run/nm.trial" ]; then
		c=$(sed -n 's/^card=\([A-Za-z0-9][A-Za-z0-9_.@-]\{0,14\}\)$/\1/p' "$run/nm.trial" | head -n 1)
		if [ -n "$c" ] && have nmcli; then
			nmcli device reapply "$c" >/dev/null 2>&1 || warn "NetworkManager did not apply $c's profile again: the next restart does"
			say "network: the change of $c that waited for confirmation was undone"
		fi
		rm -f "$run/nm.trial"
	fi
}

# resolv_back puts /etc/resolv.conf back from the copy the host kept before an ifupdown trial ($1), when the DHCP client that ifdown
# stopped emptied it (dhcpcd -k leaves no nameserver line) and nothing wrote a server since: the box keeps resolving names. A file
# that names a server, and a link (a resolver's own file), stay as they are.
resolv_back() {
	{ [ -f "$1" ] && [ ! -L "$1" ] && grep -q '^[[:space:]]*nameserver[[:space:]]' "$1"; } || return 0
	rc=${NET_ROOT:-}/etc/resolv.conf
	[ ! -L "$rc" ] || return 0
	if [ -f "$rc" ] && grep -q '^[[:space:]]*nameserver[[:space:]]' "$rc"; then
		return 0
	fi
	if cp "$1" "$rc.vedette-tmp" && chmod 644 "$rc.vedette-tmp" && mv -f "$rc.vedette-tmp" "$rc"; then
		say "network: /etc/resolv.conf was put back as it was before the change (the DHCP client had emptied it)"
	else
		rm -f "$rc.vedette-tmp"
		warn "/etc/resolv.conf could not be put back: copy $1 there to resolve names again (it stays until the next restart)"
		return 1
	fi
}

# give_back_mgmt puts back, by shell, the files a change of the management card wrote (an ifupdown stanza, NetworkManager's profile)
# when the host package is already gone: what vedette-host -release-network does by itself. The host's list
# ($HOST_STATE/net/given/index, one line "<sha after|-> <sha before|-> <mode> <path>") names each file and the copy of its bytes
# before the first change ($HOST_STATE/net/given/<sha before>). An ifupdown file is compared and written without the SPAN take-over's
# marker (the hash in the list is of the host's write without it), so a SPAN stanza put back before or after does not hide the
# host's write. A file the change created goes; nothing is applied and NetworkManager is not told: the box takes its own settings
# from its next restart. Only paths under /etc/network, /etc/NetworkManager/system-connections and /etc/netplan, and the host's
# /etc/NetworkManager/conf.d/90-vedette-mgmt.conf, are touched. A file
# someone changed after the host's last write stays as it is, with a warning. given_back lists what went back.
give_back_mgmt() {
	idx=$HOST_STATE/net/given/index
	{ [ -f "$idx" ] && [ ! -L "$idx" ]; } || return 0
	r=${NET_ROOT:-}
	while read -r after before mode f; do
		case $f in
		/etc/network/?* | /etc/NetworkManager/system-connections/?* | /etc/netplan/?* | /etc/NetworkManager/conf.d/90-vedette-mgmt.conf) ;;
		*) continue ;;
		esac
		case $f in *..* | */.*) continue ;; esac
		case $mode in [0-7][0-7][0-7] | [0-7][0-7][0-7][0-7]) ;; *) continue ;; esac
		p=$r$f
		[ ! -L "$p" ] || continue
		cur=-
		if [ -f "$p" ]; then cur=$(sed 's/^#vedette-taken# //' "$p" | sha256sum | cut -d' ' -f1); fi
		if [ "$cur" != "$after" ]; then
			warn "$f changed after Vedette wrote it: it stays as it is"
			continue
		fi
		if [ "$before" = - ]; then
			rm -f "$p"
		else
			copy=$HOST_STATE/net/given/$before
			if [ ! -f "$copy" ] || [ "$(sha256sum <"$copy" | cut -d' ' -f1)" != "$before" ]; then
				warn "the copy of $f is missing: it stays as Vedette wrote it"
				continue
			fi
			# the temp file of an ifupdown file is made in /etc/network itself: "source interfaces.d/*" would read one beside it
			case $f in /etc/network/*) tdir=$r/etc/network ;; *) tdir=${p%/*} ;; esac
			t=$(mktemp "$tdir/.vedette-restore.XXXXXX") || continue
			if sed 's/^#vedette-taken# //' "$copy" >"$t" && chmod "$mode" "$t" && mv -f "$t" "$p"; then :; else
				rm -f "$t"
				warn "could not put $f back"
				continue
			fi
		fi
		given_back="$given_back $f"
	done <"$idx"
	: >"$idx"
}

# own_span_files: one of the host's own files for the SPAN card is in place (by path)
own_span_files() {
	for f in "$SPAN_FILE" "$COMPANION_FILE" "$NM_FILE" "$NM_SPAN_KEEP" "$UDEV_FILE"; do
		if [ -f "$f" ] && [ ! -L "$f" ]; then return 0; fi
	done
	return 1
}

# netplan_changed: Vedette changed netplan on this box: the installer's marker of an earlier hand-over, a pending change of the host
# that moves a file of the person's (its note names "first"), or a file of the host's in /run/netplan.
netplan_changed() {
	[ -e "$STATE/netplan-handover" ] && return 0
	grep -qs '"first"' "$HOST_STATE/net/pending.json" && return 0
	for f in "$NETPLAN_RUN"/*.yaml; do
		if own_file_header "$f" "$HOST_HEADER"; then return 0; fi
	done
	return 1
}

# vedette_card <file>: the management card of the host's netplan file (its first card without "optional: true") and its fixed
# address, as "card address" (no address with DHCP). The host renders the file itself, so its layout is known.
vedette_card() {
	awk '
		/^    [A-Za-z0-9][A-Za-z0-9_.@-]*:$/ { if (card != "" && !opt && pick == "") { pick = card; paddr = addr } card = substr($1, 1, length($1) - 1); opt = 0; addr = ""; next }
		/^      optional: true$/ { opt = 1 }
		card != "" && addr == "" && match($0, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+/) { addr = substr($0, RSTART, RLENGTH) }
		END { if (pick == "" && card != "" && !opt) { pick = card; paddr = addr } if (pick != "") print pick, paddr }
	' "$1" 2>/dev/null || true
}

# other_owner <card>: something besides the host's file sets the card from the next start: another netplan file, an ifupdown stanza
# of the card, or a NetworkManager profile bound to it.
other_owner() {
	for f in "$NETPLAN_DIR"/*.yaml; do
		[ -e "$f" ] || continue
		[ "$f" = "$NETPLAN_DIR/90-vedette.yaml" ] || return 0
	done
	[ -n "$1" ] || return 1
	for f in "$IFUP_ROOT/interfaces" "$IFUP_ROOT/interfaces.d"/*; do
		if [ -f "$f" ] && grep -Eqs "^[[:space:]]*iface[[:space:]]+$1[[:space:]]" "$f"; then return 0; fi
	done
	for f in "$(dirname "$NM_FILE")"/*; do
		if [ -f "$f" ] && [ "$f" != "$NM_FILE" ] && grep -qsx "interface-name=$1" "$f"; then return 0; fi
	done
	return 1
}

# restore_netplan gives netplan back: it removes the host's files in /run/netplan, copies each file the hand-over moved aside back
# where its name is free or holds the host's text (another file there is the person's and stays), and removes the host's
# 90-vedette.yaml only when a file went back or something else sets its card: it never removes the last network setting of a card,
# which would leave the box without an address after the next restart. Nothing is applied. It leaves restored (the names put back),
# v_card and v_addr (the host file's card and fixed address), dropped90 and kept90 (why the host's file stayed) for the message.
restore_netplan() {
	restored=
	dropped90=
	kept90=
	v_card=
	v_addr=
	for f in "$NETPLAN_RUN"/*.yaml; do
		if own_file_header "$f" "$HOST_HEADER"; then rm -f "$f"; fi
	done
	if [ -d "$STATE/netplan-moved/etc" ]; then
		for f in "$STATE/netplan-moved/etc"/*.yaml; do
			{ [ -f "$f" ] && [ ! -L "$f" ]; } || continue
			n=$(basename "$f")
			t="$NETPLAN_DIR/$n"
			if { [ ! -e "$t" ] && [ ! -L "$t" ]; } || own_file_header "$t" "$HOST_HEADER"; then
				mkdir -p "$NETPLAN_DIR"
				if cp -p "$f" "$t"; then restored="$restored $n"; else warn "could not put $n back in $NETPLAN_DIR (the copy stays at $f)"; fi
			else
				warn "$t is not Vedette's file: it stays as it is, and the copy Vedette kept stays at $f"
			fi
		done
	fi
	ours="$NETPLAN_DIR/90-vedette.yaml"
	# (a file of that very name that an earlier hand-over moved is back already, and the host's text went with it)
	if own_file_header "$ours" "$HOST_HEADER"; then
		# shellcheck disable=SC2046 # two words: the card and its address
		set -- $(vedette_card "$ours")
		v_card=${1:-}
		v_addr=${2:-}
		if [ -n "$restored" ] || other_owner "$v_card"; then
			rm -f "$ours"
			dropped90=1
		else
			kept90="network: $ours stays: it is the only network setting of ${v_card:-the management card}, and no earlier file of yours is on the box to put back, so removing it would leave the card without an address after the next restart. Remove it yourself once something else sets the card."
		fi
	fi
	rm -f "$STATE/netplan-handover"
	# the host's record of the file it kept goes with the file (a kept record without the marker is deleted by the host at its start)
	rm -f "$HOST_STATE/net/confirmed.json"
}

# netplan_needed: netplan will still build the box's network after the uninstall, so netplan.io must stay installed (on Debian the
# installer added it): a netplan file of the person's in /etc/netplan, now or put back from the hand-over's copies, or Vedette's own
# 90-vedette.yaml that stays (--keep-data, Vedette changed nothing else, or nothing else sets its card: restore_netplan keeps it).
# It decides before the package purge, the same way restore_netplan does afterwards.
netplan_needed() {
	[ -n "${KEEP_DATA:-}" ] && [ -e "$STATE/netplan-handover" ] && return 0
	for f in "$NETPLAN_DIR"/*.yaml "$STATE/netplan-moved/etc"/*.yaml; do
		[ -e "$f" ] || continue
		if ! own_file_header "$f" "$HOST_HEADER"; then return 0; fi
	done
	own_file_header "$NETPLAN_DIR/90-vedette.yaml" "$HOST_HEADER" || return 1
	[ -z "${KEEP_DATA:-}" ] || return 0
	netplan_changed || return 0
	# shellcheck disable=SC2046 # two words: the card and its address
	set -- $(vedette_card "$NETPLAN_DIR/90-vedette.yaml")
	if other_owner "${1:-}"; then return 1; fi
	return 0
}

# unrecorded90_note: a 90-vedette.yaml of the host's that no hand-over recorded (an earlier release wrote it without the installer's
# marker) is not removed by the uninstall, which cannot tell whether it is the only setting of its card: one line says so, and why.
unrecorded90_note() {
	ours="$NETPLAN_DIR/90-vedette.yaml"
	own_file_header "$ours" "$HOST_HEADER" || return 0
	# shellcheck disable=SC2046 # two words: the card and its address
	set -- $(vedette_card "$ours")
	msg="network: $ours stays: Vedette wrote it, but no record of a hand-over says what it replaced, so removing it could leave ${1:-the management card} without an address after the next restart. Remove it yourself once something else sets the card."
	if have netplan; then msg="$msg netplan.io stays installed: it reads that file at every start."; fi
	say "$msg"
}

# netplan_message says what restore_netplan did.
netplan_message() {
	if [ -n "$restored" ]; then
		msg="network:$restored back in $NETPLAN_DIR; the box uses it from the next restart (nothing was applied now)."
		[ -z "$v_addr" ] || msg="$msg The address set in Vedette ($v_addr on $v_card) ends then."
		say "$msg"
	elif [ -n "$dropped90" ]; then
		if [ -n "$v_addr" ]; then
			say "network: Vedette's network file is removed; from the next restart ${v_card:-the card} takes the settings the box's own files give it, and the address set in Vedette ($v_addr) ends then (nothing was applied now)."
		else
			say "network: Vedette's network file is removed; from the next restart ${v_card:-the card} takes the settings the box's own files give it (nothing was applied now)."
		fi
	fi
	if [ -n "$kept90" ]; then
		say "$kept90"
		if have netplan; then
			say "network: netplan.io stays installed: it reads that file at every start."
		else
			warn "netplan is not installed, so $NETPLAN_DIR/90-vedette.yaml sets nothing from the next restart: install netplan.io, or set the card with the box's own tools, before you restart."
		fi
	fi
}

# save_network_copies: the copies Vedette kept of the files a person restored in Box network (net.recorded_restore) live in the
# host's state, which the full uninstall removes. They go to /var/backups first, each run's folder with the index.json that names
# the file every copy was, and the path is printed.
save_network_copies() {
	src="$HOST_STATE/net/baseline/replaced"
	{ [ -d "$src" ] && [ ! -L "$src" ]; } || return 0
	[ -n "$(find "$src" -mindepth 2 -maxdepth 2 -name index.json 2>/dev/null | head -n 1)" ] || return 0
	dest="$BACKUP_ROOT/vedette-network-$(date -u +%Y%m%dT%H%M%SZ)"
	if mkdir -p "$BACKUP_ROOT" && mkdir -m 0700 "$dest" && cp -R -P "$src"/. "$dest"/; then
		say "network: the files you restored in Box network stay as restored; the copies Vedette kept of what they replaced are saved in $dest (index.json in each folder names the files)"
	else
		warn "could not save the copies Vedette kept of the files you restored in Box network to $dest; they are removed with Vedette's data"
	fi
}

# ---- 6. bootstrap, start, wait ---------------------------------------------------------------------------------------

start_registry() {
	[ -n "$TEST_DIR" ] || return 0
	mkdir -p "$(dirname "$MIRROR_FILE")"
	cat >"$MIRROR_FILE" <<EOF
# TEST INSTALL ONLY (install.sh --test-artifacts): pulls of ghcr.io/knt048 go to the registry of the test folder. Removed when the install ends.
[[registry]]
prefix = "ghcr.io/knt048"
location = "ghcr.io/knt048"

[[registry.mirror]]
location = "$REGISTRY_ADDR"
insecure = true
EOF
	if port_listening "${REGISTRY_ADDR##*:}"; then die "port ${REGISTRY_ADDR##*:} (the test registry) is in use"; fi
	systemctl reset-failed "$REGISTRY_UNIT.service" >/dev/null 2>&1 || true
	systemd-run --quiet --unit="$REGISTRY_UNIT" --collect "$ART/vedette-testchannel" serve -dir "$TEST_DIR/registry" -listen "$REGISTRY_ADDR" || die "cannot start the test registry"
	n=0
	until curl -fs "http://$REGISTRY_ADDR/v2/" >/dev/null 2>&1; do
		n=$((n + 1))
		[ "$n" -lt 20 ] || die "the test registry does not answer on $REGISTRY_ADDR"
		sleep 1
	done
}

# vedette_units: a container unit of Vedette is in the Quadlet folder
vedette_units() {
	for s in core sensor scan honeypot; do
		if [ -e "$UNIT_DIR/vedette-$s.container" ] || [ -L "$UNIT_DIR/vedette-$s.container" ]; then return 0; fi
	done
	return 1
}

# kept_records: no unit of Vedette's containers is left, but the host recorded what they ran (containers/versions-<service>.json,
# written only with the units), or this script noted it in $STATE/kept-release before it cleared those records in a run that then
# stopped: the state an --uninstall --keep-data leaves (it removes the units and the images and keeps /var/lib/vedette-host and
# $STATE). The records say which release last ran on the kept data.
kept_records() {
	! vedette_units || return 1
	if [ -e "$STATE/kept-release" ] || [ -L "$STATE/kept-release" ]; then return 0; fi
	for f in "$HOST_STATE"/containers/versions-*.json; do
		if [ -e "$f" ] || [ -L "$f" ]; then return 0; fi
	done
	return 1
}

# kept_release: the release core last ran on the kept data, as recorded (empty when there is no record that can be read)
kept_release() {
	f=$HOST_STATE/containers/versions-core.json
	v=
	if [ -f "$f" ] && [ ! -L "$f" ]; then
		# one line of JSON (Go's encoding); the current record holds only plain values, so it ends at its first }
		v=$(sed -n 's/.*"current":{\([^}]*\)}.*/\1/p' "$f" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p' | head -n 1)
	fi
	if [ -z "$v" ] && [ -f "$STATE/kept-release" ] && [ ! -L "$STATE/kept-release" ]; then
		v=$(head -n 1 "$STATE/kept-release")
	fi
	if [ -n "$v" ] && host_version_ok "$v"; then printf '%s\n' "$v"; fi
}

# kept_release_ok <release>: a release older than the one core last ran on the kept data is refused before any change: core's
# migrations only go forward, so an older core would run on a newer database. A record that cannot be read is no record (the
# host ignores it too): a warning, and the install goes on.
kept_release_ok() {
	kept_records || return 0
	had=$(kept_release)
	if [ -z "$had" ]; then
		warn "the data of an earlier install is kept here, but the release that last ran on it cannot be read ($HOST_STATE/containers/versions-core.json or $STATE/kept-release); it is not compared with $1"
		return 0
	fi
	if dpkg --compare-versions "$(printf '%s' "$had" | sed 's/-/~/')" gt "$(printf '%s' "$1" | sed 's/-/~/')"; then
		die "this box keeps the data of Vedette $had (an --uninstall --keep-data), newer than the release of this script ($1): an older Vedette cannot open newer data. Run the install.sh of release $had or newer. Nothing was changed."
	fi
	if [ "$had" = "$1" ]; then
		say "the kept data last ran with release $had, the release of this script"
	else
		# the normal update (Settings -> Updates) takes a pre_update backup first; this path cannot
		warn "the kept data last ran with release $had: core $1 moves it forward at its first start and it cannot go back to $had. A backup of $had made before the uninstall (Settings -> Backups) is the only way back."
	fi
}

# forget_containers: the host's records of what the containers ran (versions, pulled images, the journals of unit changes and the old
# unit texts) describe units and images that the uninstall removed. They are cleared, so that the bootstrap installs this release over
# the kept data and records what then runs. The data, the backups, the release index and the host's package records stay.
# A link is removed, never followed.
forget_containers() {
	d=$HOST_STATE/containers
	[ -d "$d" ] && [ ! -L "$d" ] || return 0
	rm -f "$d"/versions-*.json "$d"/pulled-*.json "$d"/transition-*.json
	rm -rf "$d/units"
}

bootstrap() {
	# done when core has its unit and its record; a missing unit (an --uninstall --keep-data, or a unit removed by hand) is installed again
	if [ -e "$HOST_STATE/containers/versions-core.json" ] && [ -e "$UNIT_DIR/vedette-core.container" ]; then
		say "the release is already bootstrapped (containers are updated from Settings -> Updates); skipping"
		rm -f "$STATE/kept-release" # core has its record and its unit: the note of a run that stopped after writing them is done
		return 0
	fi
	if [ -z "$TEST_DIR" ]; then
		say "downloading the signed release documents"
		fetch "$REPO_URL/releases/download/index/index.json" "$DOCS/index.json" 1048576
		fetch "$REPO_URL/releases/download/index/index.json.minisig" "$DOCS/index.json.minisig" 4096
		fetch "$REPO_URL/releases/download/v$RELEASE/release-manifest.json" "$DOCS/release-manifest.json" 1048576
		fetch "$REPO_URL/releases/download/v$RELEASE/release-manifest.json.minisig" "$DOCS/release-manifest.json.minisig" 4096
	fi
	# the bootstrap runs only while vedette-host does not (one owner of the state and the units): a re-run finds it running when
	# the package install restarted it or an earlier run started it and then stopped. start_and_wait starts it again, and so
	# does cleanup when this run fails.
	# The honeypot Requires= the host, so it stops with it and is started again with it.
	case $(systemctl is-active vedette-host.service 2>/dev/null || true) in
	inactive | failed | unknown | '') ;;
	*)
		say "stopping vedette-host for the bootstrap (it starts again below)"
		if systemctl is-active --quiet vedette-honeypot.service 2>/dev/null; then HP_STOPPED=1; fi
		HOST_STOPPED=1
		systemctl stop vedette-host.service || die "vedette-host did not stop (journalctl -u vedette-host)"
		;;
	esac
	if kept_records; then
		say "the data of an earlier install is kept here (--uninstall --keep-data) but none of its containers: installing release $RELEASE over it"
		# the release that last ran stays known until this release is bootstrapped, so a run that stops before that keeps the guard
		had=$(kept_release)
		if [ -n "$had" ]; then
			printf '%s\n' "$had" >"$STATE/kept-release.new"
			mv -f "$STATE/kept-release.new" "$STATE/kept-release"
		fi
		forget_containers
	fi
	systemctl daemon-reload
	# the scan image is built on vedette-int (#467): Quadlet makes the network only when its unit starts, and no container has started yet
	systemctl start vedette-int-network.service || die "the container network vedette-int could not be made (journalctl -u vedette-int-network)"
	say "bootstrap: verifying the release and pulling its images (several minutes; the scan image is built on the box)"
	set +e
	if [ -n "$SERVICES" ]; then
		"$HOST_BIN" -bootstrap -index "$DOCS/index.json" -index-sig "$DOCS/index.json.minisig" -manifest "$DOCS/release-manifest.json" -manifest-sig "$DOCS/release-manifest.json.minisig" -services "$SERVICES"
	else
		"$HOST_BIN" -bootstrap -index "$DOCS/index.json" -index-sig "$DOCS/index.json.minisig" -manifest "$DOCS/release-manifest.json" -manifest-sig "$DOCS/release-manifest.json.minisig"
	fi
	rc=$?
	set -e
	case $rc in
	0) ;;
	4) say "a release is already installed here; update the containers from Settings -> Updates" ;;
	3) die "vedette-host refused the release (its message is above): signature, platform or disk. Nothing was started." ;;
	5) die "a unit file in /etc/containers/systemd is not Vedette's own (unit_foreign), or a credential volume was made for other ids (unit_unsafe); the line above says which. Look at it; nothing was replaced." ;;
	*) die "vedette-host -bootstrap failed with exit $rc (its message is above); run this script again after fixing it" ;;
	esac
	[ -e "$UNIT_DIR/vedette-core.container" ] || die "core has no unit after the bootstrap (exit $rc, its message is above): this box records another release for it in $HOST_STATE/containers/versions-core.json. Run the install.sh of that release."
	rm -f "$STATE/kept-release" # the host's own record holds the release now
}

start_and_wait() {
	systemctl daemon-reload
	systemctl start vedette-host.service || die "vedette-host did not start (journalctl -u vedette-host)"
	[ -S /run/vedette/host.sock ] || die "vedette-host is running but /run/vedette/host.sock is missing"
	if [ -n "$HP_STOPPED" ]; then
		systemctl start vedette-honeypot.service || warn "the honeypot did not start again after the bootstrap (journalctl -u vedette-honeypot)"
		HP_STOPPED=
	fi
	systemctl start vedette-core.service || die "vedette-core did not start (journalctl -u vedette-core)"
	say "waiting for core to be healthy (up to 300 s)"
	n=0
	while [ "$n" -lt 60 ]; do
		st=$(podman inspect --format '{{.State.Health.Status}}' vedette-core 2>/dev/null || podman inspect --format '{{.State.Healthcheck.Status}}' vedette-core 2>/dev/null || echo none)
		if [ "$st" = healthy ] && curl -ksf -o /dev/null --max-time 5 https://127.0.0.1:8443/api/v1/setup; then
			break
		fi
		sleep 5
		n=$((n + 1))
	done
	[ "$n" -lt 60 ] || die "core is not healthy after 300 s (podman inspect vedette-core; journalctl -u vedette-core)"
	: >"$STATE/installed"
	# the effect a person depends on: the interface answers on the address of the box
	mgmt_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
	[ -n "$mgmt_ip" ] || mgmt_ip=$(ip -4 -o addr show scope global 2>/dev/null | awk '{sub("/.*", "", $4); print $4; exit}')
	if [ -n "$mgmt_ip" ]; then
		curl -ksf -o /dev/null --max-time 10 "https://$mgmt_ip:8443/api/v1/setup" || warn "core is healthy but https://$mgmt_ip:8443 does not answer from this box; check the firewall (ufw status)"
	fi
}

summary() {
	ip=$mgmt_ip
	[ -n "$ip" ] || ip="<address of this box>"
	# the core logs a code only while setup is open, but an old line stays in the journal after setup: ask the core first
	code=
	if ! curl -ksf --max-time 10 https://127.0.0.1:8443/api/v1/setup 2>/dev/null | grep -Eq '"complete" *: *true'; then
		code=$(journalctl -u vedette-core.service -o cat --no-pager 2>/dev/null | grep 'setup_code' | tail -n 1 | grep -Eo '[A-HJ-NP-Z2-9]{5}(-[A-HJ-NP-Z2-9]{5}){3}' | tail -n 1 || true)
	fi
	printf '\n'
	say "Vedette is running."
	say "  open:        https://$ip:8443   (the certificate is self-signed: accept it once)"
	if [ -n "$code" ]; then
		say "  setup code:  $code   (one time; it is also in: journalctl -u vedette-core)"
	else
		say "  setup code:  none printed: first-run setup was completed already"
	fi
	say "  remove:      sh install.sh --uninstall --yes"
	[ -z "$TEST_DIR" ] || banner
}

do_install() {
	preflight
	read_proxy
	network_consent
	TMP=$(mktemp -d "$STATE/tmp.XXXXXX")
	check_proxy
	install_packages
	save_runtime_state
	install_deb
	write_host_conf
	check_chrony
	pick_subnet
	network_note
	store_proxy
	start_registry
	bootstrap
	start_and_wait
	forward_check
	summary
}

# forward_check: Docker sets the iptables FORWARD policy to DROP, and an accept in netavark's nftables table does not undo that:
# without a rule in DOCKER-USER the LAN cannot reach 8443, 514 or 6514 and the containers cannot reach the internet. vedette-host keeps five
# fixed rules in DOCKER-USER for the container network while that chain exists, and above them one ACCEPT per uplink bridge of the box named
# br-…; here the five are checked, and a firewall that is not Docker's is only reported, never changed.
forward_check() {
	have iptables || return 0
	fw_net=$(sed -n 's/^Subnet=//p' "$NETWORK_FILE" | head -n 1)
	printf '%s' "$fw_net" | grep -Eq '^172\.30\.[0-9]{1,3}\.0/24$' || return 0
	if iptables -w 5 -S DOCKER-USER >/dev/null 2>&1; then
		if ! grep -qx 'PodmanArgs=--interface-name=vedette0' "$NETWORK_FILE"; then
			warn "$NETWORK_FILE is from an install that did not name the bridge vedette0, so vedette-host puts no rules in DOCKER-USER: run --uninstall --yes and install again"
			return 0
		fi
		# the file names the bridge, but Podman keeps the bridge of a network vedette-int that existed before (left by an earlier install
		# or made by hand): then there is no vedette0, and the rules below are written and found but never match a packet
		if ! ip -o link show dev vedette0 >/dev/null 2>&1; then
			warn "the container network vedette-int has no bridge named vedette0 (a network left by an earlier install keeps its old bridge; podman network inspect vedette-int shows it), so the DOCKER-USER rules of vedette-host never match: the LAN may not reach 8443, 514 or 6514 and the containers may not reach the internet. Run --uninstall --yes and install again"
			return 0
		fi
		say "Docker is on this box: vedette-host keeps five rules in its DOCKER-USER chain for the bridge vedette0 and $fw_net, plus one ACCEPT per uplink bridge of the box named br-… (comment vedette-int; --uninstall removes them)"
		n=0
		while [ "$n" -lt 15 ]; do
			fwd_rules_present "$fw_net" && return 0
			sleep 2
			n=$((n + 1))
		done
		warn "the five DOCKER-USER rules for vedette0 and $fw_net are not there after 30 s: the LAN may not reach 8443, 514 or 6514, the containers may not reach the internet, and other containers may reach Vedette's unpublished ports (journalctl -u vedette-host)"
	elif iptables -w 5 -S FORWARD 2>/dev/null | grep -qx -- '-P FORWARD DROP'; then
		warn "the iptables FORWARD policy is DROP and there is no DOCKER-USER chain (ufw DEFAULT_FORWARD_POLICY, firewalld or your own firewall): the LAN cannot reach 8443, 514 or 6514 and the containers cannot reach the internet. Allow forwarding to and from $fw_net in that firewall; Vedette does not change a firewall that is not Docker's."
	fi
}

# fwd_rules_present <subnet>: the five fixed rules are in DOCKER-USER (same words as fwdRules in host/ops/dockerfwd.go;
# TestInstallSh_ForwardRulesOfTheHost holds that); the ACCEPTs of the box's own bridges are the host's to keep and are not looked at here
fwd_rules_present() {
	iptables -w 5 -C DOCKER-USER -i vedette0 -o docker0 -m comment --comment vedette-int -j RETURN >/dev/null 2>&1 &&
		iptables -w 5 -C DOCKER-USER -i vedette0 -o 'br-+' -m comment --comment vedette-int -j RETURN >/dev/null 2>&1 &&
		iptables -w 5 -C DOCKER-USER -o vedette0 -d "$1" -m conntrack --ctstate DNAT,ESTABLISHED,RELATED -m comment --comment vedette-int -j ACCEPT >/dev/null 2>&1 &&
		iptables -w 5 -C DOCKER-USER -i vedette0 -s "$1" -m comment --comment vedette-int -j ACCEPT >/dev/null 2>&1 &&
		iptables -w 5 -C DOCKER-USER ! -i vedette0 -o vedette0 -m comment --comment vedette-int -j DROP >/dev/null 2>&1
}

# remove_forward_rules: the rules vedette-host put in DOCKER-USER: the lines bound to the bridge vedette0 that carry the
# comment vedette-int and end in ACCEPT, RETURN or DROP (the fixed five and the ACCEPT of every bridge of the box, gone ones too); nothing
# else (iptables prints -i and -o after -s and -d, so they are not at a fixed place; the DROP prints "! -i vedette0", a word of its own)
remove_forward_rules() {
	have iptables || return 0
	iptables -w 5 -S DOCKER-USER >"$TMP/du.rules" 2>/dev/null || return 0
	grep -E '^-A DOCKER-USER .*-[io] vedette0 .*--comment vedette-int -j (ACCEPT|RETURN|DROP)$' "$TMP/du.rules" | sed 's/^-A /-D /' | while IFS= read -r l; do
		# shellcheck disable=SC2086 # the words of one rule iptables printed, none holds a space or a glob ("!" and "br-+" are not globs)
		iptables -w 5 $l >/dev/null 2>&1 || true
	done
}

# ---- uninstall -------------------------------------------------------------------------------------------------------

# pm: podman as the uninstall asks it: the rootful podman of this box, never one that a variable points elsewhere (a remote service,
# another storage.conf or containers.conf), at most 60 s (then KILL 5 s later), its messages dropped. A call that hangs leaves
# $TMP/podman.hung: every later call fails at once, podman_others with it, so podman and its storage stay and the uninstall goes on
#
pm() {
	[ ! -e "$TMP/podman.hung" ] || return 1
	env -u CONTAINER_HOST -u CONTAINER_CONNECTION -u CONTAINERS_STORAGE_CONF -u CONTAINERS_CONF timeout -k 5 "${PM_LIMIT:-60}" podman "$@" 2>/dev/null && return 0
	pm_rc=$?
	if [ "$pm_rc" -eq 124 ] || [ "$pm_rc" -eq 137 ]; then
		warn "podman $1 did not answer in ${PM_LIMIT:-60} s: podman, the packages it runs with and /var/lib/containers stay"
		: >"$TMP/podman.hung" 2>/dev/null || true
	fi
	return "$pm_rc"
}

# others_use <ps filter>: true when a container that is not Vedette's (stopped ones too) matches the filter (network=, volume=,
# ancestor=), and when podman cannot say. Vedette's own containers are removed by name before; a thing of ours that someone else's
# container uses stays, and podman_others then counts that container (a forced removal would have deleted it unseen)
others_use() {
	ou=$(pm ps -a --filter "$1" --format '{{.Names}}') || return 0
	printf '%s\n' "$ou" | grep -vxE 'vedette-(core|sensor|scan|honeypot|greenbone)' | grep -q .
}

# remove_ours <network|volume> <name>: Vedette's network or volume, never with -f (that removes the containers using it)
remove_ours() {
	pm "$1" exists "$2" >/dev/null || return 0
	if others_use "$1=$2"; then
		warn "the $1 $2 is Vedette's but a container that is not Vedette's uses it (or podman did not say): left in place (podman ps -a --filter $1=$2)"
	else
		pm "$1" rm "$2" >/dev/null || warn "podman could not remove the $1 $2: left in place"
	fi
}

# rmi_ours <id>: an image of Vedette's by ID, when no container that is not Vedette's runs it (rmi -f, because our images carry two
# names and podman refuses to remove an image by ID with more than one name otherwise; the check before keeps -f from taking anyone's
# container with it). It asks by the full ID: podman 5.4 (Debian 13) finds no container for a short one
rmi_ours() {
	rmi_id=$(pm image inspect --format '{{.Id}}' "$1") || return 0 # gone already, or podman hangs (pm said so)
	if [ -z "$rmi_id" ] || others_use "ancestor=${rmi_id#sha256:}"; then
		warn "image $1 is Vedette's but a container that is not Vedette's uses it (or podman did not say): left in place (podman ps -a --filter ancestor=$1)"
	else
		pm rmi -f "$1" >/dev/null || true
	fi
}

# remove_images: the images Vedette pulled or made, by their exact names (the services of host/api.Services): the registry names
# ghcr.io/knt048/vedette-<service>, the local names the host gives them (localhost/vedette-<service>:<version>) and the scan image the
# box builds (localhost/vedette-scan-nmap). Another localhost/vedette-* image may be the administrator's own and is never touched; an
# image of ours that also has a name of someone else is left too (rmi -f by ID would take that name and its containers with it). Then
# what the on-box scan build left without a name, found only by its label, and our released images that lost their name; never prune.
remove_images() {
	pm images --format '{{.ID}} {{.Repository}}' | awk '
		$2 ~ /^(ghcr\.io\/knt048|localhost)\/vedette-(core|sensor|honeypot|scan|greenbone)$/ || $2 == "localhost/vedette-scan-nmap" { ours[$1] = 1; next }
		$2 != "<none>" { other[$1] = 1 }
		END { for (id in ours) print id, (id in other) ? "shared" : "ours" }' | sort -u | while read -r id kind; do
		if [ "$kind" = ours ]; then
			rmi_ours "$id"
		else
			warn "image $id is Vedette's but also has a name that is not Vedette's: left in place (podman images | grep $id)"
		fi
	done
	# the ZAP image of the passive web scan, by its pinned digest only: a zaproxy image of any other digest, or ours that someone
	# also tagged (podman pulls ours by digest, with no tag), is the administrator's
	zap=$(pm image inspect --format '{{.Id}} {{len .RepoTags}}' "$ZAP_IMAGE") || zap=
	[ -z "${ZAP_STUCK:-}" ] || zap= # Vedette's ZAP container could not be removed: its image stays (remove_zap said so)
	case $zap in
	"") ;;
	*" 0") rmi_ours "${zap% 0}" ;;
	*) warn "the ZAP image $ZAP_IMAGE also has a tag that is not Vedette's: left in place (see the image list for zaproxy)" ;;
	esac
	pm images -a --filter dangling=true --filter label=io.vedette.build=scan --format '{{.ID}}' | sort -u | while read -r id; do
		rmi_ours "$id"
	done
	# a pulled vedette-scan-base after a failed build or an upgrade: untagged, with our source label and a vedette-* title; an image of
	# anyone else has neither and is never touched
	pm images -a --filter dangling=true --filter 'label=org.opencontainers.image.source=https://github.com/KNT048/vedette' --format '{{.ID}}' | sort -u | while read -r id; do
		title=$(pm image inspect --format '{{index .Labels "org.opencontainers.image.title"}}' "$id") || continue
		case "$title" in vedette-*) rmi_ours "$id" ;; esac
	done
}

# remove_zap: the container and the network of the passive web scan (zap.baseline), only when they carry the label vedette-host
# gives them (io.vedette.owner=vedette-host); a container or network of that name without it is someone else's and stays (podman_others
# then counts it)
remove_zap() {
	ZAP_STUCK=
	if [ "$(pm container inspect --format '{{index .Config.Labels "io.vedette.owner"}}' vedette-zap)" = vedette-host ]; then
		if ! pm rm -f -t 5 vedette-zap >/dev/null; then
			ZAP_STUCK=1
			warn "Vedette's ZAP container vedette-zap could not be removed: it, its network vedette-zap, the ZAP image, the nft table inet vedette_zap and podman stay. Run podman rm -f vedette-zap, then --uninstall again"
		fi
	elif pm container exists vedette-zap; then
		warn "the container vedette-zap is not Vedette's (no label io.vedette.owner=vedette-host): left in place"
	fi
	if [ -n "$ZAP_STUCK" ]; then
		:
	elif [ "$(pm network inspect --format '{{index .Labels "io.vedette.owner"}}' vedette-zap)" = vedette-host ]; then
		remove_ours network vedette-zap
	elif pm network exists vedette-zap; then
		warn "the network vedette-zap is not Vedette's (no label io.vedette.owner=vedette-host): left in place"
	fi
}

# remove_zap_fence: the nft table of the passive web scan (zap.baseline), only when podman says plainly that there is no
# container vedette-zap (exit 1 of "container exists") and has not been found hung: a ZAP that may still run keeps its fence (any other
# answer, or no answer). Without podman there is no container. The table matches only the bridge vedette-zap0, so keeping it costs
# nothing.
remove_zap_fence() {
	have nft || return 0
	zap_rc=1
	if have podman; then
		zap_rc=0
		pm container exists vedette-zap >/dev/null || zap_rc=$?
	fi
	if [ "$zap_rc" -eq 1 ] && [ ! -e "$TMP/podman.hung" ]; then
		nft delete table inet vedette_zap >/dev/null 2>&1 || true
	elif nft list table inet vedette_zap >/dev/null 2>&1; then
		warn "kept the nft table inet vedette_zap: podman did not confirm that the container vedette-zap is gone (nft delete table inet vedette_zap once it is)"
	fi
}

# remove_openvas: the OpenVAS that vedette-host installed (Greenbone's compose project, which Vedette switches on by itself), in a full
# uninstall only. The project has Greenbone's own name, so one the administrator ran before looks the same once Vedette has worked on it:
# only its volumes are older. It is Vedette's only when vedette-host ran one here (its folder $HOST_STATE/greenbone, made just before the first
# start), the project has containers and every one carries the label vedette-host gives and every volume of it is newer than that folder. Otherwise, and
# when podman does not answer, all of it stays and the summary says how to remove it. Nothing is forced away from another container: a volume,
# network or image something else uses stays. It comes after everything of Vedette's own, because it can take long (over 10 GB of files) and a
# podman command that runs out of time ends all that follow.
OV_PROJECT=greenbone-community-edition
remove_openvas() {
	ov_label="label=com.docker.compose.project=$OV_PROJECT"
	if ! ov_ctrs=$(pm ps -aq --no-trunc --filter "$ov_label") || ! ov_vols=$(pm volume ls -q --filter "$ov_label"); then
		warn "podman did not say whether OpenVAS is on this box: if it is, it stays. $(openvas_by_hand)"
		return 0
	fi
	if ! openvas_is_ours; then
		say "kept OpenVAS with its data: it was on this box before Vedette used it, or that could not be ruled out. $(openvas_by_hand)"
		return 0
	fi
	[ -d "$HOST_STATE/greenbone" ] || return 0
	[ -z "$ov_ctrs$ov_vols" ] || say "removing the OpenVAS that Vedette installed, with its data (this can take a few minutes)"
	PM_LIMIT=900
	ov_failed=
	# shellcheck disable=SC2086 # container ids, one word each; -v: the volumes without a name that belong to them
	[ -z "$ov_ctrs" ] || pm rm -f -v -t 5 $ov_ctrs >/dev/null || ov_failed=1
	for v in $ov_vols; do
		pm volume rm "$v" >/dev/null || ov_failed=1
	done
	remove_ours network "${OV_PROJECT}_default"
	pm images --format '{{.ID}} {{.Repository}}' | awk '
		$2 ~ /^registry\.community\.greenbone\.net\/community\/[a-z0-9-]+$/ { ours[$1] = 1; next }
		{ other[$1] = 1 }
		END { for (i in ours) if (!(i in other)) print i }' | while read -r id; do rmi_ours "$id"; done
	PM_LIMIT=
	[ -z "$ov_failed" ] || warn "podman could not remove all of OpenVAS (something else may use it). $(openvas_by_hand)"
	rm -rf /run/vedette-greenbone
	openvas_provider
}

# openvas_by_hand: how to delete what stayed; the script cannot be run again for it, its records are gone by then
openvas_by_hand() {
	printf '%s' "To delete it with its data: podman rm -f -v \$(podman ps -aq --filter $ov_label); podman volume rm \$(podman volume ls -q --filter $ov_label); podman network rm ${OV_PROJECT}_default"
}

# openvas_is_ours: the rule above on $ov_ctrs and $ov_vols; true as well when there is nothing of OpenVAS
openvas_is_ours() {
	[ -n "$ov_ctrs$ov_vols" ] || return 0
	# volumes alone say nothing of who made them, and vedette-host's own switch-off only stops the containers
	[ -n "$ov_ctrs" ] && [ -d "$HOST_STATE/greenbone" ] || return 1
	# the time the folder was made (%W); its other times change at every start of OpenVAS. 0 or - on a file system that does not keep it
	ov_since=$(stat -c %W "$HOST_STATE/greenbone") || return 1
	case $ov_since in '' | 0 | *[!0-9]*) return 1 ;; esac
	for c in $ov_ctrs; do
		[ "$(pm container inspect --format '{{index .Config.Labels "io.vedette.started-by"}}' "$c")" = vedette-host ] || return 1
	done
	for v in $ov_vols; do
		ov_made=$(pm volume inspect --format '{{.CreatedAt.Unix}}' "$v") || return 1
		case $ov_made in '' | *[!0-9]*) return 1 ;; esac
		[ "$ov_made" -ge "$ov_since" ] || return 1
	done
}

# openvas_provider: the package of docker-compose v2 joins the packages this script asked for and apt installed for it (both lists: Debian's
# podman Suggests it, which autoremove counts as a need), so purge_added_packages decides about it, when
# vedette-host installed it for OpenVAS: the host's note says so, or for a box of 1.3.0 or older, which left none, apt's history has the host's
# own command. Not next to a Docker engine, whose "docker compose" it then is.
openvas_provider() {
	if have dockerd || installed_pkg docker.io || installed_pkg docker-ce; then return 0; fi
	for p in docker-compose-v2 docker-compose; do
		installed_pkg "$p" || continue
		if grep -qx "$p" "$HOST_STATE/greenbone-provider.installed" 2>/dev/null ||
			zcat -f "$APT_HISTORY" "$APT_HISTORY".*.gz 2>/dev/null | grep -qxF "Commandline: /usr/bin/apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --no-remove --no-install-recommends install $p"; then
			add_line "$STATE/asked-packages" "$p"
			add_line "$STATE/installed-by-us" "$p"
		fi
	done
}

# remove_podman_socket: podman's API socket, which vedette-host enables for OpenVAS's provider, disabled again only when
# vedette-host's marker says it was vedette-host that enabled it (an administrator's own enable stays theirs). Containers of an OpenVAS
# that stays keep running without it; only managing them through podman's API needs it again
remove_podman_socket() {
	[ -e "$HOST_STATE/greenbone-podman-socket.enabled" ] || return 0
	systemctl disable --now podman.socket >/dev/null 2>&1 || warn "could not disable podman.socket, which Vedette enabled for OpenVAS (systemctl disable --now podman.socket)"
	rm -f "$HOST_STATE/greenbone-podman-socket.enabled"
}

# remove_subid <file> <state name>: the line the package added, and the file if the package made it; never the administrator's own line
remove_subid() {
	[ -e "$1" ] && [ -e "$STATE/$2-added" ] || return 0
	sed -i '/^containers:2147483647:2147483648$/d' "$1"
	if [ ! -s "$1" ] && [ -e "$STATE/$2-absent" ]; then rm -f "$1"; fi
}

# nft_table_is_netavark_only <family> <name>: true when the table has no chain but netavark's (NETAVARK*), and the other (base) chains only
# jump to those: nothing in it is anybody else's
nft_table_is_netavark_only() {
	nft list table "$1" "$2" 2>/dev/null | awk '
		/^[[:space:]]*chain / { c = $2; inchain = 1; if (c !~ /^NETAVARK/) base = 1; next }
		/^[[:space:]]*}/ { inchain = 0; next }
		inchain && c !~ /^NETAVARK/ && $0 !~ /^[[:space:]]*(type |#)/ && $0 !~ /NETAVARK/ && $0 !~ /^[[:space:]]*$/ { foreign = 1 }
		END { exit foreign }'
}

# forwarding_needed_elsewhere: true when something that is not ours wants IP forwarding on: a running Docker, a podman network that is
# neither the default nor ours, libvirt's bridge, or a sysctl file that sets it (then the value is the administrator's, not ours to undo)
forwarding_needed_elsewhere() {
	systemctl is-active --quiet docker.service 2>/dev/null && return 0
	systemctl is-active --quiet libvirtd.service 2>/dev/null && return 0
	[ -e /sys/class/net/virbr0 ] && return 0
	grep -qsE '^[[:space:]]*net\.ipv[46]\.(ip_forward|conf\.(all|default)\.forwarding)[[:space:]]*=[[:space:]]*1' /etc/sysctl.conf /etc/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf && return 0
	[ -z "$PODMAN_IN_USE" ] || return 0
	if have podman; then
		pm network ls --format '{{.Name}}' | grep -vxE 'podman|vedette-int' | grep -q . && return 0
	fi
	return 1
}

# restore_runtime: what netavark changed on the host: forwarding back to what it was, the nft tables it left, if they are not in use
restore_runtime() {
	if forwarding_needed_elsewhere; then
		say "left IP forwarding as it is: something else on this box needs it (Docker, other containers or container networks, libvirt or a sysctl file)"
	else
		if [ -s "$STATE/ip_forward.orig" ]; then
			o=$(cat "$STATE/ip_forward.orig")
			case $o in 0 | 1) sysctl -qw "net.ipv4.ip_forward=$o" >/dev/null 2>&1 || true ;; esac
		fi
		if [ -s "$STATE/ip6_forward.orig" ]; then
			o=$(cat "$STATE/ip6_forward.orig")
			case $o in 0 | 1) sysctl -qw "net.ipv6.conf.all.forwarding=$o" >/dev/null 2>&1 || true ;; esac
		fi
	fi
	if [ -n "$PODMAN_IN_USE" ]; then
		# netavark's tables carry the NAT and port forwards of those containers too
		say "left the nft tables of netavark as they are: podman containers or pods that are not Vedette's use them"
	elif [ -e "$STATE/nft.before" ] && have nft; then
		nft list tables 2>/dev/null | while read -r _ fam name; do
			if ! printf '%s' "$fam" | grep -Eq '^[a-z0-9]+$' || ! printf '%s' "$name" | grep -Eq '^[A-Za-z0-9_.-]+$'; then continue; fi
			if grep -qx "table $fam $name" "$STATE/nft.before"; then continue; fi
			# a table that did not exist before goes when it is netavark's own, empty, or holds only netavark's chains (iptables-nft makes
			# ip nat and ip filter for netavark 1.4 and leaves NETAVARK-* chains in them); a table with anything else in it stays
			if [ "$name" = netavark ] || nft_table_is_netavark_only "$fam" "$name"; then
				nft delete table "$fam" "$name" >/dev/null 2>&1 || true
			else
				warn "left the nft table $fam $name: it has rules that are not Vedette's"
			fi
		done
	fi
}

# podman_others: what the rootful podman of this box holds that is not Vedette's, read after Vedette's own containers, volumes, network
# and images are removed: containers (stopped ones and buildah's too), pods, networks other than podman's default and vedette-int (a vedette-zap still there after remove_zap is not Vedette's),
# volumes, and images with a name, one per image ID (a nameless layer is no one's to keep; podman's own localhost/podman-pause is not
# counted). One "<kind> <name>" line each in OTHERS, in that order, the name cut to printable characters and 64 bytes (podman's output
# is not trusted). Every answer is kept in memory, never in a file, so a full disk cannot make it read as "nothing".
# Returns 1 when podman cannot be asked (then it is kept: fail closed). Rootless storage under /home is never read nor touched.
podman_others() {
	OTHERS=
	have podman || return 1
	o_ctr=$(pm ps -a --external --format '{{.Names}}') || return 1
	o_pod=$(pm pod ps --format '{{.Name}}') || return 1
	o_net=$(pm network ls --format '{{.Name}}') || return 1
	o_vol=$(pm volume ls --format '{{.Name}}') || return 1
	o_img=$(pm images --format '{{.ID}} {{.Repository}}') || return 1
	OTHERS=$({
		printf '%s\n' "$o_ctr" | sed 's/^/container /'
		printf '%s\n' "$o_pod" | sed 's/^/pod /'
		printf '%s\n' "$o_net" | sed 's/^/network /'
		printf '%s\n' "$o_vol" | sed 's/^/volume /'
		printf '%s\n' "$o_img" | sed 's/^/image /'
	} | awk '
		$1 == "container" && $2 ~ /^vedette-(core|sensor|scan|honeypot|greenbone)$/ { next }
		$1 == "network" && ($2 == "podman" || $2 == "vedette-int") { next }
		$1 == "volume" && $2 ~ /^vedette-(creds-passive|creds-active|hp-log)$/ { next }
		$1 == "image" && ($3 == "<none>" || $3 == "localhost/podman-pause" || $3 == "localhost/vedette-scan-nmap" || $3 ~ /^(ghcr\.io\/knt048|localhost)\/vedette-(core|sensor|honeypot|scan|greenbone)$/) { next }
		NF < 2 { next }
		{
			# an image is counted once by its ID, under its first name that is not ours
			if ($1 == "image") { if (seenid[$2]++) next; n = NF < 3 ? $2 : substr($0, length($1) + length($2) + 3) } else n = substr($0, length($1) + 2)
			gsub(/[^A-Za-z0-9_.:@\/-]/, "?", n)
			if (length(n) > 64) n = substr(n, 1, 64) "..."
			if ($1 == "image" || !seen[$1 " " n]++) print $1, n
		}') || return 1
}

# others_text: OTHERS in words, e.g. "21 containers, 20 images and 3 volumes that are not Vedette's use it (greenbone-gvmd, ...,
# and 39 more)": at most five names, each once
others_text() {
	printf '%s\n' "$OTHERS" | awk '
		NF < 2 { next }
		{ n[$1]++; total++; if (!($2 in named)) { named[$2] = 1; nnames++; if (shown < 5) { names = names (shown ? ", " : "") $2; shown++ } } }
		END {
			split("container pod network volume image", order, " ")
			for (i = 1; i <= 5; i++) {
				k = order[i]
				if (!(k in n)) continue
				w = n[k] " " k (n[k] == 1 ? "" : "s")
				parts[++np] = w
			}
			s = parts[1]
			for (i = 2; i <= np; i++) s = s (i == np ? " and " : ", ") parts[i]
			more = nnames - shown
			printf "%s that %s not Vedette'"'"'s use%s it (%s%s)", s, total == 1 ? "is" : "are", total == 1 ? "s" : "", names, more ? ", and " more " more" : ""
		}'
}

# running_conmons: the containers that still run on this box as the kernel shows them, whatever podman's database says: one
# "<id> <name>" line per conmon process ($PROC/<pid>/cmdline whose argv[0] is conmon: its -c and -n), rootful and rootless alike, the
# name cut to printable characters and 64 bytes. podman ps lists only what its database holds: a container it lost (its storage wiped
# or reset under it, seen on a test box on 2026-11-13) still runs and shows only here.
running_conmons() {
	for c in "$PROC"/[0-9]*/cmdline; do
		[ -r "$c" ] || continue
		tr '\0' '\n' <"$c" 2>/dev/null | awk '
			NR == 1 { if ($0 !~ /(^|\/)conmon$/) { bad = 1; exit } next }
			skip { skip = 0; p = ""; next }
			$0 == "--exit-command-arg" || $0 == "--runtime-arg" { skip = 1; next }
			(p == "-c" || p == "--cid") && id == "" { id = $0 }
			(p == "-n" || p == "--name") && n == "" { n = $0 }
			{ p = $0 }
			END {
				if (bad || id == "") exit
				gsub(/[^0-9a-f]/, "?", id)
				gsub(/[^A-Za-z0-9_.:@\/-]/, "?", n)
				if (length(n) > 64) n = substr(n, 1, 64) "..."
				print substr(id, 1, 64), (n == "" ? "?" : n)
			}'
	done
}

# still_running: running_conmons, given up to $CONMON_WAIT seconds to empty (the conmon of a container podman rm -f just removed ends
# a moment after it)
still_running() {
	sr_w=0
	while :; do
		sr=$(running_conmons)
		if [ -z "$sr" ] || [ "$sr_w" -ge "$CONMON_WAIT" ]; then break; fi
		sleep 1
		sr_w=$((sr_w + 1))
	done
	printf '%s' "$sr"
}

# running_text: RUNNING in words, at most five names
running_text() {
	printf '%s\n' "$RUNNING" | awk '
		NF < 2 { next }
		{ n++; if (n <= 5) names = names (n > 1 ? ", " : "") $2 }
		END {
			more = (n > 5) ? ", and " (n - 5) " more" : ""
			printf "%d container%s still run%s on this box (%s%s), and podman and its storage are never removed under a running container", n, (n == 1 ? "" : "s"), (n == 1 ? "s" : ""), names, more
		}'
}

# podman_stays: podman stays, with the packages it runs with and /var/lib/containers, when it holds anything that is not
# Vedette's, when that cannot be read (fail closed), and always with --keep-data (Vedette comes back on it; the storage stays even when
# podman is not installed, buildah or CRI-O may share it: review M3); KEEP_PODMAN says why. Only a podman this script added and that
# holds nothing else is purged and its storage removed. PODMAN_IN_USE: containers or pods of someone else, or no answer, so IP
# forwarding and netavark's nft tables stay too. PODMAN_OURS: this script or a self-update added podman (only then is the summary about it).
podman_stays() {
	if grep -qx podman "$STATE/asked-packages" 2>/dev/null || by_us_packages | grep -qx podman; then PODMAN_OURS=1; fi
	[ -z "$KEEP_DATA" ] || KEEP_PODMAN="--keep-data was given, and the next install runs Vedette on it again"
	# A container that still runs keeps podman, the packages it runs with and its storage, whatever podman lists (one it lost is
	# not in podman ps) and also when podman is not installed any more; read from the kernel, before anything asks podman
	RUNNING=$(still_running)
	if [ -n "$RUNNING" ]; then
		PODMAN_IN_USE=1
		KEEP_PODMAN=$(running_text)
		return 0
	fi
	installed_pkg podman || have podman || return 0
	if ! podman_others; then
		PODMAN_IN_USE=1
		KEEP_PODMAN="could not check what else uses it (podman did not answer)"
	elif [ -n "$OTHERS" ]; then
		if printf '%s\n' "$OTHERS" | grep -qE '^(container|pod) '; then PODMAN_IN_USE=1; fi
		KEEP_PODMAN=$(others_text)
		# Vedette's own ZAP container that podman could not remove is counted with the others (podman must stay for it), but it is ours
		if [ -n "${ZAP_STUCK:-}" ] && [ "$OTHERS" = "container vedette-zap" ]; then KEEP_PODMAN="Vedette's ZAP container vedette-zap could not be removed (podman rm -f vedette-zap, then --uninstall again)"; fi
	fi
}

# podman_pkgs: podman and what it runs with: the runtime packages by name (also when apt-cache cannot answer; nftables and iptables, which
# netavark drives), and every installed package podman Depends on or Recommends, down the tree (netavark Recommends nftables and
# aardvark-dns; a purge of a Recommends is not stopped by apt). apt-cache reads the local cache only. One valid name
# per line, sorted.
podman_pkgs() {
	{
		printf '%s\n' podman crun runc conmon netavark aardvark-dns catatonit containers-common golang-github-containers-common nftables iptables
		apt-cache depends --recurse --installed --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances podman 2>/dev/null || true
	} | grep -E '^[a-z0-9][a-z0-9+.-]*$' | sort -u
}

# by_us_packages: the packages apt newly installed for Vedette, one valid name per line, sorted: this script's own list and the one
# vedette-host keeps of what its self-updates added (a plain file, never a link)
by_us_packages() {
	for f in "$STATE/installed-by-us" "$HOST_STATE/selfupdate/installed-by-us"; do
		if [ -f "$f" ] && [ ! -L "$f" ]; then cat "$f"; fi
	done | grep -E '^[a-z0-9][a-z0-9+.-]*$' | sort -u
}

# purge_added_packages: vedette-host first, then what the script asked apt for: marked auto, and only what apt then finds
# unneeded (and was not removable before) is purged. A package someone else installed on top of ours keeps ours (H2 of review 1).
purge_added_packages() {
	if installed_pkg vedette-host; then apt_run purge vedette-host >/dev/null || warn "apt could not purge vedette-host"; fi
	# a podman that stays keeps every package it runs with: one kept by podman_stays, and the administrator's own podman, which
	# this script did not add. None of them is a candidate, and the ones this script asked for by name are marked manual
	# again (the install asked for them by name, so they were manual), so a later apt autoremove keeps them too
	: >"$TMP/keep"
	if [ -n "$KEEP_PODMAN" ] || { installed_pkg podman && ! grep -qx podman "$STATE/asked-packages" 2>/dev/null && ! by_us_packages | grep -qx podman; }; then
		podman_pkgs >"$TMP/keep"
	fi
	# a box whose network netplan builds at every boot keeps netplan.io: Vedette's file that stays (--keep-data, or the card's only
	# setting), or a file of the person's (a later full --uninstall decides about it again, it stays on the list)
	if netplan_needed; then
		echo netplan.io >>"$TMP/keep"
		sort -u -o "$TMP/keep" "$TMP/keep"
	fi
	asked=
	KEPT_MANUAL=
	if [ -s "$STATE/asked-packages" ]; then
		while read -r p; do
			if printf '%s' "$p" | grep -Eq '^[a-z0-9][a-z0-9+.-]*$' && installed_pkg "$p"; then
				if grep -qxF "$p" "$TMP/keep"; then KEPT_MANUAL="$KEPT_MANUAL $p"; else asked="$asked $p"; fi
			fi
		done <"$STATE/asked-packages"
	fi
	# shellcheck disable=SC2086 # package names, one word each
	[ -z "$asked" ] || apt-mark auto $asked >/dev/null
	# shellcheck disable=SC2086 # package names, one word each
	[ -z "$KEPT_MANUAL" ] || apt-mark manual $KEPT_MANUAL >/dev/null || warn "apt-mark manual$KEPT_MANUAL failed"
	# the only packages this script may remove: the ones it asked for, and the ones apt NEWLY installed for them (N1, N2), by this script
	# or by a self-update of vedette-host (a Depends a later release added; the host records them before it installs).
	# Whatever else became removable meanwhile (old kernels after an unattended upgrade) is the administrator's, and so is a package
	# marked manual.
	touch "$STATE/asked-packages" "$STATE/installed-by-us"
	by_us_packages >"$TMP/by-us"
	cat "$STATE/asked-packages" "$TMP/by-us" | sort -u >"$TMP/cand.all"
	apt-mark showmanual 2>/dev/null | sort -u >"$TMP/manual"
	comm -23 "$TMP/cand.all" "$TMP/manual" | comm -23 - "$TMP/keep" >"$TMP/cand"
	# a purge can leave a library nothing needs any more (its user was in the first set): go round until nothing is left
	pass=0
	while [ "$pass" -lt 6 ]; do
		pass=$((pass + 1))
		apt_sim autoremove --purge >"$TMP/rm.all"
		comm -12 "$TMP/cand" "$TMP/rm.all" >"$TMP/rm.ours"
		[ -s "$TMP/rm.ours" ] || break
		# shellcheck disable=SC2046 # package names, one word each
		apt_sim purge $(cat "$TMP/rm.ours") >"$TMP/rm.sim"
		extra=$(comm -13 "$TMP/rm.ours" "$TMP/rm.sim" | tr '\n' ' ')
		if [ -n "$extra" ]; then
			warn "not purging the packages the installer added: apt would also remove $extra"
			break
		fi
		# shellcheck disable=SC2046 # package names, one word each
		apt_run purge $(cat "$TMP/rm.ours") >/dev/null || {
			warn "apt could not purge some packages the installer added"
			break
		}
	done
	# a podman apt did not purge (another package needs it, or the purge would have taken more) stays too, with what it runs with
	if [ ! -s "$TMP/keep" ] && installed_pkg podman; then podman_pkgs >"$TMP/keep"; fi
	# what apt installed for us and autoremove keeps (a package another one only Recommends): purged when nothing depends on it
	left=
	while read -r p; do
		if installed_pkg "$p" && ! grep -qxF "$p" "$TMP/manual" && ! grep -qxF "$p" "$TMP/keep"; then left="$left $p"; fi
	done <"$TMP/by-us"
	if [ -n "$left" ]; then
		# a package goes when purging it removes nothing but packages of this list (tzdata-legacy needs tzdata: both go); one that
		# something else depends on (ufw needs iptables) stays, and so does everything that package needs
		# shellcheck disable=SC2086 # package names, one word each
		printf '%s\n' $left | sort -u >"$TMP/left"
		: >"$TMP/left.go"
		for p in $left; do
			apt_sim purge "$p" >"$TMP/left.sim"
			if [ -z "$(comm -13 "$TMP/left" "$TMP/left.sim")" ]; then
				echo "$p" >>"$TMP/left.go"
			else
				say "kept $p: another package depends on it"
			fi
		done
		if [ -s "$TMP/left.go" ]; then
			# shellcheck disable=SC2046 # package names, one word each
			apt_run purge $(cat "$TMP/left.go") >/dev/null || warn "apt could not purge: $(tr '\n' ' ' <"$TMP/left.go")"
		fi
	fi
	if [ -s "$STATE/removed-packages" ]; then
		# shellcheck disable=SC2046 # package names, one word each
		apt_run install --no-install-recommends $(grep -E '^[a-z0-9][a-z0-9+.-]*$' "$STATE/removed-packages" | tr '\n' ' ') >/dev/null || warn "apt could not put back the packages it removed: $(tr '\n' ' ' <"$STATE/removed-packages")"
	fi
}

# names_this_machine: whether a host (an address or a name, from osquery's --tls_hostname) is this machine: loopback, an address of one of
# its cards, its host name (short or full), or a name the resolver gives one of those addresses.
names_this_machine() {
	h=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
	h=${h%.}
	case $h in "" | *[!a-z0-9.:-]*) return 1 ;; localhost | 127.* | ::1) return 0 ;; esac
	if [ "$h" = "$(hostname 2>/dev/null | tr 'A-Z' 'a-z')" ] || [ "$h" = "$(hostname -s 2>/dev/null | tr 'A-Z' 'a-z')" ] || [ "$h" = "$(hostname -f 2>/dev/null | tr 'A-Z' 'a-z')" ]; then return 0; fi
	mine=$(ip -o addr show 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4 }')
	addrs=$h
	# a name is resolved; an IPv6 address (a name never holds ":") or an IPv4 one is compared as it is
	case $h in *:*) ;; *[!0-9.]*) addrs=$(getent ahosts "$h" 2>/dev/null | awk '{ print $1 }' | sort -u) ;; esac
	for a in $addrs; do
		case $a in 127.* | ::1) return 0 ;; esac
		if printf '%s\n' "$mine" | grep -qxF "$a"; then return 0; fi
	done
	return 1
}

# osq_flags_owned FILE: whether osquery.flags is the one Vedette's install command writes; prints its last --tls_hostname. Fail
# closed, line for line as vedette-host's boxAgentFlagsOwned (TestBoxAgentParsersAgree): every line trimmed of space, tab, CR, VT and FF
# is empty or exactly --name=value of the plain form; a comment, a single-dash flag, the space form, quotes, any other character, a NUL
# byte and any --flagfile include are a doubt (osquery honours them); the last --tls_server_certs must be /etc/osquery/vedette-ca.pem.
osq_flags_owned() {
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	[ "$(tr -d '\000' <"$1" | wc -c)" = "$(wc -c <"$1")" ] || return 1
	LC_ALL=C awk 'BEGIN { ok = 1 }
	{ sub(/^[ \t\r\v\f]+/, ""); sub(/[ \t\r\v\f]+$/, "") }
	$0 == "" { next }
	!/^--[a-z0-9_]+=[][A-Za-z0-9._\/:@%+,=-]*$/ { ok = 0; next }
	{
		n = index($0, "="); name = substr($0, 3, n - 3); val = substr($0, n + 1)
		if (name == "flagfile") ok = 0
		if (name == "tls_server_certs") certs = val
		if (name == "tls_hostname") host = val
	}
	END { if (!ok || certs != "/etc/osquery/vedette-ca.pem") exit 1; print host }' "$1"
}

# osq_unit_parse DEFAULTS: reads `systemctl show -p ExecStart -p Environment -p EnvironmentFiles osqueryd.service` on stdin and says
# whether osqueryd starts with /etc/osquery/osquery.flags, as vedette-host's boxAgentUnitUsesFlags: one start command, osqueryd with only
# --flagfile and --config_path (each once, "--x v" or "--x=v"); the flag file is the fixed path, or $FLAG_FILE with no Environment=
# naming FLAG_FILE, exactly one EnvironmentFiles (/etc/default/osqueryd) and in DEFAULTS a last FLAG_FILE= line of the fixed path.
osq_unit_parse() {
	LC_ALL=C awk -v def="$1" -v want=/etc/osquery/osquery.flags '
	BEGIN { bad = 0; execs = 0; envn = 0 }
	substr($0, 1, 10) == "ExecStart=" {
		c = $0; n = gsub(/argv\[\]=/, "", c); execs += n
		if (n == 1) {
			a = substr($0, index($0, "argv[]=") + 7); e = index(a, " ;")
			if (e == 0) bad = 1; else argv = substr(a, 1, e - 1)
		}
		next
	}
	substr($0, 1, 12) == "Environment=" { if (index($0, "FLAG_FILE")) bad = 1; next }
	substr($0, 1, 17) == "EnvironmentFiles=" { envn++; r = substr($0, 18); sub(/^[ \t]+/, "", r); split(r, f, /[ \t]+/); envf = f[1]; next }
	END {
		if (bad || execs != 1) exit 1
		gsub(/^[ \t]+|[ \t]+$/, "", argv); n = split(argv, t, /[ \t]+/)
		if (n == 0 || t[1] !~ /\/osqueryd$/) exit 1
		ff = ""; hff = 0; hcp = 0
		for (i = 2; i <= n; i++) {
			if (t[i] == "--flagfile" && i < n && !hff) { ff = t[i + 1]; hff = 1; i++ }
			else if (substr(t[i], 1, 11) == "--flagfile=" && !hff) { ff = substr(t[i], 12); hff = 1 }
			else if (t[i] == "--config_path" && i < n && !hcp) { hcp = 1; i++ }
			else if (substr(t[i], 1, 14) == "--config_path=" && !hcp) { hcp = 1 }
			else exit 1
		}
		if (ff == want) exit 0
		if (ff != "$FLAG_FILE" && ff != "${FLAG_FILE}") exit 1
		if (envn != 1 || envf != "/etc/default/osqueryd") exit 1
		ok = 0
		while ((getline l < def) > 0) {
			sub(/^[ \t\r\v\f]+/, "", l); sub(/[ \t\r\v\f]+$/, "", l)
			if (index(l, "FLAG_FILE")) ok = (l == "FLAG_FILE=" want || l == "FLAG_FILE=\"" want "\"")
		}
		exit ok ? 0 : 1
	}'
}

# remove_box_agent: the osquery agent someone set up on the box itself with Vedette's Linux install command pins the box CA, which
# --uninstall without --keep-data deletes with the data. Left alone it would fail against the next install (a new CA) every few seconds,
# so it is stopped and disabled and what that command wrote goes: the restart drop-in, the flags, the enroll secret, osquery's database
# (the old node key) and the pinned CA. The osquery package and osquery.conf stay. Only when every check says it is Vedette's agent
# (osq_flags_owned, a --tls_hostname naming this machine, osqueryd started with that flag file); on any doubt nothing is touched.
remove_box_agent() {
	for d in /etc/osquery /var/osquery /etc/systemd/system/osqueryd.service.d; do
		if [ -L "$OSQ_ROOT$d" ]; then say "$d is a link: the osquery agent on this machine was left as it is"; return 0; fi
	done
	ca=$OSQ_ROOT/etc/osquery/vedette-ca.pem
	flags=$OSQ_ROOT/etc/osquery/osquery.flags
	[ -f "$ca" ] && [ ! -L "$ca" ] || return 0
	if ! tls=$(osq_flags_owned "$flags"); then
		say "the osquery on this machine is not set up the way Vedette's install command sets it up: it was left as it is"
		return 0
	fi
	case $tls in
	\[*\]*) host=${tls#\[}; host=${host%%\]*} ;;
	*:*:*) host=$tls ;;
	*) host=${tls%:*} ;;
	esac
	if ! names_this_machine "$host"; then
		say "the osquery agent on this machine reports to ${host:-an unknown address}, not to this box: it was left as it is"
		return 0
	fi
	def=$OSQ_ROOT/etc/default/osqueryd
	{ [ -f "$def" ] && [ ! -L "$def" ]; } || def=/dev/null
	if ! systemctl show -p ExecStart -p Environment -p EnvironmentFiles osqueryd.service 2>/dev/null | osq_unit_parse "$def"; then
		say "osqueryd does not start with /etc/osquery/osquery.flags the way the osquery package sets it up: it was left as it is"
		return 0
	fi
	systemctl disable --now osqueryd.service >/dev/null 2>&1 || true
	rm -f "$OSQ_ROOT/etc/systemd/system/osqueryd.service.d/vedette-restart.conf"
	rmdir "$OSQ_ROOT/etc/systemd/system/osqueryd.service.d" 2>/dev/null || true
	systemctl daemon-reload >/dev/null 2>&1 || true
	rm -f "$flags" "$OSQ_ROOT/etc/osquery/enroll.secret"
	rm -rf "$OSQ_ROOT/var/osquery/osquery.db"
	rm -f "$ca"
	say "the osquery agent on this box was set up for this install of Vedette (it pinned the box's certificate, which is deleted with the data): it was stopped and its Vedette settings removed; the osquery package stays. After installing Vedette again, run the install command from Devices › Setup › Agents on the box to enrol it again"
}

do_uninstall() {
	if [ ! -d "$STATE" ] && ! installed_pkg vedette-host && [ ! -e /etc/vedette/host.conf ]; then
		say "nothing to remove: no Vedette install made by this script was found"
		return 0
	fi
	if [ -z "$YES" ]; then
		say "this would stop Vedette and remove: its containers, images, networks and volumes, the unit files, the package vedette-host,"
		say "the packages this script asked apt for (listed in $STATE/asked-packages) and the ones apt installed for them or for an update of"
		say "vedette-host ($STATE/installed-by-us, $HOST_STATE/selfupdate/installed-by-us), each when nothing else needs it${KEEP_DATA:+ (the data and the users are KEPT)}"
		[ -n "$KEEP_DATA" ] || say "and DELETE the database and the master key in /var/lib/vedette (no way back), /etc/vedette and the users vedette and vedette-sensor"
		[ -n "$KEEP_DATA" ] || [ ! -f /etc/osquery/vedette-ca.pem ] || say "an osquery agent set up on this box with Vedette's install command is stopped and its Vedette settings removed (it would no longer trust the box); the osquery package stays"
		say "podman, the packages it runs with and /var/lib/containers stay when podman holds anything that is not Vedette's (containers, pods,"
		say "networks, volumes, images), while any container still runs${KEEP_DATA:+, and always with --keep-data}; only Vedette's own containers, images, volumes and network are removed from it"
		if [ -n "$KEEP_DATA" ]; then
			say "OpenVAS, when Vedette installed it, stays with its data for the next install"
		else
			say "OpenVAS, when Vedette installed it, is DELETED with its data; one that was on this box before Vedette stays as it is"
		fi
		die "run again with --yes to do it"
	fi
	if [ -d "$STATE" ]; then TMP=$(mktemp -d "$STATE/tmp.XXXXXX"); else TMP=$(mktemp -d /var/tmp/vedette-install.XXXXXX); fi
	say "stopping Vedette"
	# the containers first, then the Quadlet network and volume units (they stay "active" after their one-shot run and would stop a
	# later install from making the network again)
	for u in vedette-honeypot vedette-scan vedette-sensor vedette-core vedette-host "$REGISTRY_UNIT" vedette-int-network vedette-creds-passive-volume vedette-creds-active-volume vedette-hp-log-volume; do
		systemctl stop "$u.service" >/dev/null 2>&1 || true
	done
	# vedette-greenbone below is a container name Vedette never made (no unit), kept so an old box is cleaned; OpenVAS is remove_openvas
	if have podman; then
		for c in vedette-honeypot vedette-scan vedette-sensor vedette-core vedette-greenbone; do
			pm rm -f -t 5 "$c" >/dev/null || true
		done
	fi
	ip netns delete vedette-hp >/dev/null 2>&1 || true
	rm -f /etc/containers/systemd/vedette-* "$MIRROR_FILE"
	# the box's proxy given to the system's own downloads (Settings > Internet access); with --keep-data vedette-host puts it back
	for u in podman apt-daily apt-daily-upgrade; do
		rm -f "/etc/systemd/system/$u.service.d/50-vedette-proxy.conf"
		rmdir "/etc/systemd/system/$u.service.d" 2>/dev/null || true
	done
	# a unit write of vedette-host cut short leaves .tmp-<16 lowercase hex> beside the units (host/ops writeAtomicIn); a regular file only
	for f in /etc/containers/systemd/.tmp-*; do
		n=${f##*/.tmp-}
		case $n in *[!0-9a-f]*) continue ;; esac
		if [ "${#n}" -eq 16 ] && [ -f "$f" ] && [ ! -L "$f" ]; then rm -f "$f"; fi
	done
	systemctl daemon-reload >/dev/null 2>&1 || true
	systemctl reset-failed >/dev/null 2>&1 || true
	remove_forward_rules
	if have podman; then
		remove_ours network vedette-int
		remove_zap
	fi
	# the egress fence of a passive web scan the host did not get to clean up (zap.baseline), after its container
	remove_zap_fence
	remove_podman_socket
	if have podman; then
		for v in vedette-creds-passive vedette-creds-active vedette-hp-log; do
			remove_ours volume "$v"
		done
		remove_images
	fi
	if [ -z "$KEEP_DATA" ] && have podman; then remove_openvas; fi
	podman_stays
	restore_runtime
	say "removing packages"
	# a purge does not stop a daemon that is running
	if grep -qx chrony "$STATE/asked-packages" 2>/dev/null; then
		systemctl disable --now chrony.service >/dev/null 2>&1 || true
	fi
	# the purge of a package with an AppArmor profile (chrony) runs dh_apparmor's postrm, which also rmdirs the apparmor package's
	# own folders when they are empty (/etc/apparmor.d/disable on a fresh Ubuntu 24.04): one that was there before is put back
	# while the apparmor package is installed (a box without it had the folders only for the purged profiles, made by dpkg)
	aa_dirs=
	for d in /etc/apparmor.d /etc/apparmor.d/disable /etc/apparmor.d/force-complain /etc/apparmor.d/local; do
		if [ -d "$d" ] && [ ! -L "$d" ]; then aa_dirs="$aa_dirs $(stat -c %a "$d"):$d"; fi
	done
	# the files a change of the management card wrote (named by the host's list): the package's release gives them back
	mgmt_given=
	if [ -z "$KEEP_DATA" ] && [ -f "$HOST_STATE/net/given/index" ]; then
		mgmt_given=$(sed -n 's/^[^ ]* [^ ]* [0-7]* \(\/etc\/.*\)$/ \1/p' "$HOST_STATE/net/given/index" 2>/dev/null | tr -d '\n')
	fi
	# --keep-data leaves a marker just before the package goes: its prerm then keeps the SPAN card's settings for the reinstall (the
	# host reads and removes it). A full uninstall removes any leftover one first, so a package removal puts everything back.
	if [ -n "$KEEP_DATA" ]; then
		if [ -d "$STATE" ]; then : >"$STATE/keep-network"; fi
	else
		rm -f "$STATE/keep-network"
	fi
	purge_added_packages
	rm -f "$STATE/keep-network"
	if installed_pkg apparmor; then
		for e in $aa_dirs; do
			[ -e "${e#*:}" ] || install -d -m "${e%%:*}" -o root -g root "${e#*:}" || warn "could not put back the folder ${e#*:}"
		done
	fi
	# what podman, when this script added it and apt then purged it, left behind: its storage and runtime files (a purge keeps them),
	# and the folders the package (/etc/containers, its systemd/) and podman for vedette-int (networks/, /var/lib/cni) made. A podman
	# that apt kept (another package needs it, or it is marked manual) is the administrator's: nothing of it is touched.
	if [ -z "$KEEP_PODMAN" ] && grep -qx podman "$STATE/asked-packages" 2>/dev/null && ! installed_pkg podman; then
		# looked at again right before the wipe, with no wait: a container that started meanwhile keeps the storage
		if [ -n "$(running_conmons)" ]; then
			warn "a container runs on this box: /var/lib/containers and /run/containers are left in place"
		else
			find /var/lib/containers -mindepth 1 -delete 2>/dev/null || true
			rmdir /var/lib/containers 2>/dev/null || true
			rm -rf /run/containers
		fi
		rm -rf /root/.config/cni
		# rmdir only, deepest first, and never a folder an installed package owns (buildah's containers-common): a folder with anything
		# left in it is somebody else's and stays
		for d in /etc/containers/networks /etc/containers/systemd/users /etc/containers/systemd /etc/containers/registries.conf.d /etc/containers /var/lib/cni/networks /var/lib/cni /root/.config; do
			if [ -d "$d" ] && ! dpkg-query -S "$d" >/dev/null 2>&1; then rmdir "$d" 2>/dev/null || true; fi
		done
	fi
	if grep -qx netplan.io "$STATE/asked-packages" 2>/dev/null; then
		rm -f /run/systemd/system/netplan-ovs-cleanup.service /run/systemd/system/*.wants/netplan-ovs-cleanup.service
		systemctl daemon-reload >/dev/null 2>&1 || true
	fi
	rm -f /etc/chrony/sources.d/vedette.sources
	if [ -z "$KEEP_DATA" ]; then
		# the SPAN card of a box whose network was not handed over (net.span): the card goes back to the box's own settings
		drop_span
		if [ -n "$span_dropped" ]; then
			if have networkctl; then
				networkctl reload >/dev/null 2>&1 || true
				if [ -n "$span_card" ]; then networkctl reconfigure "$span_card" >/dev/null 2>&1 || true; fi
			fi
			say "SPAN port setting removed (${span_card:-?} is back on the box's own network settings)"
		fi
		# the package is gone: whatever its release did not reach (it was removed earlier with --keep-data, or its prerm did not run)
		release_network_files
		[ -z "$released" ] || say "network: put back what Vedette changed:$released"
		if [ -n "$mgmt_given$given_back" ]; then
			say "network: the box's own settings for its address are back in${mgmt_given:-$given_back}; it takes them from the next restart (nothing was applied now), so the address set in Vedette ends then."
		fi
		if netplan_changed; then
			restore_netplan
			netplan_message
		else
			unrecorded90_note
		fi
		rm -f "$CLOUD_FILE"
	else
		# kept on purpose: Vedette comes back with them and the card is never without its settings in between
		if own_span_files; then
			say "SPAN card: Vedette's settings for it stay in place while Vedette is away (the card keeps listening quietly). Install.sh again brings Vedette back with them; sh install.sh --uninstall --yes puts the card back on the box's own network settings."
		fi
		if netplan_changed; then
			say "network: kept as Vedette manages it (sh install.sh --uninstall --yes puts back the network files Vedette changed)"
		fi
	fi
	if [ -n "$KEEP_DATA" ]; then
		# a kept podman and the packages it runs with stay on the lists, so that a later --uninstall without --keep-data decides about
		# them again; every other line is done with
		# only packages still installed: a podman that is not there must not come back as ours if the administrator installs it later
		: >"$TMP/keep.inst"
		while read -r p; do if installed_pkg "$p"; then echo "$p"; fi; done <"$TMP/keep" >"$TMP/keep.inst"
		grep -xFf "$TMP/keep.inst" "$STATE/asked-packages" >"$TMP/asked.kept" 2>/dev/null || true
		grep -xFf "$TMP/keep.inst" "$TMP/by-us" >"$TMP/by-us.kept" 2>/dev/null || true
		cat "$TMP/asked.kept" >"$STATE/asked-packages"
		: >"$STATE/removed-packages"
		cat "$TMP/by-us.kept" >"$STATE/installed-by-us"
		# the host's list was handled above with ours; the data is kept, this list is not (a link is removed, never followed)
		rm -f "$HOST_STATE/selfupdate/installed-by-us"
		# the next install saves the forwarding and nft state again, as it will be then
		rm -f "$STATE/runtime-saved" "$STATE/ip_forward.orig" "$STATE/ip6_forward.orig" "$STATE/nft.before"
		say "kept: /var/lib/vedette*, /etc/vedette and the users. Running install.sh again (this release or a newer one) brings Vedette back with them."
	else
		save_network_copies
		remove_box_agent
		rm -rf /var/lib/vedette /var/lib/vedette-host /var/lib/vedette-honeypot /var/lib/vedette-creds /var/lib/vedette-fence /etc/vedette /var/log/vedette-host /run/vedette
		# a kept podman's containers with --userns=auto take their ids from the containers: range
		if [ -z "$KEEP_PODMAN" ]; then
			remove_subid /etc/subuid subuid
			remove_subid /etc/subgid subgid
		fi
		for u in vedette vedette-sensor; do
			if getent passwd "$u" >/dev/null; then userdel "$u" >/dev/null 2>&1 || warn "could not delete the user $u"; fi
			if getent group "$u" >/dev/null; then groupdel "$u" >/dev/null 2>&1 || warn "could not delete the group $u"; fi
		done
		# the system accounts that the added packages' scripts made (recorded at install time, nothing else)
		while read -r u; do
			[ -z "$u" ] || ! getent passwd "$u" >/dev/null || [ "$(id -u "$u")" = 0 ] || userdel "$u" >/dev/null 2>&1 || true
		done <"$STATE/added-users" 2>/dev/null || true
		while read -r g; do
			[ -z "$g" ] || ! getent group "$g" >/dev/null || [ "$(getent group "$g" | cut -d: -f3)" = 0 ] || groupdel "$g" >/dev/null 2>&1 || true
		done <"$STATE/added-groups" 2>/dev/null || true
		[ -z "$TMP" ] || rm -rf "$TMP"
		TMP=
		rm -rf "$STATE"
	fi
	for p in 8443 8444 8765; do
		if port_listening "$p"; then warn "port $p still listens (another program?)"; fi
	done
	if [ -n "$KEEP_PODMAN" ] && [ -n "$PODMAN_OURS" ] && { installed_pkg podman || have podman || [ -n "$RUNNING" ]; }; then
		say "kept podman, the packages it runs with and /var/lib/containers: $KEEP_PODMAN"
		[ -z "$KEPT_MANUAL" ] || say "  marked$KEPT_MANUAL as installed by hand (apt-mark manual), so apt autoremove keeps them"
		# a container podman lost is stopped by vedette-host at its start when it is Vedette's or OpenVAS's, by a reboot in any case
		[ -z "$RUNNING" ] || say "  a running container that podman ps does not list is one podman lost: install.sh again (vedette-host stops Vedette's and OpenVAS's at its start) or a reboot ends it; then --uninstall again"
		# never suggest wiping podman's storage: it may hold somebody else's volumes
		[ -n "$KEEP_DATA" ] || say "  to remove podman too, first remove what still uses it yourself (podman ps -a, podman volume ls, podman images; the feed and database of an OpenVAS that stayed are volumes), then apt-get purge podman, then apt-get autoremove"
	fi
	say "Vedette is removed."
}

case $MODE in
install) do_install ;;
uninstall) do_uninstall ;;
esac
